"""Bounded, pure-Python static parsers for ELF, legacy OLE/CFB, and scripts."""
from __future__ import annotations

import base64
import re
import struct
from pathlib import Path
from typing import Any, Dict, List, Tuple

from utils.file_utils import shannon_entropy

# ---------------- Bounds ----------------
ELF_MAX_BYTES = 8 * 1024 * 1024
ELF_MAX_PHDRS = 64
ELF_MAX_SECTIONS = 128
ELF_MAX_STRINGS_SCAN = 2000

OLE_MAX_BYTES = 16 * 1024 * 1024
OLE_MAX_SECTORS = 8192
OLE_MAX_DIR_ENTRIES = 1024
OLE_MAX_STREAMS = 512
OLE_MAX_STREAM_BYTES = 1024 * 1024
OLE_MAX_CHAIN_STEPS = 4096

SCRIPT_MAX_BYTES = 2 * 1024 * 1024
SCRIPT_MAX_LINES = 20_000
SCRIPT_MAX_B64_DECODES = 10
SCRIPT_MAX_B64_BYTES = 64 * 1024


# ============================================================================
# 1. ELF Parser
# ============================================================================
_ELF_TYPES = {0: "NONE", 1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"}
_ELF_MACHINES = {
    0x03: "x86",
    0x08: "MIPS",
    0x14: "PowerPC",
    0x28: "ARM",
    0x3E: "x86_64",
    0xB7: "AArch64",
    0xF3: "RISC-V",
}
_ELF_SUSPICIOUS_SYMBOLS = {
    "ptrace": ("T1622", "Anti-debugging / process tracing call"),
    "dlopen": ("T1129", "Dynamic shared-object loading"),
    "dlsym": ("T1129", "Runtime symbol resolution"),
    "mprotect": ("T1055", "Memory page permission change (potential RWX)"),
    "execve": ("T1059.004", "Program execution syscall"),
    "system": ("T1059.004", "Shell command execution"),
    "popen": ("T1059.004", "Pipe shell execution"),
    "socket": ("T1095", "Raw network socket creation"),
    "connect": ("T1095", "Outbound network socket connection"),
}


def _read_cstr(blob: bytes, offset: int, max_len: int = 128) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset, min(len(blob), offset + max_len))
    if end == -1:
        end = min(len(blob), offset + max_len)
    return blob[offset:end].decode("utf-8", errors="replace")


def analyze_elf(path: Path, strings: List[str] | None = None) -> Dict[str, Any]:
    """Safely parse ELF headers, program headers, and sections within strict bounds."""
    warnings: List[str] = []
    truncated = False
    try:
        file_size = path.stat().st_size
        with open(path, "rb") as fh:
            data = fh.read(ELF_MAX_BYTES)
        if file_size > ELF_MAX_BYTES:
            truncated = True
            warnings.append(f"ELF read capped at {ELF_MAX_BYTES:,} bytes (file is {file_size:,} bytes)")
    except Exception as exc:
        return {"is_elf": False, "parse_warnings": [f"Read error: {type(exc).__name__}"]}

    if len(data) < 52 or data[:4] != b"\x7fELF":
        return {
            "is_elf": True,
            "truncated": True,
            "parse_warnings": ["Truncated or invalid ELF header (< 52 bytes)"],
            "sections": [],
            "anomalies": ["Truncated ELF header"],
        }

    ei_class = data[4]
    ei_data = data[5]
    is_64 = ei_class == 2
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {
            "is_elf": True,
            "truncated": True,
            "parse_warnings": [f"Unsupported ELF class={ei_class} or endianness={ei_data}"],
            "sections": [],
            "anomalies": ["Malformed ELF ident fields"],
        }

    endian = "<" if ei_data == 1 else ">"
    min_hdr = 64 if is_64 else 52
    if len(data) < min_hdr:
        return {
            "is_elf": True,
            "elf_class": "ELF64" if is_64 else "ELF32",
            "endianness": "little" if ei_data == 1 else "big",
            "truncated": True,
            "parse_warnings": ["Truncated ELF main header"],
            "sections": [],
            "anomalies": ["Truncated ELF header"],
        }

    if is_64:
        e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _e_flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIQQQIHHHHHH", data, 16
        )
    else:
        e_type, e_machine, _e_ver, e_entry, e_phoff, e_shoff, _e_flags, _ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
            f"{endian}HHIIIIIHHHHHH", data, 16
        )

    # Program headers (NX, RELRO, PT_INTERP)
    nx_enabled: bool | None = None
    has_relro = False
    interpreter = ""
    ph_count = min(e_phnum, ELF_MAX_PHDRS)
    if e_phnum > ELF_MAX_PHDRS:
        warnings.append(f"Program header count ({e_phnum}) capped at {ELF_MAX_PHDRS}")
    ph_min_size = 56 if is_64 else 32
    if e_phoff > 0 and e_phentsize >= ph_min_size:
        for i in range(ph_count):
            off = e_phoff + i * e_phentsize
            if off + ph_min_size > len(data):
                truncated = True
                warnings.append("ELF program header table truncated")
                break
            if is_64:
                p_type, p_flags, p_offset, _vaddr, _paddr, p_filesz, _memsz, _align = struct.unpack_from(
                    f"{endian}IIQQQQQQ", data, off
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz, _memsz, p_flags, _align = struct.unpack_from(
                    f"{endian}IIIIIIII", data, off
                )
            if p_type == 3 and p_offset < len(data) and p_filesz > 0:  # PT_INTERP
                end = min(len(data), p_offset + min(p_filesz, 256))
                interpreter = data[p_offset:end].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            elif p_type == 0x6474E551:  # PT_GNU_STACK
                nx_enabled = not bool(p_flags & 0x1)  # PF_X == 1
            elif p_type == 0x6474E552:  # PT_GNU_RELRO
                has_relro = True

    # Section headers
    sh_min_size = 64 if is_64 else 40
    sh_count = min(e_shnum, ELF_MAX_SECTIONS)
    if e_shnum > ELF_MAX_SECTIONS:
        warnings.append(f"Section header count ({e_shnum}) capped at {ELF_MAX_SECTIONS}")

    raw_sections: List[Tuple[int, int, int, int, int]] = []
    shstr_blob = b""
    if e_shoff > 0 and e_shentsize >= sh_min_size:
        for i in range(sh_count):
            off = e_shoff + i * e_shentsize
            if off + sh_min_size > len(data):
                truncated = True
                warnings.append("ELF section header table truncated")
                break
            if is_64:
                sh_name, sh_type, sh_flags, _addr, sh_offset, sh_size, *_rest = struct.unpack_from(
                    f"{endian}IIQQQQ", data, off
                )
            else:
                sh_name, sh_type, sh_flags, _addr, sh_offset, sh_size, *_rest = struct.unpack_from(
                    f"{endian}IIIIII", data, off
                )
            raw_sections.append((sh_name, sh_type, sh_flags, sh_offset, sh_size))
            if i == e_shstrndx and sh_offset < len(data) and sh_size > 0:
                shstr_blob = data[sh_offset:min(len(data), sh_offset + min(sh_size, 262144))]

    sections: List[Dict[str, Any]] = []
    has_symtab = False
    wx_sections: List[str] = []
    high_ent_sections: List[str] = []
    for sh_name, sh_type, sh_flags, sh_offset, sh_size in raw_sections:
        name = _read_cstr(shstr_blob, sh_name) if shstr_blob else f"sec_{len(sections)}"
        if name == ".symtab" or sh_type == 2:
            has_symtab = True
        is_w = bool(sh_flags & 0x1)
        is_x = bool(sh_flags & 0x4)
        wx = is_w and is_x
        ent = 0.0
        if sh_type != 8 and sh_size > 0 and sh_offset < len(data):  # not SHT_NOBITS
            slice_bytes = data[sh_offset:min(len(data), sh_offset + min(sh_size, 1024 * 1024))]
            ent = round(shannon_entropy(slice_bytes), 4)
        if wx:
            wx_sections.append(name or "?")
        if ent >= 7.2 and sh_size > 4096:
            high_ent_sections.append(f"{name} ({ent})")
        sections.append({
            "name": name or "?",
            "type": sh_type,
            "size": int(sh_size),
            "entropy": ent,
            "writable": is_w,
            "executable": is_x,
            "wx": wx,
        })

    # Scan extracted strings for known dynamic symbols
    suspicious_symbols: List[Dict[str, str]] = []
    seen_sym = set()
    for s in (strings or [])[:ELF_MAX_STRINGS_SCAN]:
        for sym, (tid, desc) in _ELF_SUSPICIOUS_SYMBOLS.items():
            if sym == s or re.search(rf"\b{re.escape(sym)}\b", s):
                if sym not in seen_sym:
                    seen_sym.add(sym)
                    suspicious_symbols.append({"symbol": sym, "mitre_id": tid, "reason": desc})

    anomalies: List[str] = []
    if truncated:
        anomalies.append("Truncated ELF binary or header table")
    if wx_sections:
        anomalies.append(f"Writable+Executable ELF section(s): {', '.join(wx_sections[:4])}")
    if nx_enabled is False:
        anomalies.append("Executable stack (PT_GNU_STACK has PF_X)")
    if high_ent_sections:
        anomalies.append(f"High-entropy ELF section(s): {', '.join(high_ent_sections[:3])}")
    if not has_symtab and sections:
        anomalies.append("Stripped ELF symbol table (.symtab absent)")

    return {
        "is_elf": True,
        "elf_class": "ELF64" if is_64 else "ELF32",
        "endianness": "little" if ei_data == 1 else "big",
        "elf_type": _ELF_TYPES.get(e_type, hex(e_type)),
        "machine": _ELF_MACHINES.get(e_machine, hex(e_machine)),
        "entry_point": hex(e_entry),
        "interpreter": interpreter or None,
        "is_pie": e_type == 3,
        "nx_enabled": nx_enabled,
        "has_relro": has_relro,
        "is_stripped": not has_symtab if sections else None,
        "section_count": len(sections),
        "sections": sections[:64],
        "suspicious_symbols": suspicious_symbols,
        "truncated": truncated,
        "parse_warnings": warnings,
        "anomalies": anomalies,
    }


# ============================================================================
# 2. Legacy OLE / CFB Parser
# ============================================================================
OLE_MAGIC = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
_OLE_AUTO_EXEC = (
    "AutoOpen", "Auto_Open", "AutoExec", "AutoClose",
    "Document_Open", "DocumentOpen", "Workbook_Open", "Workbook_Activate",
)
_OLE_SUSPICIOUS_KW = (
    "WScript.Shell", "Shell.Application", "CreateObject", "ShellExecute",
    "PowerShell", "URLDownloadToFile", "XMLHTTP", "ADODB.Stream", "cmd.exe", "Environ(",
)


def analyze_ole(path: Path, raw_entropy: float) -> Dict[str, Any]:
    """Bounded pure-Python MS-CFB (OLE2) parser detecting streams, VBA macros, and auto-exec markers."""
    warnings: List[str] = []
    truncated = False
    try:
        file_size = path.stat().st_size
        with open(path, "rb") as fh:
            data = fh.read(OLE_MAX_BYTES)
        if file_size > OLE_MAX_BYTES:
            truncated = True
            warnings.append(f"OLE read capped at {OLE_MAX_BYTES:,} bytes")
    except Exception as exc:
        return {"is_ole": False, "parse_warnings": [f"Read error: {type(exc).__name__}"]}

    if len(data) < 512 or data[:8] != OLE_MAGIC:
        return {
            "is_ole": True,
            "raw_entropy": raw_entropy,
            "structural_entropy": raw_entropy,
            "truncated": True,
            "parse_warnings": ["Truncated or invalid OLE2/CFB header"],
            "streams": [],
            "has_vba_macros": False,
            "auto_exec_markers": [],
            "suspicious_keywords": [],
            "structural_anomalies": ["Truncated or malformed OLE2 header"],
            "extra_ioc_strings": [],
        }

    sector_shift = struct.unpack_from("<H", data, 0x1E)[0]
    if sector_shift not in (9, 12):
        return {
            "is_ole": True,
            "raw_entropy": raw_entropy,
            "structural_entropy": raw_entropy,
            "truncated": True,
            "parse_warnings": [f"Unexpected OLE sector shift ({sector_shift})"],
            "streams": [],
            "has_vba_macros": False,
            "auto_exec_markers": [],
            "suspicious_keywords": [],
            "structural_anomalies": ["Malformed OLE2 sector shift"],
            "extra_ioc_strings": [],
        }

    sector_size = 1 << sector_shift
    first_dir_sector = struct.unpack_from("<I", data, 0x30)[0]
    difat = [struct.unpack_from("<I", data, 0x4C + i * 4)[0] for i in range(109)]

    # Build bounded FAT table
    fat: List[int] = []
    max_fat_sectors = min(109, OLE_MAX_SECTORS)
    for sec_id in difat[:max_fat_sectors]:
        if sec_id >= 0xFFFFFFFC:
            continue
        off = (sec_id + 1) * sector_size
        if off + sector_size > len(data):
            truncated = True
            warnings.append("OLE FAT sector truncated")
            break
        count = sector_size // 4
        fat.extend(struct.unpack_from(f"<{count}I", data, off))
        if len(fat) >= OLE_MAX_SECTORS:
            break

    def _read_chain(start_sec: int, max_bytes: int = OLE_MAX_STREAM_BYTES) -> bytes:
        if start_sec >= 0xFFFFFFFC or not fat:
            return b""
        buf = bytearray()
        cur = start_sec
        visited = set()
        steps = 0
        while cur < len(fat) and cur < 0xFFFFFFFC and steps < OLE_MAX_CHAIN_STEPS:
            if cur in visited:
                warnings.append("Cycle detected in OLE FAT chain")
                break
            visited.add(cur)
            off = (cur + 1) * sector_size
            if off + sector_size > len(data):
                truncated = True
                break
            take = min(sector_size, max_bytes - len(buf))
            if take <= 0:
                break
            buf.extend(data[off:off + take])
            if len(buf) >= max_bytes:
                break
            cur = fat[cur]
            steps += 1
        return bytes(buf)

    dir_bytes = _read_chain(first_dir_sector, max_bytes=OLE_MAX_DIR_ENTRIES * 128)
    if not dir_bytes and (first_dir_sector + 1) * sector_size + sector_size <= len(data):
        # Fallback: single directory sector if FAT lookup failed on malformed header
        off = (first_dir_sector + 1) * sector_size
        dir_bytes = data[off:off + sector_size]

    streams: List[Dict[str, Any]] = []
    has_vba = False
    has_ole10_native = False
    stream_blobs: List[bytes] = []

    num_entries = min(len(dir_bytes) // 128, OLE_MAX_DIR_ENTRIES)
    for i in range(num_entries):
        entry = dir_bytes[i * 128:(i + 1) * 128]
        name_len = struct.unpack_from("<H", entry, 64)[0]
        obj_type = entry[66]
        if obj_type == 0 or name_len < 2 or name_len > 64:
            continue
        raw_name = entry[:min(64, name_len - 2)]
        name = raw_name.decode("utf-16-le", errors="ignore").lstrip("\x00\x01\x05")
        start_sec = struct.unpack_from("<I", entry, 116)[0]
        stream_sz = struct.unpack_from("<I", entry, 120)[0]

        low_name = name.lower()
        if low_name in ("vba", "_vba_project_cur", "macros", "_vba_project", "dir"):
            has_vba = True
        if "ole10native" in low_name:
            has_ole10_native = True

        if len(streams) < OLE_MAX_STREAMS:
            streams.append({
                "name": name or f"entry_{i}",
                "type": {1: "storage", 2: "stream", 5: "root"}.get(obj_type, str(obj_type)),
                "size": int(stream_sz),
            })

        if obj_type == 2 and stream_sz >= 4096 and start_sec < len(fat):
            stream_blobs.append(_read_chain(start_sec, max_bytes=min(stream_sz, 262144)))

    # Scan full bounded raw data + walked stream blobs for VBA/auto-exec/keywords
    scan_text = (data + b"\n".join(stream_blobs)).decode("latin-1", errors="ignore")
    if "Attribute VB_Name" in scan_text or "VBAProject" in scan_text:
        has_vba = True

    auto_exec_hits = [kw for kw in _OLE_AUTO_EXEC if re.search(rf"\b{re.escape(kw)}\b", scan_text, re.I)]
    kw_hits = [kw for kw in _OLE_SUSPICIOUS_KW if kw.lower() in scan_text.lower()]

    extra_strings: List[str] = []
    for m in re.finditer(rb"[ -~]{6,180}", data[:2 * 1024 * 1024]):
        extra_strings.append(m.group(0).decode("ascii", errors="ignore"))
        if len(extra_strings) >= 400:
            break

    anomalies: List[str] = []
    if truncated:
        anomalies.append("Truncated OLE2/CFB container")
    if has_vba:
        anomalies.append("Embedded VBA macro storage/project detected")
    if auto_exec_hits:
        anomalies.append(f"VBA auto-execution trigger(s): {', '.join(auto_exec_hits[:4])}")
    if kw_hits:
        anomalies.append(f"Suspicious macro/COM keywords: {', '.join(kw_hits[:4])}")
    if has_ole10_native:
        anomalies.append("Embedded Ole10Native package stream")

    return {
        "is_ole": True,
        "raw_entropy": raw_entropy,
        "structural_entropy": round(shannon_entropy(data[:65536]), 4),
        "stream_count": len(streams),
        "streams": streams[:80],
        "has_vba_macros": has_vba,
        "has_ole10_native": has_ole10_native,
        "auto_exec_markers": auto_exec_hits,
        "suspicious_keywords": kw_hits,
        "truncated": truncated,
        "parse_warnings": warnings,
        "structural_anomalies": anomalies,
        "extra_ioc_strings": extra_strings,
    }


# ============================================================================
# 3. Format-Specific Script Analyzers
# ============================================================================
_LANG_RULES: Dict[str, List[Tuple[str, re.Pattern[str], str, str, int]]] = {
    "powershell": [
        ("Encoded PowerShell", re.compile(r"(?:-enc|-encodedcommand|FromBase64String)\b", re.I), "T1059.001", "Base64/encoded PowerShell execution", 22),
        ("Invoke-Expression / IEX", re.compile(r"\b(?:Invoke-Expression|IEX)\b", re.I), "T1059.001", "Dynamic in-memory script evaluation", 20),
        ("Download Cradle", re.compile(r"(?:DownloadString|DownloadFile|Invoke-WebRequest|Net\.WebClient|BitsTransfer)", re.I), "T1105", "Remote payload staging/download cradle", 22),
        ("AMSI / Defender Bypass", re.compile(r"(?:AmsiUtils|amsiInitFailed|Set-MpPreference|DisableRealtimeMonitoring)", re.I), "T1562.001", "AMSI/Defender tampering attempt", 26),
        ("Hidden Window / Bypass", re.compile(r"(?:-w\s+hidden|-windowstyle\s+hidden|-ep\s+bypass|-executionpolicy\s+bypass)", re.I), "T1059.001", "Hidden window or ExecutionPolicy bypass flag", 16),
    ],
    "batch": [
        ("Batch Command Chain", re.compile(r"\b(?:cmd(?:\.exe)?\s*/[ck]|%comspec%)\b", re.I), "T1059.003", "Nested cmd.exe execution", 14),
        ("Certutil / Bitsadmin Download", re.compile(r"\b(?:certutil\s+.*-urlcache|bitsadmin\s+/transfer|curl\s+http|powershell(?:\.exe)?)\b", re.I), "T1105", "LOLBin download or PowerShell staging from batch", 24),
        ("Registry Run Persistence", re.compile(r"\breg\s+add\b.*\\Run\b", re.I), "T1547.001", "Batch registry Run key modification", 22),
    ],
    "javascript": [
        ("JS Dynamic Eval", re.compile(r"\b(?:eval|Function)\s*\(", re.I), "T1059.007", "Dynamic JavaScript code evaluation", 18),
        ("JS CharCode / Unescape Obfuscation", re.compile(r"\b(?:String\.fromCharCode|unescape|atob)\s*\(", re.I), "T1027", "Character-code or Base64 string deobfuscation", 16),
        ("WSH / ActiveX Automation", re.compile(r"\b(?:ActiveXObject|WScript\.Shell|MSXML2\.XMLHTTP|ADODB\.Stream)\b", re.I), "T1059.007", "Windows Script Host / ActiveX execution primitive", 26),
    ],
    "vbscript": [
        ("VBS Dynamic Execute", re.compile(r"\b(?:ExecuteGlobal|Execute)\b", re.I), "T1059.005", "Dynamic VBScript execution", 22),
        ("VBS COM / Shell Object", re.compile(r"\b(?:CreateObject|WScript\.Shell|Shell\.Application|ADODB\.Stream)\b", re.I), "T1059.005", "VBScript COM/Shell automation", 24),
        ("VBS Chr() Obfuscation", re.compile(r"(?:ChrW?\(\d+\)\s*[&+]\s*){3,}", re.I), "T1027", "Repeated Chr() string concatenation obfuscation", 18),
    ],
    "python": [
        ("Python Dynamic Exec/Marshal", re.compile(r"\b(?:exec|eval)\s*\(|marshal\.loads|pickle\.loads", re.I), "T1059.006", "Dynamic Python code or serialized object execution", 22),
        ("Python Compressed/Encoded Payload", re.compile(r"(?:zlib\.decompress|base64\.b64decode)\s*\(", re.I), "T1027", "Runtime payload decoding/decompression", 16),
        ("Python Ctypes Memory/API", re.compile(r"\bctypes\.(?:windll|CDLL)|VirtualAlloc", re.I), "T1055", "Native Windows API / shellcode invocation via ctypes", 26),
    ],
    "shell": [
        ("Shell Download & Pipe", re.compile(r"(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash)\b", re.I), "T1059.004", "Remote script download piped directly into shell", 28),
        ("Reverse Shell / DevTCP", re.compile(r"/dev/tcp/|nc\s+-e\s+|mkfifo\s+", re.I), "T1059.004", "Shell reverse-connection primitive", 28),
    ],
}

_SCRIPT_EXT_MAP = {
    ".ps1": "powershell", ".psm1": "powershell",
    ".bat": "batch", ".cmd": "batch",
    ".js": "javascript", ".jse": "javascript", ".hta": "javascript",
    ".vbs": "vbscript", ".vbe": "vbscript",
    ".py": "python",
    ".sh": "shell",
}


def _detect_script_language(path: Path, mime_type: str, text_head: str) -> str:
    ext = path.suffix.lower()
    if ext in _SCRIPT_EXT_MAP:
        return _SCRIPT_EXT_MAP[ext]
    m = (mime_type or "").lower()
    for lang in ("powershell", "batch", "javascript", "vbscript", "python", "shell"):
        if lang in m:
            return lang
    if text_head.startswith("#!") and "python" in text_head[:80].lower():
        return "python"
    if text_head.startswith("#!") and ("sh" in text_head[:80].lower() or "bash" in text_head[:80].lower()):
        return "shell"
    return "generic"


def analyze_script(path: Path, mime_type: str) -> Dict[str, Any]:
    """Bounded format-specific script parser with safe Base64/-EncodedCommand decoding."""
    warnings: List[str] = []
    truncated = False
    try:
        file_size = path.stat().st_size
        with open(path, "rb") as fh:
            raw = fh.read(SCRIPT_MAX_BYTES)
        if file_size > SCRIPT_MAX_BYTES:
            truncated = True
            warnings.append(f"Script read capped at {SCRIPT_MAX_BYTES:,} bytes")
    except Exception as exc:
        return {"is_script": False, "parse_warnings": [f"Read error: {type(exc).__name__}"]}

    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if len(lines) > SCRIPT_MAX_LINES:
        truncated = True
        lines = lines[:SCRIPT_MAX_LINES]
        text = "\n".join(lines)
        warnings.append(f"Script line scan capped at {SCRIPT_MAX_LINES:,} lines")

    lang = _detect_script_language(path, mime_type, text[:128])
    rules = _LANG_RULES.get(lang, [])

    hits: List[Dict[str, str]] = []
    risk_bonus = 0
    decoded_blobs: List[str] = []
    extra_ioc_strings: List[str] = []

    # Safe PowerShell -EncodedCommand decoding
    if lang == "powershell":
        for m in re.finditer(r"(?:-enc|-encodedcommand)\s+([A-Za-z0-9+/=]{16,})", text, re.I):
            if len(decoded_blobs) >= SCRIPT_MAX_B64_DECODES:
                break
            b64_tok = m.group(1)
            try:
                padded = b64_tok + "=" * ((4 - len(b64_tok) % 4) % 4)
                raw_dec = base64.b64decode(padded, validate=False)[:SCRIPT_MAX_B64_BYTES]
                dec_txt = raw_dec.decode("utf-16-le", errors="ignore").strip()
                if not dec_txt or dec_txt.count("\x00") > len(dec_txt) // 3:
                    dec_txt = raw_dec.decode("utf-8", errors="ignore").strip()
                if dec_txt:
                    decoded_blobs.append(dec_txt[:512])
                    extra_ioc_strings.append(dec_txt[:2048])
            except Exception:
                pass

    scan_blob = text + ("\n" + "\n".join(decoded_blobs) if decoded_blobs else "")
    for name, rx, tid, desc, weight in rules:
        m = rx.search(scan_blob)
        if m:
            hits.append({
                "indicator": name,
                "mitre_id": tid,
                "match": m.group(0)[:80],
                "reason": desc,
                "language": lang,
            })
            risk_bonus += weight

    # Tick / caret obfuscation density check
    obfuscation_markers = 0
    if lang == "powershell":
        obfuscation_markers = text.count("`")
    elif lang == "batch":
        obfuscation_markers = text.count("^")
    if obfuscation_markers >= 15:
        hits.append({
            "indicator": f"{lang.title()} Escape Obfuscation",
            "mitre_id": "T1027",
            "match": f"{obfuscation_markers} escape tokens",
            "reason": "High density of backtick/caret escape obfuscation characters",
            "language": lang,
        })
        risk_bonus += 15

    return {
        "is_script": lang != "generic",
        "language": lang,
        "line_count": len(lines),
        "decoded_command_count": len(decoded_blobs),
        "decoded_commands_preview": decoded_blobs[:3],
        "indicators": hits,
        "risk_bonus": min(60, risk_bonus),
        "truncated": truncated,
        "parse_warnings": warnings,
        "extra_ioc_strings": extra_ioc_strings,
    }
