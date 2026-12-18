"""Static analysis engine: hashes, MIME/filetype, PDF-aware entropy normalization,
hex-escaped PDF name decoding, /ObjStm unpacking, PE parsing, and Tier 0-3 scoring."""
from __future__ import annotations

import gzip
import re
import tempfile
import zipfile
import zlib
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List

import config
from utils.file_utils import (
    detect_file_info,
    entropy_chunks,
    extract_strings,
    file_entropy_profile,
    file_hashes,
    shannon_entropy,
)

SUSPICIOUS_APIS: Dict[str, str] = {
    "VirtualAlloc": "Dynamic memory allocation often used for shellcode buffers (T1055)",
    "VirtualAllocEx": "Remote process memory allocation — process injection (T1055.002)",
    "WriteProcessMemory": "Cross-process memory write — process injection (T1055.002)",
    "CreateRemoteThread": "Remote thread execution in target process (T1055.003)",
    "NtCreateThreadEx": "Low-level remote thread creation (T1055.003)",
    "QueueUserAPC": "APC injection primitive (T1055.004)",
    "LoadLibraryA": "Dynamic DLL resolution (T1129)",
    "LoadLibraryW": "Dynamic DLL resolution (T1129)",
    "GetProcAddress": "Runtime API resolution to evade static IAT inspection (T1129)",
    "WinExec": "Legacy command execution primitive (T1059)",
    "ShellExecuteA": "Shell execution / payload launch (T1059)",
    "ShellExecuteW": "Shell execution / payload launch (T1059)",
    "CreateProcessA": "Child process spawning (T1059)",
    "CreateProcessW": "Child process spawning (T1059)",
    "URLDownloadToFileA": "Direct payload download over HTTP/S (T1105)",
    "InternetOpenA": "WinINet network initialization (T1071.001)",
    "InternetReadFile": "HTTP C2 response read (T1071.001)",
    "HttpSendRequestA": "HTTP C2 beacon transmission (T1071.001)",
    "WinHttpOpen": "WinHTTP C2 communication (T1071.001)",
    "WSAStartup": "Raw Winsock networking (T1095)",
    "RegSetValueExA": "Registry modification / Run-key persistence (T1547.001)",
    "RegCreateKeyExA": "Registry key creation / persistence (T1547.001)",
    "SetWindowsHookExA": "Input/window hook installation — keylogging (T1056.001)",
    "GetAsyncKeyState": "Keyboard state polling — keylogging (T1056.001)",
    "CryptEncrypt": "Symmetric encryption — potential ransomware impact (T1486)",
    "BCryptEncrypt": "CNG encryption API (T1486)",
    "CryptGenRandom": "Cryptographic key/nonce generation",
    "OpenProcess": "Handle acquisition to external processes (T1057)",
    "Process32First": "Running process enumeration (T1057)",
    "IsDebuggerPresent": "User-mode anti-debugging check (T1622)",
    "CheckRemoteDebuggerPresent": "Remote debugger detection (T1622)",
    "NtQueryInformationProcess": "PEB/debugger inspection (T1622)",
    "GetTickCount": "Timing-based sandbox evasion (T1497.003)",
    "Sleep": "Delayed execution / sandbox timeout evasion (T1497.003)",
    "FindResourceA": "Embedded resource/payload extraction (T1027)",
    "LockResource": "Embedded resource/payload extraction (T1027)",
    "AdjustTokenPrivileges": "Access token privilege manipulation (T1134)",
    "OpenSCManagerA": "Service Control Manager access — service persistence (T1543.003)",
    "CreateServiceA": "Windows service installation (T1543.003)",
}

SCRIPT_SIGNATURES: List[tuple[str, re.Pattern[str], str, str]] = [
    ("Encoded PowerShell", re.compile(r"(?:-enc|-encodedcommand|FromBase64String)\b", re.I), "T1059.001", "Obfuscated/Base64 PowerShell command execution"),
    ("Invoke-Expression / IEX", re.compile(r"\b(?:Invoke-Expression|IEX)\b", re.I), "T1059.001", "Dynamic in-memory script evaluation"),
    ("Download Cradle", re.compile(r"(?:DownloadString|DownloadFile|Invoke-WebRequest|curl\s+http|wget\s+http|BitsTransfer)", re.I), "T1105", "Remote payload staging / download cradle"),
    ("AMSI / Defender Bypass", re.compile(r"(?:AmsiUtils|amsiInitFailed|Set-MpPreference|DisableRealtimeMonitoring)", re.I), "T1562.001", "Security control / AMSI tampering attempt"),
    ("WMI / Scheduled Task", re.compile(r"(?:schtasks|Register-ScheduledTask|Win32_Process|wmic\s+process)", re.I), "T1053.005", "Scheduled task or WMI execution/persistence"),
    ("COM / Script Shell", re.compile(r"(?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject|ActiveXObject)", re.I), "T1059.005", "Script host COM object automation"),
    ("Registry Run Persistence", re.compile(r"(?:CurrentVersion\\Run|New-ItemProperty.*Run)", re.I), "T1547.001", "Registry Run key persistence reference"),
    ("Credential / LSASS Access", re.compile(r"(?:lsass|sekurlsa|Mimikatz|SamAccountName|Invoke-Mimikatz)", re.I), "T1003.001", "Credential dumping / LSASS keyword"),
]

# Explicit PDF structural primitives: (key, regex, is_active_execution, weight, mitre_id, description)
PDF_PRIMITIVE_RULES: List[tuple[str, re.Pattern[str], bool, int, str, str]] = [
    ("/JavaScript",   re.compile(rb"/JavaScript\b"),   True,  30, "T1059.007", "Embedded JavaScript action in PDF"),
    ("/JS",           re.compile(rb"/JS\b"),           True,  20, "T1059.007", "Embedded JS code reference in PDF"),
    ("/OpenAction",   re.compile(rb"/OpenAction\b"),   True,  40, "T1204.002", "Automatic action triggered on PDF open"),
    ("/AA",           re.compile(rb"/AA\b"),           True,  40, "T1204.002", "Additional Actions trigger dictionary"),
    ("/Launch",       re.compile(rb"/Launch\b"),       True,  45, "T1204.002", "External process launch action in PDF"),
    ("/SubmitForm",   re.compile(rb"/SubmitForm\b"),   True,  40, "T1071.001", "External form submission action"),
    ("/GoToR",        re.compile(rb"/GoToR\b"),        True,  25, "T1204.002", "Remote Go-To document reference"),
    ("/EmbeddedFile", re.compile(rb"/EmbeddedFile\b"), True,  40, "T1027",     "Embedded file attachment inside PDF"),
    ("/URI",          re.compile(rb"/URI\b"),          False, 18, "T1071.001", "Hyperlink URI action in PDF"),
    ("/ObjStm",       re.compile(rb"/ObjStm\b"),       False,  0, "",          "Compressed object stream (unpacked for inspection)"),
]

KNOWN_PACKER_SECTIONS = {
    "UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".pebundle",
    "Themida", ".themida", ".vmp0", ".vmp1", ".vmp2",
    ".enigma1", ".enigma2", ".petite", ".nsp0", ".nsp1",
    ".mpress1", ".mpress2", ".RLPack", ".boom", ".y0da",
}

PDF_STREAM_RE = re.compile(rb"\bstream\r?\n([\s\S]*?)\r?\n?endstream")
PDF_HEX_NAME_RE = re.compile(rb"/[A-Za-z0-9_.\-]*#[0-9A-Fa-f]{2}[A-Za-z0-9_.\-#]*")
PDF_HEX_BYTE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
PDF_FILESPEC_RE = re.compile(rb"/(?:F|UF)\s*\(([^)]{1,180})\)")
PDF_URI_VAL_RE  = re.compile(rb"/URI\s*\(([^)]{4,512})\)")
COMPRESSED_FILTERS = (b"/FlateDecode", b"/DCTDecode", b"/JPXDecode", b"/LZWDecode", b"/CCITTFaxDecode")


def _decode_pdf_hex_name(token: bytes) -> str:
    """Decode PDF #XX hex escapes in a name token (e.g., /J#61vaScript -> /JavaScript)."""
    decoded = PDF_HEX_BYTE_RE.sub(lambda m: bytes([int(m.group(1), 16)]), token)
    return decoded.decode("latin-1", errors="replace")


def _decode_pdf_hex_names_in_bytes(buf: bytes) -> tuple[bytes, List[Dict[str, str]]]:
    """Return normalized bytes with #XX name escapes decoded, plus list of obfuscated tags."""
    obfuscated: List[Dict[str, str]] = []
    seen = set()

    def _repl(m: re.Match[bytes]) -> bytes:
        raw_tok = m.group(0)
        decoded_bytes = PDF_HEX_BYTE_RE.sub(lambda bm: bytes([int(bm.group(1), 16)]), raw_tok)
        raw_s = raw_tok.decode("latin-1", errors="replace")
        dec_s = decoded_bytes.decode("latin-1", errors="replace")
        key = (raw_s, dec_s)
        if key not in seen:
            seen.add(key)
            obfuscated.append({"raw": raw_s, "decoded": dec_s})
        return decoded_bytes

    norm = PDF_HEX_NAME_RE.sub(_repl, buf)
    return norm, obfuscated


def _extract_printable_from_bytes(blob: bytes, min_len: int = 6) -> List[str]:
    out: List[str] = []
    cur = bytearray()
    for b in blob:
        if 32 <= b < 127:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append(cur.decode("ascii", errors="replace"))
            cur.clear()
    if len(cur) >= min_len:
        out.append(cur.decode("ascii", errors="replace"))
    return out


def _analyze_pdf(path: Path, raw_entropy: float) -> Dict[str, Any]:
    """Parse PDF structure, unpack /ObjStm, decode #XX names, and separate stream vs structural entropy."""
    data = path.read_bytes()[:8 * 1024 * 1024]

    structural_only_parts: List[bytes] = []  # outside all streams (for structural tag scanning & structural entropy)
    unpacked_objstm_parts: List[bytes] = []  # decompressed /ObjStm payloads
    extra_ioc_strings: List[str] = []

    last_end = 0
    flate_count = 0
    dct_count = 0
    excluded_compressed = 0
    objstm_unpacked = 0
    high_entropy_active_streams: List[str] = []
    embedded_exe_magic = False

    for m in PDF_STREAM_RE.finditer(data):
        # Text/objects strictly outside `stream ... endstream`
        structural_only_parts.append(data[last_end:m.start(1)])
        stream_bytes = m.group(1)
        win_start = max(0, m.start() - 1024)
        obj_pos = data.rfind(b"obj", win_start, m.start())
        dict_start = obj_pos if obj_pos != -1 else data.rfind(b"<<", win_start, m.start())
        if dict_start == -1:
            dict_start = max(0, m.start() - 512)
        dict_window = data[dict_start:m.start()]

        is_std_compressed = any(flt in dict_window for flt in COMPRESSED_FILTERS)
        is_objstm = b"/ObjStm" in dict_window
        is_embedded = b"/EmbeddedFile" in dict_window
        is_js_stream = b"/JavaScript" in dict_window or b"/JS" in dict_window

        if b"/FlateDecode" in dict_window:
            flate_count += 1
        if b"/DCTDecode" in dict_window:
            dct_count += 1

        # Unpack /ObjStm streams (and /EmbeddedFile if compressed) so hidden tags/IOCs are exposed
        payload_bytes = stream_bytes
        if b"/FlateDecode" in dict_window and (is_objstm or is_embedded or is_js_stream):
            try:
                payload_bytes = zlib.decompress(stream_bytes)[:1024 * 1024]
                if is_objstm:
                    objstm_unpacked += 1
            except Exception:
                payload_bytes = stream_bytes

        if is_objstm:
            unpacked_objstm_parts.append(payload_bytes)
            extra_ioc_strings.extend(_extract_printable_from_bytes(payload_bytes))
        elif is_embedded or is_js_stream:
            extra_ioc_strings.extend(_extract_printable_from_bytes(payload_bytes))
            s_ent = shannon_entropy(stream_bytes)
            if s_ent >= 7.2 and len(stream_bytes) >= 256:
                high_entropy_active_streams.append(
                    f"High-entropy active PDF stream ({round(s_ent, 2)}/8.0, {len(stream_bytes)} B)"
                )
            if payload_bytes.lstrip().startswith((b"MZ", b"\x7fELF")):
                embedded_exe_magic = True
        elif is_std_compressed:
            excluded_compressed += 1
        else:
            # Uncompressed page content streams (BT..ET) stay out of structural_only_parts
            # so benign prose explaining "/OpenAction" doesn't spoof structural triggers,
            # while URI strings inside content streams are still caught by ioc_engine.
            pass

        last_end = m.end(1)

    structural_only_parts.append(data[last_end:])

    # Structural bytes = PDF object dictionaries + unpacked /ObjStm contents (no page prose, no font/image streams)
    raw_structural_bytes = b"\n".join(structural_only_parts + unpacked_objstm_parts)
    structural_entropy = round(shannon_entropy(raw_structural_bytes), 4) if raw_structural_bytes else raw_entropy

    # Decode hex-escaped PDF names (#61 -> a) on structural dictionaries/unpacked /ObjStm
    norm_structural_bytes, hex_obfuscated_tags = _decode_pdf_hex_names_in_bytes(raw_structural_bytes)

    # Track counts: distinguish direct tags vs decoded obfuscated tags
    primitives: Dict[str, int] = {}
    active_hits: List[Dict[str, str]] = []

    embedded_names = [
        fn.decode("latin-1", errors="replace")
        for fn in PDF_FILESPEC_RE.findall(norm_structural_bytes)
    ]
    uri_values = [
        u.decode("latin-1", errors="replace")
        for u in PDF_URI_VAL_RE.findall(norm_structural_bytes)
    ]
    extra_ioc_strings.extend(uri_values)

    for name, rx, is_active, _wt, tid, desc in PDF_PRIMITIVE_RULES:
        cnt = len(rx.findall(norm_structural_bytes))
        if cnt > 0:
            primitives[name] = cnt
            if is_active:
                detail = f"{name} (x{cnt})"
                if name == "/EmbeddedFile" and embedded_names:
                    detail = f"{name}: {', '.join(embedded_names[:3])}"
                active_hits.append({
                    "indicator": f"PDF {name}",
                    "mitre_id": tid,
                    "match": detail,
                    "reason": desc,
                })

    for obf in hex_obfuscated_tags:
        active_hits.append({
            "indicator": "Hex-Obfuscated PDF Tag",
            "mitre_id": "T1027",
            "match": f"{obf['raw']} -> {obf['decoded']}",
            "reason": "Hex-escaped PDF name token used to evade naive signature matching",
        })

    has_xref = (b"xref" in raw_structural_bytes) or (b"/XRef" in raw_structural_bytes)
    has_eof = b"%%EOF" in raw_structural_bytes[-2048:]
    malformed_xref = not has_xref or not has_eof
    encrypted = b"/Encrypt" in norm_structural_bytes

    structural_anomalies: List[str] = list(high_entropy_active_streams)
    if malformed_xref:
        structural_anomalies.append("Malformed or missing PDF XREF/EOF trailer")
    if encrypted:
        structural_anomalies.append("Encrypted PDF stream (/Encrypt dictionary)")
    if hex_obfuscated_tags:
        structural_anomalies.append(
            f"Hex-obfuscated PDF tags ({', '.join(t['raw'] for t in hex_obfuscated_tags[:3])})"
        )
    if embedded_exe_magic:
        structural_anomalies.append("Executable magic bytes inside embedded PDF stream")
    if any(p in primitives for p in ("/Launch", "/JavaScript", "/JS", "/OpenAction", "/AA")):
        structural_anomalies.append("Active execution/launch dictionary in PDF")

    return {
        "is_pdf": True,
        "raw_entropy": raw_entropy,
        "structural_entropy": structural_entropy,
        "entropy_profile": entropy_chunks(raw_structural_bytes) if raw_structural_bytes else [],
        "compressed_streams": {
            "flate_decode": flate_count,
            "dct_decode": dct_count,
            "total_excluded": excluded_compressed,
            "objstm_unpacked": objstm_unpacked,
        },
        "primitives": primitives,
        "hex_obfuscated_tags": hex_obfuscated_tags,
        "embedded_filenames": embedded_names,
        "uri_targets": uri_values,
        "active_hits": active_hits,
        "malformed_xref": malformed_xref,
        "encrypted": encrypted,
        "embedded_executable": embedded_exe_magic,
        "high_entropy_active_streams": high_entropy_active_streams,
        "structural_anomalies": structural_anomalies,
        "extra_ioc_strings": extra_ioc_strings,
    }


def _analyze_ooxml(path: Path, raw_entropy: float) -> Dict[str, Any]:
    """Inspect OOXML ZIP archives (.docx/.xlsx/.pptx) for macros rather than zip entropy."""
    has_vba = False
    has_external_rels = False
    entry_count = 0
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            entry_count = len(names)
            has_vba = any("vbaProject.bin" in n for n in names)
            for n in names:
                if n.endswith(".rels"):
                    rel_txt = zf.read(n).decode("utf-8", errors="ignore")
                    if 'TargetMode="External"' in rel_txt:
                        has_external_rels = True
    except Exception:
        pass
    return {
        "is_ooxml": True,
        "raw_entropy": raw_entropy,
        "structural_entropy": 4.8 if not has_vba else 6.4,
        "entry_count": entry_count,
        "has_vba_macros": has_vba,
        "has_external_rels": has_external_rels,
        "structural_anomalies": (
            (["VBA macro project (vbaProject.bin)"] if has_vba else [])
            + (["External template/relationship target"] if has_external_rels else [])
        ),
    }


def _safe_pe(path: Path) -> Dict[str, Any]:
    """Best-effort PE header parsing; returns {} for non-PE files."""
    try:
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
        ])
    except Exception:
        return {}

    sections = []
    for s in pe.sections:
        try:
            name = s.Name.decode(errors="ignore").rstrip("\x00") or "?"
        except Exception:
            name = "?"
        chars = int(s.Characteristics)
        is_exec = bool(chars & 0x20000000)
        is_write = bool(chars & 0x80000000)
        sections.append({
            "name": name,
            "virtual_size": int(s.Misc_VirtualSize),
            "raw_size": int(s.SizeOfRawData),
            "entropy": round(s.get_entropy(), 4),
            "characteristics": hex(chars),
            "rwx": is_exec and is_write,
        })

    imports: List[Dict[str, Any]] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="ignore") if entry.dll else "?"
            funcs = [imp.name.decode(errors="ignore") for imp in entry.imports if imp.name]
            imports.append({"dll": dll, "functions": funcs})

    exports: List[str] = []
    if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if exp.name:
                exports.append(exp.name.decode(errors="ignore"))

    arch = {
        0x14C: "x86",
        0x8664: "x86_64",
        0x1C0: "ARM",
        0xAA64: "ARM64",
    }.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))

    return {
        "is_pe": True,
        "arch": arch,
        "is_dll": bool(pe.is_dll()),
        "is_exe": bool(pe.is_exe()),
        "is_driver": bool(pe.is_driver()),
        "timestamp": int(pe.FILE_HEADER.TimeDateStamp),
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "entry_point": hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),
        "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
        "section_count": len(sections),
        "sections": sections,
        "imports": imports,
        "exports": exports,
        "import_dll_count": len(imports),
        "import_func_count": sum(len(i["functions"]) for i in imports),
    }


def _suspicious_api_hits(pe_info: Dict[str, Any], strings: List[str], is_document: bool) -> List[Dict[str, str]]:
    seen: Dict[str, str] = {}
    for entry in pe_info.get("imports", []):
        for fn in entry.get("functions", []):
            if fn in SUSPICIOUS_APIS and fn not in seen:
                seen[fn] = SUSPICIOUS_APIS[fn]
    if not is_document:
        for s in strings:
            for api, reason in SUSPICIOUS_APIS.items():
                if api in s and api not in seen:
                    seen[api] = f"{reason} [string reference]"
                    if len(seen) >= 32:
                        break
            if len(seen) >= 32:
                break
    return [{"api": k, "reason": v} for k, v in seen.items()]


def _script_behavior_hits(strings: List[str], is_document: bool) -> List[Dict[str, str]]:
    if is_document:
        return []
    blob = "\n".join(strings)
    hits: List[Dict[str, str]] = []
    for name, regex, tid, desc in SCRIPT_SIGNATURES:
        m = regex.search(blob)
        if m:
            hits.append({
                "indicator": name,
                "mitre_id": tid,
                "match": m.group(0)[:80],
                "reason": desc,
            })
    return hits


def _packer_hints(pe_info: Dict[str, Any]) -> List[str]:
    hints: List[str] = []
    for sec in pe_info.get("sections", []):
        if sec["name"] in KNOWN_PACKER_SECTIONS:
            hints.append(f"Packer section detected: {sec['name']}")
        if sec["entropy"] >= 7.2 and sec["raw_size"] > 4096:
            hints.append(f"High-entropy section: {sec['name']} ({sec['entropy']})")
        if sec.get("rwx"):
            hints.append(f"RWX (readable+writable+executable) section: {sec['name']}")
    return hints


ARCHIVE_MAX_DEPTH = 3
ARCHIVE_MAX_FILES = 60
ARCHIVE_MAX_TOTAL_BYTES = 48 * 1024 * 1024
ARCHIVE_MAX_SINGLE_BYTES = 24 * 1024 * 1024
ARCHIVE_SANDBOX_PASSWORDS = (None, b"infected", b"malware", b"virus")


def _safe_entry_name(raw_name: str) -> str:
    parts = [p for p in PurePosixPath(raw_name.replace("\\", "/")).parts if p not in ("", ".", "..", "/")]
    return "/".join(parts) or "entry.bin"


def _read_zip_entry(zf: zipfile.ZipFile, info: zipfile.ZipInfo) -> tuple[bytes | None, str, bool, str | None]:
    """Read a ZipInfo entry and return (data, status, was_encrypted, error_reason)."""
    is_flag_enc = bool(info.flag_bits & 0x1)
    is_aes = info.compress_type == 99

    if is_aes:
        return (
            None,
            "encrypted",
            True,
            f"WinZip AES encrypted entry (compress_type=99, flags={hex(info.flag_bits)}) — unsupported by stdlib zipfile",
        )

    if is_flag_enc and not config.ARCHIVE_TRY_SANDBOX_PASSWORDS:
        return (
            None,
            "encrypted",
            True,
            f"Encrypted / password-protected entry (flags={hex(info.flag_bits)}; sandbox password auto-try disabled)",
        )

    pwds = ARCHIVE_SANDBOX_PASSWORDS if config.ARCHIVE_TRY_SANDBOX_PASSWORDS else (None,)
    for pwd in pwds:
        try:
            return zf.read(info, pwd=pwd), "ok", (pwd is not None or is_flag_enc), None
        except RuntimeError as exc:
            msg = str(exc).lower()
            if "encrypted" in msg or "password" in msg:
                continue
            return None, "corrupt", is_flag_enc, f"{type(exc).__name__}: {exc}"
        except NotImplementedError as exc:
            if is_flag_enc or is_aes:
                return None, "encrypted", True, f"{type(exc).__name__}: {exc}"
            return None, "unsupported_compression", False, f"{type(exc).__name__}: {exc}"
        except (zipfile.BadZipFile, zlib.error, EOFError) as exc:
            return None, "corrupt", is_flag_enc, f"{type(exc).__name__}: {exc}"
        except Exception as exc:
            return None, "corrupt", is_flag_enc, f"{type(exc).__name__}: {exc}"

    return None, "encrypted", True, "Encrypted / password-protected entry (sandbox passwords failed)"


def _analyze_archive(
    path: Path,
    mime_type: str,
    raw_entropy: float,
    depth: int,
    budget: Dict[str, int],
    prefix: str = "",
) -> Dict[str, Any]:
    """Recursively unpack ZIP/JAR/APK/GZIP archives up to depth 3 with zip-bomb caps."""
    children: List[Dict[str, Any]] = []
    extra_ioc_strings: List[str] = []
    warnings: List[str] = []
    unscanned_entries: List[Dict[str, Any]] = []
    has_encrypted = False
    has_unscanned = False
    max_depth_seen = depth + 1

    # (clean_name, data, size, status, was_enc, err)
    entries: List[tuple[str, bytes | None, int, str, bool, str | None]] = []

    if mime_type == "application/gzip":
        try:
            with gzip.open(path, "rb") as gz:
                raw = gz.read(ARCHIVE_MAX_SINGLE_BYTES + 1)
            if len(raw) > ARCHIVE_MAX_SINGLE_BYTES:
                reason = "GZIP payload exceeded 24 MB safety cap"
                warnings.append(reason)
                entries.append((path.stem or "payload.bin", None, len(raw), "skipped_limit", False, reason))
            else:
                entries.append((path.stem or "payload.bin", raw, len(raw), "ok", False, None))
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
            warnings.append(f"GZIP extraction failed: {reason}")
            entries.append((path.stem or "payload.bin", None, path.stat().st_size, "corrupt", False, reason))
    elif zipfile.is_zipfile(path):
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    clean_name = _safe_entry_name(info.filename)
                    if budget["files"] >= ARCHIVE_MAX_FILES:
                        reason = f"Archive entry limit ({ARCHIVE_MAX_FILES}) reached"
                        warnings.append(reason)
                        entries.append((clean_name, None, info.file_size, "skipped_limit", False, reason))
                        break
                    if info.file_size > ARCHIVE_MAX_SINGLE_BYTES or budget["bytes"] + info.file_size > ARCHIVE_MAX_TOTAL_BYTES:
                        reason = f"Zip-bomb / size cap exceeded ({info.file_size:,} B)"
                        warnings.append(f"Skipped {clean_name}: {reason}")
                        entries.append((clean_name, None, info.file_size, "skipped_limit", False, reason))
                        continue
                    data, status, was_enc, err = _read_zip_entry(zf, info)
                    if data is None:
                        if was_enc or status == "encrypted":
                            has_encrypted = True
                        entries.append((clean_name, None, info.file_size, status, was_enc, err))
                    else:
                        if len(data) > ARCHIVE_MAX_SINGLE_BYTES or budget["bytes"] + len(data) > ARCHIVE_MAX_TOTAL_BYTES:
                            reason = "Unpacked size exceeded safety cap"
                            warnings.append(f"Skipped {clean_name}: {reason}")
                            entries.append((clean_name, None, len(data), "skipped_limit", was_enc, reason))
                            continue
                        budget["bytes"] += len(data)
                        entries.append((clean_name, data, len(data), "ok", was_enc, None))
                    budget["files"] += 1
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
            warnings.append(f"ZIP inspection failed: {reason}")
            has_unscanned = True
            unscanned_entries.append({"path": path.name, "size_bytes": path.stat().st_size, "status": "corrupt", "reason": reason})
    else:
        reason = f"Archive format ({mime_type}) cannot be unpacked by stdlib zip/gzip"
        warnings.append(reason)
        has_unscanned = True
        unscanned_entries.append({"path": path.name, "size_bytes": path.stat().st_size, "status": "unsupported_compression", "reason": reason})

    for clean_name, data, sz, status, was_enc, err in entries:
        display_path = f"{prefix}{clean_name}"
        if data is None:
            has_unscanned = True
            unscanned_entries.append({
                "path": display_path,
                "size_bytes": int(sz),
                "status": status,
                "reason": err or status,
            })
            children.append({
                "path": display_path,
                "depth": depth + 1,
                "extraction_status": status,
                "filetype": "Encrypted archive entry" if status == "encrypted" else f"Unscanned ({status})",
                "mime_type": "application/octet-stream",
                "sha256": None,
                "size_bytes": int(sz),
                "entropy": None,
                "static_risk_score": None,
                "suspicious_apis": [],
                "script_indicators": [],
                "packer_hints": [],
                "encrypted": bool(was_enc),
                "error": err,
            })
            continue

        suffix = Path(clean_name).suffix
        with tempfile.NamedTemporaryFile(suffix=suffix, delete=False) as tf:
            tf.write(data)
            tmp_path = Path(tf.name)
        try:
            child_res = analyze(tmp_path, _depth=depth + 1, _budget=budget, _prefix=f"{display_path} -> ")
        finally:
            tmp_path.unlink(missing_ok=True)

        extra_ioc_strings.extend(child_res.pop("extra_ioc_strings", []))
        if not child_res.get("is_archive"):
            extra_ioc_strings.extend(child_res.get("strings_sample", []))

        nested_archive = child_res.get("archive")
        if nested_archive and nested_archive.get("children"):
            max_depth_seen = max(max_depth_seen, int(nested_archive.get("max_depth_reached", depth + 2)))
            has_encrypted = has_encrypted or bool(nested_archive.get("has_encrypted_entries"))
            has_unscanned = has_unscanned or bool(nested_archive.get("has_unscanned_entries"))
            unscanned_entries.extend(nested_archive.get("unscanned_entries", []))
            warnings.extend(nested_archive.get("zip_bomb_warnings", []))
            children.extend(nested_archive["children"])
        else:
            children.append({
                "path": display_path,
                "depth": depth + 1,
                "extraction_status": "ok",
                "filetype": child_res.get("filetype"),
                "mime_type": child_res.get("mime_type"),
                "sha256": (child_res.get("hashes") or {}).get("sha256"),
                "size_bytes": int(child_res.get("size_bytes", sz)),
                "entropy": child_res.get("entropy"),
                "static_risk_score": child_res.get("static_risk_score"),
                "suspicious_apis": child_res.get("suspicious_apis", []),
                "script_indicators": child_res.get("script_indicators", []),
                "packer_hints": child_res.get("packer_hints", []),
                "pe": child_res.get("pe") or {},
                "pdf": child_res.get("pdf") or {},
                "ooxml": child_res.get("ooxml") or {},
                "encrypted": bool(was_enc),
                "_static": child_res,
            })

    scanned_entropies = [float(c["entropy"]) for c in children if c.get("entropy") is not None]
    max_child_entropy = round(max(scanned_entropies), 4) if scanned_entropies else None
    return {
        "is_archive": True,
        "depth": depth,
        "max_depth_reached": max_depth_seen,
        "total_entries": len(entries),
        "leaf_count": len(children),
        "scanned_count": sum(1 for c in children if c.get("extraction_status") == "ok"),
        "unscanned_count": sum(1 for c in children if c.get("extraction_status") != "ok"),
        "outer_entropy": raw_entropy,
        "raw_entropy": raw_entropy,
        "max_child_entropy": max_child_entropy,
        "has_encrypted_entries": has_encrypted,
        "has_unscanned_entries": has_unscanned,
        "unscanned_entries": unscanned_entries,
        "zip_bomb_warnings": warnings,
        "children": children,
        "extra_ioc_strings": extra_ioc_strings,
    }


def analyze(
    path: Path,
    *,
    _depth: int = 0,
    _budget: Dict[str, int] | None = None,
    _prefix: str = "",
) -> Dict[str, Any]:
    path = Path(path)
    filetype, mime_type = detect_file_info(path)
    entropy_data = file_entropy_profile(path)
    raw_entropy = float(entropy_data["overall"])

    is_pdf = mime_type == "application/pdf"
    is_ooxml = "officedocument" in mime_type or "macroEnabled" in mime_type
    is_ole = mime_type == "application/x-ole-storage"
    is_archive = mime_type in ("application/zip", "application/gzip", "application/vnd.rar", "application/x-7z-compressed")
    is_document = is_pdf or is_ooxml or is_ole

    if _budget is None:
        _budget = {"files": 0, "bytes": 0}

    archive_info: Dict[str, Any] = {}
    extra_ioc_strings: List[str] = []

    if is_archive and _depth < ARCHIVE_MAX_DEPTH:
        archive_info = _analyze_archive(path, mime_type, raw_entropy, _depth, _budget, _prefix)
        extra_ioc_strings.extend(archive_info.pop("extra_ioc_strings", []))
        strings: List[str] = []
    elif is_archive:
        archive_info = {
            "is_archive": True,
            "depth": _depth,
            "max_depth_reached": _depth,
            "total_entries": 0,
            "leaf_count": 0,
            "scanned_count": 0,
            "unscanned_count": 1,
            "outer_entropy": raw_entropy,
            "raw_entropy": raw_entropy,
            "max_child_entropy": None,
            "has_encrypted_entries": False,
            "has_unscanned_entries": True,
            "unscanned_entries": [{"path": path.name, "size_bytes": path.stat().st_size, "status": "skipped_limit", "reason": f"Max recursion depth ({ARCHIVE_MAX_DEPTH}) reached"}],
            "zip_bomb_warnings": [f"Max archive recursion depth ({ARCHIVE_MAX_DEPTH}) reached"],
            "children": [],
        }
        strings = []
    else:
        strings = extract_strings(path)

    pe_info = {} if (is_document or is_archive) else _safe_pe(path)
    pdf_info = _analyze_pdf(path, raw_entropy) if is_pdf else {}
    ooxml_info = _analyze_ooxml(path, raw_entropy) if is_ooxml else {}

    if pdf_info:
        extra_ioc_strings.extend(pdf_info.pop("extra_ioc_strings", []))

    suspicious_apis = [] if is_archive else _suspicious_api_hits(pe_info, strings, is_document=is_document)
    script_hits = [] if is_archive else _script_behavior_hits(strings, is_document=is_document)

    if pdf_info:
        script_hits.extend(pdf_info.get("active_hits", []))
    if ooxml_info.get("has_vba_macros"):
        script_hits.append({
            "indicator": "Office VBA Macros",
            "mitre_id": "T1204.002",
            "match": "vbaProject.bin",
            "reason": "Embedded VBA macro project inside OOXML document",
        })

    packer_hints = _packer_hints(pe_info)

    # Propagate unpacked child findings into outer archive
    if archive_info and archive_info.get("children"):
        seen_api = set()
        for child in archive_info["children"]:
            cname = child["path"]
            for a in child.get("suspicious_apis", []):
                if a["api"] not in seen_api:
                    seen_api.add(a["api"])
                    suspicious_apis.append({
                        "api": a["api"],
                        "reason": f"{a['reason']} [in {cname}]",
                    })
            for s in child.get("script_indicators", []):
                script_hits.append({
                    **s,
                    "match": f"{s['match']} [{cname}]",
                })
            for ph in child.get("packer_hints", []):
                packer_hints.append(f"{ph} [in {cname}]")

    if pdf_info:
        effective_entropy = pdf_info["structural_entropy"]
        displayed_chunks = pdf_info["entropy_profile"] or entropy_data["chunks"]
    elif ooxml_info:
        effective_entropy = ooxml_info["structural_entropy"]
        displayed_chunks = entropy_data["chunks"]
    elif archive_info:
        # Exclude outer archive compression; reflect unpacked inner child entropy (None if unscanned)
        effective_entropy = archive_info.get("max_child_entropy")
        children = archive_info.get("children") or []
        worst_child = max(
            children,
            key=lambda c: (c.get("static_risk_score") if c.get("static_risk_score") is not None else -1),
            default=None,
        )
        if worst_child and worst_child.get("_static"):
            displayed_chunks = worst_child["_static"].get("entropy_profile") or []
        else:
            displayed_chunks = [
                {"offset_pct": round((i / max(1, len(children))) * 100, 1), "entropy": c.get("entropy")}
                for i, c in enumerate(children)
                if c.get("entropy") is not None
            ]
    else:
        effective_entropy = raw_entropy
        displayed_chunks = entropy_data["chunks"]

    # Risk scoring aligned with Tier 0-3 Matrix
    score = 0
    if archive_info:
        children = archive_info.get("children") or []
        scanned_scores = [int(c["static_risk_score"]) for c in children if c.get("static_risk_score") is not None]
        score = max(scanned_scores, default=0)
        if archive_info.get("has_unscanned_entries") or archive_info.get("has_encrypted_entries"):
            score = max(score, 50)
        if archive_info.get("zip_bomb_warnings"):
            score = max(score, 50)
    elif pdf_info:
        prims = pdf_info["primitives"]
        for name, _rx, _act, wt, _tid, _desc in PDF_PRIMITIVE_RULES:
            if name in prims:
                score += wt
        if pdf_info.get("hex_obfuscated_tags"):
            score += min(45, 40 + (len(pdf_info["hex_obfuscated_tags"]) - 1) * 5)
        if pdf_info.get("malformed_xref"):
            score += 18
        if pdf_info.get("encrypted"):
            score += 12
        if pdf_info.get("embedded_executable"):
            score += 35
        if pdf_info.get("high_entropy_active_streams"):
            score += 20
        if effective_entropy >= 7.2:
            score += 15
    elif is_ooxml:
        if ooxml_info.get("has_vba_macros"):
            score += 45
        if ooxml_info.get("has_external_rels"):
            score += 25
    else:
        score += min(40, len(suspicious_apis) * 5)
        score += min(45, len(script_hits) * 14)
        score += 15 if raw_entropy >= 7.2 else 0
        score += 15 if packer_hints else 0
        if pe_info.get("is_driver"):
            score += 10
        if pe_info.get("is_dll") and len(pe_info.get("exports", [])) == 0:
            score += 5

    return {
        "filename": path.name,
        "size_bytes": path.stat().st_size,
        "filetype": filetype,
        "mime_type": mime_type,
        "is_document": is_document,
        "is_archive": is_archive,
        "hashes": file_hashes(path),
        "entropy": effective_entropy,
        "outer_entropy": raw_entropy,
        "raw_entropy": raw_entropy,
        "entropy_profile": displayed_chunks,
        "strings_sample": strings[:200],
        "extra_ioc_strings": extra_ioc_strings,
        "string_count": len(strings),
        "pe": pe_info,
        "pdf": pdf_info,
        "ooxml": ooxml_info,
        "archive": archive_info,
        "suspicious_apis": suspicious_apis,
        "script_indicators": script_hits,
        "packer_hints": packer_hints,
        "static_risk_score": min(100, score),
    }
