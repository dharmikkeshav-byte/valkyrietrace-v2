"""Static analysis engine: hashes, MIME/filetype, PDF-aware entropy normalization,
hex-escaped PDF name decoding, /ObjStm unpacking, PE parsing, and Tier 0-3 scoring."""
from __future__ import annotations

import gzip
import re
import tempfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Dict, List

import config
from analyzers.format_parsers import (
    analyze_elf as _analyze_elf,
    analyze_ole as _analyze_ole,
    analyze_script as _analyze_script,
)
from utils.file_utils import (
    SCRIPT_EXTENSIONS,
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
    "VirtualProtect": "Memory page protection change (T1055)",
    "VirtualProtectEx": "Cross-process memory protection change (T1055.002)",
    "WriteProcessMemory": "Cross-process memory write — process injection (T1055.002)",
    "CreateRemoteThread": "Remote thread execution in target process (T1055.003)",
    "CreateRemoteThreadEx": "Extended remote thread execution (T1055.003)",
    "NtCreateThreadEx": "Low-level remote thread creation (T1055.003)",
    "QueueUserAPC": "APC injection primitive (T1055.004)",
    "NtUnmapViewOfSection": "Section unmapping — process hollowing primitive (T1055.012)",
    "GetThreadContext": "Thread context read — hollowing/hijacking primitive (T1055)",
    "SetThreadContext": "Thread context overwrite — hollowing/hijacking primitive (T1055)",
    "ResumeThread": "Suspended thread resumption (T1055.012)",
    "LoadLibraryA": "Dynamic DLL resolution (T1129)",
    "LoadLibraryW": "Dynamic DLL resolution (T1129)",
    "GetProcAddress": "Runtime API resolution to evade static IAT inspection (T1129)",
    "WinExec": "Legacy command execution primitive (T1059)",
    "ShellExecuteA": "Shell execution / payload launch (T1059)",
    "ShellExecuteW": "Shell execution / payload launch (T1059)",
    "CreateProcessA": "Child process spawning (T1059)",
    "CreateProcessW": "Child process spawning (T1059)",
    "URLDownloadToFileA": "Direct payload download over HTTP/S (T1105)",
    "URLDownloadToFileW": "Direct payload download over HTTP/S (T1105)",
    "InternetOpenA": "WinINet network initialization (T1071.001)",
    "InternetOpenW": "WinINet network initialization (T1071.001)",
    "InternetReadFile": "HTTP C2 response read (T1071.001)",
    "HttpSendRequestA": "HTTP C2 beacon transmission (T1071.001)",
    "HttpSendRequestW": "HTTP C2 beacon transmission (T1071.001)",
    "WinHttpOpen": "WinHTTP C2 communication (T1071.001)",
    "WSAStartup": "Raw Winsock networking (T1095)",
    "RegSetValueExA": "Registry modification / Run-key persistence (T1547.001)",
    "RegSetValueExW": "Registry modification / Run-key persistence (T1547.001)",
    "RegCreateKeyExA": "Registry key creation / persistence (T1547.001)",
    "RegCreateKeyExW": "Registry key creation / persistence (T1547.001)",
    "SetWindowsHookExA": "Input/window hook installation — keylogging (T1056.001)",
    "SetWindowsHookExW": "Input/window hook installation — keylogging (T1056.001)",
    "GetAsyncKeyState": "Keyboard state polling — keylogging (T1056.001)",
    "CryptEncrypt": "Symmetric encryption — potential ransomware impact (T1486)",
    "CryptDecrypt": "Symmetric decryption primitive (T1140)",
    "BCryptEncrypt": "CNG encryption API (T1486)",
    "CryptGenRandom": "Cryptographic key/nonce generation",
    "OpenProcess": "Handle acquisition to external processes (T1057)",
    "OpenProcessToken": "Process token inspection/manipulation (T1134)",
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
    "OpenSCManagerW": "Service Control Manager access — service persistence (T1543.003)",
    "CreateServiceA": "Windows service installation (T1543.003)",
    "CreateServiceW": "Windows service installation (T1543.003)",
}

API_COMBINATIONS: List[Dict[str, Any]] = [
    {
        "name": "Process Injection Cluster",
        "mitre_id": "T1055.002",
        "description": "Remote allocation + cross-process write + remote thread/APC execution APIs",
        "groups": [
            {"VirtualAllocEx", "VirtualProtectEx"},
            {"WriteProcessMemory"},
            {"CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC"},
        ],
    },
    {
        "name": "Process Hollowing Cluster",
        "mitre_id": "T1055.012",
        "description": "Process creation + section unmapping + thread context/resume APIs",
        "groups": [
            {"CreateProcessA", "CreateProcessW"},
            {"NtUnmapViewOfSection"},
            {"SetThreadContext", "ResumeThread", "WriteProcessMemory"},
        ],
    },
    {
        "name": "Dynamic API Resolution Cluster",
        "mitre_id": "T1129",
        "description": "Combined LoadLibrary + GetProcAddress runtime symbol resolution",
        "groups": [
            {"LoadLibraryA", "LoadLibraryW"},
            {"GetProcAddress"},
        ],
    },
    {
        "name": "Download & Execute Cluster",
        "mitre_id": "T1105",
        "description": "Network download/HTTP APIs paired with process/shell launch APIs",
        "groups": [
            {"URLDownloadToFileA", "URLDownloadToFileW", "InternetOpenA", "InternetOpenW", "WinHttpOpen"},
            {"CreateProcessA", "CreateProcessW", "ShellExecuteA", "ShellExecuteW", "WinExec"},
        ],
    },
    {
        "name": "Keylogging Input Hook Cluster",
        "mitre_id": "T1056.001",
        "description": "Hook installation combined with keyboard state polling",
        "groups": [
            {"SetWindowsHookExA", "SetWindowsHookExW"},
            {"GetAsyncKeyState"},
        ],
    },
    {
        "name": "Windows Service Persistence Cluster",
        "mitre_id": "T1543.003",
        "description": "SCM handle acquisition paired with service creation",
        "groups": [
            {"OpenSCManagerA", "OpenSCManagerW"},
            {"CreateServiceA", "CreateServiceW"},
        ],
    },
]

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

PDF_OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b([\s\S]*?)\bendobj\b")
PDF_STREAM_RE = re.compile(rb"\bstream\r?\n([\s\S]*?)\r?\n?endstream")
PDF_HEX_NAME_RE = re.compile(rb"/[A-Za-z0-9_.\-]*#[0-9A-Fa-f]{2}[A-Za-z0-9_.\-#]*")
PDF_HEX_BYTE_RE = re.compile(rb"#([0-9A-Fa-f]{2})")
PDF_FILESPEC_RE = re.compile(rb"/(?:F|UF)\s*\(([^)]{1,180})\)")
PDF_URI_VAL_RE  = re.compile(rb"/URI\s*\(([^)]{4,512})\)")
COMPRESSED_FILTERS = (b"/FlateDecode", b"/DCTDecode", b"/JPXDecode", b"/LZWDecode", b"/CCITTFaxDecode")
PDF_MAX_OBJECTS = 4000
PDF_MAX_DECOMPRESSED_BYTES = 1024 * 1024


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


def _process_pdf_stream(
    dict_window: bytes,
    stream_bytes: bytes,
    counters: Dict[str, int],
    unpacked_objstm_parts: List[bytes],
    extra_ioc_strings: List[str],
    high_entropy_active_streams: List[str],
) -> bool:
    """Process one PDF stream strictly scoped to its owning object's dictionary."""
    is_std_compressed = any(flt in dict_window for flt in COMPRESSED_FILTERS)
    is_objstm = b"/ObjStm" in dict_window
    is_embedded = b"/EmbeddedFile" in dict_window
    is_js_stream = b"/JavaScript" in dict_window or b"/JS" in dict_window

    if b"/FlateDecode" in dict_window:
        counters["flate"] += 1
    if b"/DCTDecode" in dict_window:
        counters["dct"] += 1

    payload_bytes = stream_bytes
    if b"/FlateDecode" in dict_window and (is_objstm or is_embedded or is_js_stream):
        try:
            payload_bytes = zlib.decompress(stream_bytes)[:PDF_MAX_DECOMPRESSED_BYTES]
            if is_objstm:
                counters["objstm_unpacked"] += 1
        except Exception:
            payload_bytes = stream_bytes

    embedded_exe = False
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
            embedded_exe = True
    elif is_std_compressed:
        counters["excluded"] += 1
    return embedded_exe


def _analyze_pdf(path: Path, raw_entropy: float) -> Dict[str, Any]:
    """Parse PDF structure strictly within obj..endobj boundaries, unpack /ObjStm, decode #XX names."""
    data = path.read_bytes()[:8 * 1024 * 1024]

    structural_only_parts: List[bytes] = []
    unpacked_objstm_parts: List[bytes] = []
    extra_ioc_strings: List[str] = []
    parse_warnings: List[str] = []

    counters = {"flate": 0, "dct": 0, "excluded": 0, "objstm_unpacked": 0}
    high_entropy_active_streams: List[str] = []
    embedded_exe_magic = False
    object_count = 0

    # Collect stream spans + owning object dictionary strictly scoped to `obj ... endobj`
    stream_entries: List[tuple[int, int, bytes]] = []
    covered_obj_spans: List[tuple[int, int]] = []

    for m_obj in PDF_OBJ_RE.finditer(data):
        object_count += 1
        if object_count > PDF_MAX_OBJECTS:
            parse_warnings.append(f"PDF object scan capped at {PDF_MAX_OBJECTS} objects")
            break
        obj_start, obj_end = m_obj.start(), m_obj.end()
        covered_obj_spans.append((obj_start, obj_end))
        obj_body = m_obj.group(3)
        body_offset = m_obj.start(3)

        sm = PDF_STREAM_RE.search(obj_body)
        if sm:
            dict_window = obj_body[:sm.start()]
            abs_payload_start = body_offset + sm.start(1)
            abs_payload_end = body_offset + sm.end(1)
            stream_entries.append((abs_payload_start, abs_payload_end, dict_window))

    # Fallback for malformed PDFs that have `stream ... endstream` outside `obj ... endobj`
    def _inside_covered(pos: int) -> bool:
        return any(s <= pos < e for s, e in covered_obj_spans)

    for sm in PDF_STREAM_RE.finditer(data):
        if _inside_covered(sm.start()):
            continue
        prev_endobj = data.rfind(b"endobj", 0, sm.start())
        win_floor = (prev_endobj + 6) if prev_endobj != -1 else 0
        dict_start = data.rfind(b"<<", win_floor, sm.start())
        if dict_start == -1:
            dict_start = win_floor
        stream_entries.append((sm.start(1), sm.end(1), data[dict_start:sm.start()]))

    stream_entries.sort(key=lambda t: t[0])

    last_end = 0
    for p_start, p_end, dict_window in stream_entries:
        if p_start < last_end:
            continue
        structural_only_parts.append(data[last_end:p_start])
        stream_bytes = data[p_start:p_end]
        if _process_pdf_stream(
            dict_window,
            stream_bytes,
            counters,
            unpacked_objstm_parts,
            extra_ioc_strings,
            high_entropy_active_streams,
        ):
            embedded_exe_magic = True
        last_end = p_end

    structural_only_parts.append(data[last_end:])

    # Structural bytes = PDF object dictionaries + unpacked /ObjStm contents (no page prose, no font/image streams)
    raw_structural_bytes = b"\n".join(structural_only_parts + unpacked_objstm_parts)
    structural_entropy = round(shannon_entropy(raw_structural_bytes), 4) if raw_structural_bytes else raw_entropy

    # Decode hex-escaped PDF names (#61 -> a) on structural dictionaries/unpacked /ObjStm
    norm_structural_bytes, hex_obfuscated_tags = _decode_pdf_hex_names_in_bytes(raw_structural_bytes)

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
        "object_count": object_count,
        "raw_entropy": raw_entropy,
        "structural_entropy": structural_entropy,
        "entropy_profile": entropy_chunks(raw_structural_bytes) if raw_structural_bytes else [],
        "compressed_streams": {
            "flate_decode": counters["flate"],
            "dct_decode": counters["dct"],
            "total_excluded": counters["excluded"],
            "objstm_unpacked": counters["objstm_unpacked"],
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
        "parse_warnings": parse_warnings,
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


PE_MAX_RESOURCES = 256
PE_OVERLAY_MAX_SCAN = 4 * 1024 * 1024


def _inspect_pe_timestamp(ts: int) -> tuple[str | None, List[str]]:
    anomalies: List[str] = []
    ts_utc: str | None = None
    if ts == 0:
        anomalies.append("Zero compile timestamp (TimeDateStamp == 0)")
    else:
        try:
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
            ts_utc = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            now_ts = int(datetime.now(timezone.utc).timestamp())
            if ts < 788918400:  # pre-1995
                anomalies.append(f"Suspicious pre-1995 compile timestamp ({ts_utc})")
            elif ts > now_ts + 86400:
                anomalies.append(f"Future compile timestamp ({ts_utc})")
            if ts == 0x2A425E19:
                anomalies.append("Known Delphi linker epoch timestamp (1992-06-19)")
        except Exception:
            anomalies.append(f"Invalid compile timestamp ({ts})")
    return ts_utc, anomalies


def _inspect_pe_resources(pe: Any) -> Dict[str, Any]:
    res_types: Dict[str, int] = {}
    res_count = 0
    total_bytes = 0
    max_ent = 0.0
    anomalies: List[str] = []
    embedded_exe = False

    if not hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
        return {
            "has_resources": False,
            "resource_count": 0,
            "resource_total_bytes": 0,
            "resource_types": {},
            "resource_max_entropy": 0.0,
            "resource_anomalies": [],
        }

    import pefile

    def _walk(entries: Any, rtype: str) -> None:
        nonlocal res_count, total_bytes, max_ent, embedded_exe
        for entry in entries:
            if res_count >= PE_MAX_RESOURCES:
                return
            if hasattr(entry, "directory"):
                next_type = rtype
                if not rtype:
                    if getattr(entry, "name", None):
                        next_type = str(entry.name)
                    else:
                        next_type = pefile.RESOURCE_TYPE.get(entry.struct.Id, f"TYPE_{entry.struct.Id}")
                _walk(entry.directory.entries, next_type)
            elif hasattr(entry, "data"):
                res_count += 1
                size = int(entry.data.struct.Size)
                total_bytes += size
                res_types[rtype or "UNKNOWN"] = res_types.get(rtype or "UNKNOWN", 0) + 1
                try:
                    raw = pe.get_data(entry.data.struct.OffsetToData, min(size, 512 * 1024))
                except Exception:
                    raw = b""
                if raw:
                    ent = round(shannon_entropy(raw), 4)
                    if ent > max_ent:
                        max_ent = ent
                    if ent >= 7.2 and size >= 2048:
                        anomalies.append(f"High-entropy resource {rtype} ({ent}, {size} B)")
                    if raw.startswith((b"MZ", b"\x7fELF")):
                        embedded_exe = True
                        anomalies.append(f"Embedded executable header inside {rtype} resource")

    try:
        _walk(pe.DIRECTORY_ENTRY_RESOURCE.entries, "")
    except Exception:
        anomalies.append("Partial resource directory parse error")

    return {
        "has_resources": True,
        "resource_count": res_count,
        "resource_total_bytes": total_bytes,
        "resource_types": res_types,
        "resource_max_entropy": max_ent,
        "resource_embedded_executable": embedded_exe,
        "resource_anomalies": anomalies,
    }


def _inspect_pe_overlay(path: Path, pe: Any, sec_dir_end: int = 0) -> Dict[str, Any]:
    file_size = path.stat().st_size
    if pe.sections:
        pe_end = max(int(s.PointerToRawData) + int(s.SizeOfRawData) for s in pe.sections)
    else:
        pe_end = int(pe.OPTIONAL_HEADER.SizeOfHeaders)
    if 0 < sec_dir_end <= file_size:
        pe_end = max(pe_end, sec_dir_end)
    if file_size <= pe_end or pe_end <= 0:
        return {
            "has_overlay": False,
            "overlay_offset": None,
            "overlay_size": 0,
            "overlay_ratio": 0.0,
            "overlay_entropy": 0.0,
            "overlay_embedded_executable": False,
        }
    overlay_size = file_size - pe_end
    with open(path, "rb") as fh:
        fh.seek(pe_end)
        sample = fh.read(min(overlay_size, PE_OVERLAY_MAX_SCAN))
    ov_ent = round(shannon_entropy(sample), 4) if sample else 0.0
    ov_exe = sample.lstrip().startswith((b"MZ", b"\x7fELF", b"PK\x03\x04", b"%PDF"))
    return {
        "has_overlay": True,
        "overlay_offset": pe_end,
        "overlay_size": overlay_size,
        "overlay_ratio": round(overlay_size / max(1, file_size), 4),
        "overlay_entropy": ov_ent,
        "overlay_embedded_executable": ov_exe,
    }


def _safe_pe(path: Path) -> Dict[str, Any]:
    """Best-effort comprehensive PE parsing; returns {} for non-PE files."""
    try:
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        pe.parse_data_directories(directories=[
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DEBUG"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_TLS"],
            pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"],
        ])
    except Exception:
        return {}

    ep_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    ep_section: str | None = None
    ep_sec_info: Dict[str, Any] | None = None

    sections = []
    section_anomalies: List[str] = []
    for idx, s in enumerate(pe.sections):
        try:
            name = s.Name.decode(errors="ignore").rstrip("\x00") or "?"
        except Exception:
            name = "?"
        chars = int(s.Characteristics)
        is_read = bool(chars & 0x40000000)
        is_write = bool(chars & 0x80000000)
        is_exec = bool(chars & 0x20000000)
        vaddr = int(s.VirtualAddress)
        vsize = int(s.Misc_VirtualSize)
        rsize = int(s.SizeOfRawData)
        ent = round(s.get_entropy(), 4)
        sec_rec = {
            "name": name,
            "virtual_address": hex(vaddr),
            "virtual_size": vsize,
            "raw_size": rsize,
            "pointer_to_raw_data": int(s.PointerToRawData),
            "entropy": ent,
            "characteristics": hex(chars),
            "readable": is_read,
            "writable": is_write,
            "executable": is_exec,
            "rwx": is_exec and is_write,
            "is_last": idx == len(pe.sections) - 1,
        }
        sections.append(sec_rec)

        if vaddr <= ep_rva < vaddr + max(vsize, rsize, 1):
            ep_section = name
            ep_sec_info = sec_rec

        if is_exec and is_write:
            section_anomalies.append(f"RWX section permissions on {name}")
        if rsize == 0 and vsize > 0:
            section_anomalies.append(f"Zero raw size with non-zero virtual size on {name}")
        elif rsize > 0 and vsize > rsize * 4 and vsize > 65536:
            section_anomalies.append(f"High virtual-to-raw expansion on {name} ({vsize} vs {rsize})")

    ep_anomalies: List[str] = []
    if ep_rva == 0 and not pe.is_dll():
        ep_anomalies.append("Entry point RVA is 0x0 on non-DLL executable")
    elif ep_section is None and ep_rva != 0:
        ep_anomalies.append(f"Entry point {hex(ep_rva)} falls outside all PE sections")
    elif ep_sec_info is not None:
        if not ep_sec_info["executable"]:
            ep_anomalies.append(f"Entry point in non-executable section {ep_section}")
        if ep_sec_info["writable"]:
            ep_anomalies.append(f"Entry point in writable section {ep_section}")
        if ep_sec_info["entropy"] >= 7.0:
            ep_anomalies.append(f"Entry point in high-entropy section {ep_section} ({ep_sec_info['entropy']})")
        if ep_sec_info["is_last"] and len(sections) > 1 and ep_section != ".text":
            ep_anomalies.append(f"Entry point located in last section {ep_section}")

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

    ts = int(pe.FILE_HEADER.TimeDateStamp)
    ts_utc, ts_anomalies = _inspect_pe_timestamp(ts)

    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
    has_sig = bool(sec_dir.VirtualAddress > 0 and sec_dir.Size > 0)
    sig_note = (
        "Security directory (Authenticode) present; cryptographic certificate chain verification is NOT performed offline."
        if has_sig else
        "No Authenticode security directory present."
    )

    res_summary = _inspect_pe_resources(pe)
    sec_dir_end = (int(sec_dir.VirtualAddress) + int(sec_dir.Size)) if has_sig else 0
    overlay = _inspect_pe_overlay(path, pe, sec_dir_end=sec_dir_end)

    tls_callbacks = 0
    has_tls = hasattr(pe, "DIRECTORY_ENTRY_TLS")
    if has_tls and getattr(pe.DIRECTORY_ENTRY_TLS, "struct", None):
        tls_callbacks = 1

    dll_chars = int(pe.OPTIONAL_HEADER.DllCharacteristics)
    try:
        imphash = pe.get_imphash()
    except Exception:
        imphash = ""

    return {
        "is_pe": True,
        "arch": arch,
        "is_dll": bool(pe.is_dll()),
        "is_exe": bool(pe.is_exe()),
        "is_driver": bool(pe.is_driver()),
        "timestamp": ts,
        "timestamp_utc": ts_utc,
        "timestamp_anomalies": ts_anomalies,
        "image_base": hex(pe.OPTIONAL_HEADER.ImageBase),
        "size_of_image": int(pe.OPTIONAL_HEADER.SizeOfImage),
        "entry_point": hex(ep_rva),
        "entry_point_section": ep_section,
        "ep_anomalies": ep_anomalies,
        "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
        "imphash": imphash,
        "security_mitigations": {
            "aslr": bool(dll_chars & 0x0040),
            "dep": bool(dll_chars & 0x0100),
            "cfg": bool(dll_chars & 0x4000),
        },
        "has_signature": has_sig,
        "security_dir_offset": int(sec_dir.VirtualAddress) if has_sig else 0,
        "security_dir_size": int(sec_dir.Size) if has_sig else 0,
        "signature_verified": False,
        "signature_note": sig_note,
        "has_debug": hasattr(pe, "DIRECTORY_ENTRY_DEBUG"),
        "has_relocations": hasattr(pe, "DIRECTORY_ENTRY_BASERELOC"),
        "has_tls": has_tls,
        "tls_callback_count": tls_callbacks,
        **res_summary,
        **overlay,
        "section_count": len(sections),
        "sections": sections,
        "section_anomalies": section_anomalies,
        "imports": imports,
        "exports": exports,
        "import_dll_count": len(imports),
        "import_func_count": sum(len(i["functions"]) for i in imports),
    }


def _suspicious_api_hits_separated(
    pe_info: Dict[str, Any],
    strings: List[str],
    is_document: bool,
) -> tuple[List[Dict[str, str]], List[Dict[str, str]], List[Dict[str, str]]]:
    """Return (imported_apis, string_apis, combined_backward_compat) keeping sources strictly separate."""
    imported_apis: List[Dict[str, str]] = []
    seen_imp: set[str] = set()
    for entry in pe_info.get("imports", []):
        dll = entry.get("dll", "?")
        for fn in entry.get("functions", []):
            if fn in SUSPICIOUS_APIS and fn not in seen_imp:
                seen_imp.add(fn)
                imported_apis.append({
                    "api": fn,
                    "dll": dll,
                    "source": "pe_import",
                    "reason": SUSPICIOUS_APIS[fn],
                })

    string_apis: List[Dict[str, str]] = []
    seen_str: set[str] = set()
    if not is_document:
        for s in strings:
            for api, reason in SUSPICIOUS_APIS.items():
                if api in s and api not in seen_str:
                    seen_str.add(api)
                    string_apis.append({
                        "api": api,
                        "source": "extracted_string",
                        "reason": f"{reason} [string reference]",
                    })
                    if len(string_apis) >= 32:
                        break
            if len(string_apis) >= 32:
                break

    # Backward-compatible merged summary preserving source attribution
    combined: List[Dict[str, str]] = list(imported_apis)
    for item in string_apis:
        if item["api"] not in seen_imp:
            combined.append(item)

    return imported_apis, string_apis, combined


def _suspicious_api_hits(pe_info: Dict[str, Any], strings: List[str], is_document: bool) -> List[Dict[str, str]]:
    return _suspicious_api_hits_separated(pe_info, strings, is_document)[2]


def _detect_api_combinations(
    imported_apis: List[Dict[str, str]],
    string_apis: List[Dict[str, str]],
) -> List[Dict[str, Any]]:
    """Identify multi-API behavioral clusters and cite exact matched APIs + sources."""
    sources_by_api: Dict[str, set[str]] = {}
    for item in imported_apis:
        sources_by_api.setdefault(item["api"], set()).add("pe_import")
    for item in string_apis:
        sources_by_api.setdefault(item["api"], set()).add("extracted_string")

    all_apis = set(sources_by_api.keys())
    clusters: List[Dict[str, Any]] = []
    for spec in API_COMBINATIONS:
        matched_groups: List[str] = []
        matched_sources: set[str] = set()
        ok = True
        for grp in spec["groups"]:
            hits = sorted(all_apis & grp)
            if not hits:
                ok = False
                break
            pick = hits[0]
            matched_groups.append(pick)
            matched_sources.update(sources_by_api[pick])
        if ok:
            clusters.append({
                "name": spec["name"],
                "mitre_id": spec["mitre_id"],
                "description": spec["description"],
                "apis": [
                    {"api": a, "sources": sorted(sources_by_api[a])}
                    for a in matched_groups
                ],
                "sources": sorted(matched_sources),
            })
    return clusters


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
    for anom in pe_info.get("ep_anomalies", []):
        hints.append(anom)
    if pe_info.get("overlay_embedded_executable"):
        hints.append(f"Embedded executable signature inside PE overlay ({pe_info.get('overlay_size', 0):,} B)")
    if pe_info.get("resource_embedded_executable"):
        hints.append("Embedded executable signature inside PE resource")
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
                "imported_apis": child_res.get("imported_apis", []),
                "string_apis": child_res.get("string_apis", []),
                "api_combinations": child_res.get("api_combinations", []),
                "script_indicators": child_res.get("script_indicators", []),
                "packer_hints": child_res.get("packer_hints", []),
                "pe": child_res.get("pe") or {},
                "elf": child_res.get("elf") or {},
                "pdf": child_res.get("pdf") or {},
                "ooxml": child_res.get("ooxml") or {},
                "ole": child_res.get("ole") or {},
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
    is_elf = mime_type == "application/x-elf"
    is_archive = mime_type in ("application/zip", "application/gzip", "application/vnd.rar", "application/x-7z-compressed")
    is_document = is_pdf or is_ooxml or is_ole
    is_script_candidate = (
        not is_document
        and not is_archive
        and not is_elf
        and (
            path.suffix.lower() in SCRIPT_EXTENSIONS
            or mime_type.startswith("text/")
            or "javascript" in mime_type
            or "vbscript" in mime_type
            or "hta" in mime_type
        )
    )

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

    pe_info = {} if (is_document or is_archive or is_elf) else _safe_pe(path)
    elf_info = _analyze_elf(path, strings) if is_elf else {}
    pdf_info = _analyze_pdf(path, raw_entropy) if is_pdf else {}
    ooxml_info = _analyze_ooxml(path, raw_entropy) if is_ooxml else {}
    ole_info = _analyze_ole(path, raw_entropy) if is_ole else {}
    script_analysis = _analyze_script(path, mime_type) if (is_script_candidate and not pe_info.get("is_pe")) else {}

    if pdf_info:
        extra_ioc_strings.extend(pdf_info.pop("extra_ioc_strings", []))
    if ole_info:
        extra_ioc_strings.extend(ole_info.pop("extra_ioc_strings", []))
    if script_analysis:
        extra_ioc_strings.extend(script_analysis.pop("extra_ioc_strings", []))

    if is_archive:
        imported_apis: List[Dict[str, str]] = []
        string_apis: List[Dict[str, str]] = []
        suspicious_apis: List[Dict[str, str]] = []
        api_combinations: List[Dict[str, Any]] = []
        script_hits: List[Dict[str, str]] = []
    else:
        imported_apis, string_apis, suspicious_apis = _suspicious_api_hits_separated(
            pe_info, strings, is_document=is_document
        )
        api_combinations = _detect_api_combinations(imported_apis, string_apis)
        script_hits = _script_behavior_hits(strings, is_document=is_document)

    if script_analysis:
        seen_ind = {h["indicator"] for h in script_hits}
        for sh in script_analysis.get("indicators", []):
            if sh["indicator"] not in seen_ind:
                seen_ind.add(sh["indicator"])
                script_hits.append(sh)

    if pdf_info:
        script_hits.extend(pdf_info.get("active_hits", []))
    if ooxml_info.get("has_vba_macros"):
        script_hits.append({
            "indicator": "Office VBA Macros",
            "mitre_id": "T1204.002",
            "match": "vbaProject.bin",
            "reason": "Embedded VBA macro project inside OOXML document",
        })
    if ole_info.get("has_vba_macros"):
        script_hits.append({
            "indicator": "Legacy Office VBA Macros",
            "mitre_id": "T1204.002",
            "match": ", ".join(ole_info.get("auto_exec_markers") or ["VBAProject"]),
            "reason": "Embedded VBA macro storage in legacy OLE2/CFB document",
        })
    if elf_info:
        for sym in elf_info.get("suspicious_symbols", []):
            script_hits.append({
                "indicator": f"ELF Symbol: {sym['symbol']}",
                "mitre_id": sym["mitre_id"],
                "match": sym["symbol"],
                "reason": sym["reason"],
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
                        "source": a.get("source", "archive_child"),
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
    elif ole_info:
        effective_entropy = ole_info["structural_entropy"]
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
    elif is_ole:
        if ole_info.get("has_vba_macros"):
            score += 40
        if ole_info.get("auto_exec_markers"):
            score += 25
        if ole_info.get("suspicious_keywords"):
            score += min(25, len(ole_info["suspicious_keywords"]) * 10)
        if ole_info.get("has_ole10_native"):
            score += 20
    else:
        score += min(40, len(imported_apis) * 6 + len(string_apis) * 4)
        score += min(25, len(api_combinations) * 12)
        score += min(45, len(script_hits) * 14)
        score += 15 if raw_entropy >= 7.2 else 0
        score += 15 if packer_hints else 0
        if pe_info.get("is_driver"):
            score += 10
        if pe_info.get("is_dll") and len(pe_info.get("exports", [])) == 0:
            score += 5
        if elf_info.get("anomalies"):
            score += min(25, len(elf_info["anomalies"]) * 8)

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
        "elf": elf_info,
        "pdf": pdf_info,
        "ooxml": ooxml_info,
        "ole": ole_info,
        "script_analysis": script_analysis,
        "archive": archive_info,
        "imported_apis": imported_apis,
        "string_apis": string_apis,
        "api_combinations": api_combinations,
        "suspicious_apis": suspicious_apis,
        "script_indicators": script_hits,
        "packer_hints": packer_hints,
        "static_risk_score": min(100, score),
    }
