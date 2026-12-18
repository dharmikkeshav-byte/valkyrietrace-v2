"""File hashing, magic-byte/MIME identification, entropy profiling, and string extraction."""
from __future__ import annotations

import email
import hashlib
import math
import re
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import Counter
from email import policy
from pathlib import Path
from typing import Dict, List, Tuple

MAGIC_SIGNATURES: List[Tuple[bytes, str, str]] = [
    (b"MZ",                   "PE/DOS executable (Windows .exe/.dll)", "application/x-dosexec"),
    (b"\x7fELF",              "ELF executable (Linux)",                "application/x-elf"),
    (b"\xca\xfe\xba\xbe",     "Mach-O fat binary (macOS)",             "application/x-mach-binary"),
    (b"\xcf\xfa\xed\xfe",     "Mach-O 64-bit (macOS)",                 "application/x-mach-binary"),
    (b"PK\x03\x04",           "ZIP / OOXML / JAR / APK archive",       "application/zip"),
    (b"%PDF",                 "PDF document",                          "application/pdf"),
    (b"\xd0\xcf\x11\xe0",     "OLE Compound Document (legacy Office)", "application/x-ole-storage"),
    (b"#!",                   "Shell / interpreted script",            "text/x-script"),
    (b"<?xml",                "XML document",                          "application/xml"),
    (b"<!DOCTYPE html",       "HTML document",                         "text/html"),
    (b"<html",                "HTML document",                         "text/html"),
    (b"\x1f\x8b",             "GZIP archive",                          "application/gzip"),
    (b"Rar!",                 "RAR archive",                           "application/vnd.rar"),
    (b"7z\xbc\xaf\x27\x1c",   "7-Zip archive",                         "application/x-7z-compressed"),
    (b"BM",                   "BMP image",                             "image/bmp"),
    (b"\x89PNG",              "PNG image",                             "image/png"),
    (b"\xff\xd8\xff",         "JPEG image",                            "image/jpeg"),
]

SCRIPT_EXTENSIONS: Dict[str, Tuple[str, str]] = {
    ".ps1":  ("PowerShell script",      "text/x-powershell"),
    ".psm1": ("PowerShell module",      "text/x-powershell"),
    ".bat":  ("Windows Batch script",   "text/x-bat"),
    ".cmd":  ("Windows Command script", "text/x-bat"),
    ".vbs":  ("VBScript",               "text/vbscript"),
    ".vbe":  ("Encoded VBScript",       "text/vbscript"),
    ".js":   ("JavaScript",             "application/javascript"),
    ".jse":  ("Encoded JScript",        "application/javascript"),
    ".hta":  ("HTML Application",       "application/hta"),
    ".py":   ("Python script",          "text/x-python"),
    ".sh":   ("Shell script",           "text/x-shellscript"),
    ".eml":  ("Email message (.eml)",   "message/rfc822"),
    ".txt":  ("Plain text (.txt)",      "text/plain"),
    ".csv":  ("CSV data (.csv)",        "text/csv"),
    ".md":   ("Markdown (.md)",         "text/markdown"),
    ".html": ("HTML document",          "text/html"),
    ".htm":  ("HTML document",          "text/html"),
}

OOXML_EXTENSIONS: Dict[str, Tuple[str, str]] = {
    ".docx": ("Word OOXML document (.docx)",       "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
    ".xlsx": ("Excel OOXML spreadsheet (.xlsx)",   "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
    ".pptx": ("PowerPoint OOXML deck (.pptx)",     "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
    ".docm": ("Macro-enabled Word (.docm)",        "application/vnd.ms-word.document.macroEnabled.12"),
    ".xlsm": ("Macro-enabled Excel (.xlsm)",       "application/vnd.ms-excel.sheet.macroEnabled.12"),
}


def file_hashes(path: Path) -> Dict[str, str]:
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(1 << 20):
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}


def detect_file_info(path: Path) -> Tuple[str, str]:
    """Return (human_filetype, mime_type) via magic bytes and extension refinement."""
    ext = path.suffix.lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(64)
        for sig, label, mime in MAGIC_SIGNATURES:
            if head.startswith(sig):
                if sig == b"BM" and not (len(head) >= 14 and head[6:10] == b"\x00\x00\x00\x00"):
                    continue
                if mime == "application/zip" and ext in OOXML_EXTENSIONS:
                    return OOXML_EXTENSIONS[ext]
                return label, mime
    except Exception:
        pass
    if ext in SCRIPT_EXTENSIONS:
        return SCRIPT_EXTENSIONS[ext]
    if ext == ".pdf":
        return "PDF document", "application/pdf"
    return f"Unknown ({path.suffix or 'no-ext'})", "application/octet-stream"


def detect_filetype(path: Path) -> str:
    return detect_file_info(path)[0]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def entropy_chunks(data: bytes, bins: int = 24) -> List[Dict[str, float]]:
    if not data:
        return []
    n = len(data)
    actual_bins = min(bins, max(1, n // 64))
    chunk_size = max(1, n // actual_bins)
    chunks: List[Dict[str, float]] = []
    for i in range(actual_bins):
        start = i * chunk_size
        end = n if i == actual_bins - 1 else (i + 1) * chunk_size
        chunks.append({
            "offset_pct": round((start / n) * 100, 1),
            "entropy": round(shannon_entropy(data[start:end]), 3),
        })
    return chunks


def file_entropy_profile(path: Path, bins: int = 24, max_bytes: int = 4 * 1024 * 1024) -> Dict[str, object]:
    """Return overall Shannon entropy plus evenly spaced chunk entropy bins."""
    with open(path, "rb") as fh:
        data = fh.read(max_bytes)
    return {
        "overall": round(shannon_entropy(data), 4),
        "chunks": entropy_chunks(data, bins=bins),
    }


def extract_strings(path: Path, min_len: int = 6, max_strings: int = 2000) -> List[str]:
    """Extract printable ASCII and UTF-16LE strings from a binary or text sample."""
    out: List[str] = []
    seen = set()
    try:
        with open(path, "rb") as fh:
            blob = fh.read(8 * 1024 * 1024)
    except Exception:
        return out

    ascii_limit = max(1, int(max_strings * 0.75))

    def _push(val: str, limit: int) -> bool:
        if val and val not in seen:
            seen.add(val)
            out.append(val)
        return len(out) >= limit

    cur = bytearray()
    for b in blob:
        if 32 <= b < 127 or b == 9:
            cur.append(b)
        else:
            if len(cur) >= min_len:
                if _push(cur.decode("ascii", errors="replace").strip(), ascii_limit):
                    break
            cur.clear()
    else:
        if len(cur) >= min_len:
            _push(cur.decode("ascii", errors="replace").strip(), ascii_limit)

    try:
        text = blob.decode("utf-16-le", errors="ignore")
        token: List[str] = []
        for ch in text:
            if ch.isprintable() and ch.isascii():
                token.append(ch)
            else:
                if len(token) >= min_len:
                    if _push("".join(token).strip(), max_strings):
                        return out
                token.clear()
        if len(token) >= min_len:
            _push("".join(token).strip(), max_strings)
    except Exception:
        pass

    return out[:max_strings]


_HTML_TAG_RE = re.compile(r"<[^>]+>")
_HTML_SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)[^>]*>[\s\S]*?</(?:script|style)>", re.I)
_HTML_HREF_RE = re.compile(r'<a\b[^>]*href=["\']([^"\']+)["\'][^>]*>([\s\S]*?)</a>', re.I)
_PDF_FLATE_STREAM_RE = re.compile(rb"/FlateDecode[\s\S]{0,256}?stream\r?\n([\s\S]*?)\r?\n?endstream")
_PDF_TXT_LIT_RE = re.compile(r"\(([^()\\]{2,200})\)")


def extract_readable_text(path: Path, mime_type: str = "", max_chars: int = 120_000) -> Dict[str, object]:
    """Extract human-readable text, email headers, and HTML anchor pairs across common file types."""
    path = Path(path)
    ext = path.suffix.lower()
    headers: Dict[str, str] = {}
    anchors: List[Tuple[str, str]] = []
    text = ""

    try:
        raw = path.read_bytes()[:4 * 1024 * 1024]
    except Exception:
        return {"text": "", "headers": headers, "anchors": anchors}

    if mime_type == "message/rfc822" or ext == ".eml":
        try:
            msg = email.message_from_bytes(raw, policy=policy.default)
            for h in ("From", "To", "Reply-To", "Return-Path", "Subject", "Authentication-Results", "Received-SPF"):
                if msg.get(h):
                    headers[h] = str(msg.get(h))
            parts: List[str] = []
            if msg.is_multipart():
                for part in msg.walk():
                    ctype = part.get_content_type()
                    if ctype in ("text/plain", "text/html"):
                        payload = part.get_content()
                        if isinstance(payload, bytes):
                            payload = payload.decode("utf-8", errors="replace")
                        if ctype == "text/html":
                            anchors.extend((m.group(1), _HTML_TAG_RE.sub("", m.group(2)).strip()) for m in _HTML_HREF_RE.finditer(payload))
                            payload = _HTML_TAG_RE.sub(" ", _HTML_SCRIPT_STYLE_RE.sub(" ", payload))
                        parts.append(str(payload))
            else:
                body = msg.get_content()
                if isinstance(body, bytes):
                    body = body.decode("utf-8", errors="replace")
                parts.append(str(body))
            text = "\n".join(parts)
        except Exception:
            text = raw.decode("utf-8", errors="replace")

    elif mime_type == "text/html" or ext in (".html", ".htm"):
        html = raw.decode("utf-8", errors="replace")
        anchors.extend((m.group(1), _HTML_TAG_RE.sub("", m.group(2)).strip()) for m in _HTML_HREF_RE.finditer(html))
        text = _HTML_TAG_RE.sub(" ", _HTML_SCRIPT_STYLE_RE.sub(" ", html))

    elif mime_type == "application/pdf" or ext == ".pdf":
        chunks: List[str] = []
        for m in _PDF_FLATE_STREAM_RE.finditer(raw):
            try:
                dec = zlib.decompress(m.group(1)).decode("latin-1", errors="ignore")
                chunks.extend(_PDF_TXT_LIT_RE.findall(dec))
            except Exception:
                pass
        chunks.extend(_PDF_TXT_LIT_RE.findall(raw.decode("latin-1", errors="ignore")))
        text = " ".join(chunks)

    elif "officedocument" in mime_type or "macroEnabled" in mime_type or ext in (".docx", ".xlsx", ".pptx", ".docm", ".xlsm"):
        chunks = []
        try:
            with zipfile.ZipFile(path, "r") as zf:
                for name in zf.namelist():
                    if name.endswith(".xml") and any(k in name for k in ("document", "sharedStrings", "slide", "comments")):
                        xml_bytes = zf.read(name)[:1024 * 1024]
                        root = ET.fromstring(xml_bytes)
                        chunks.extend(t.strip() for t in root.itertext() if t and t.strip())
        except Exception:
            pass
        text = "\n".join(chunks)

    elif mime_type.startswith("text/") or ext in (".txt", ".csv", ".md", ".log", ".json", ".xml"):
        text = raw.decode("utf-8", errors="replace")

    text = re.sub(r"[ \t]+", " ", text).strip()[:max_chars]
    return {"text": text, "headers": headers, "anchors": anchors[:50]}
