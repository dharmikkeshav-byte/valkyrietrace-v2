"""Indicator-of-Compromise (IOC) extraction, normalization, validation, and attribution."""
from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

# Defanged protocol / separator normalizers
_DEFANG_PROTO_RE = re.compile(r"\bh(?:xx|x)p(s?)://", re.I)
_DEFANG_DOT_RE = re.compile(r"\[\.\]|\(\.\)|\{.\}")
_DEFANG_COLON_RE = re.compile(r"\[:\]|\(:\)")
_DEFANG_AT_RE = re.compile(r"\[@\]|\(@\)|\(at\)")

URL_CANDIDATE_RE = re.compile(
    r"\b(?:https?|hxxps?|hxps?)://[^\s<>\"'`]{4,}",
    re.I,
)
DOMAIN_CANDIDATE_RE = re.compile(
    r"\b(?:[a-zA-Z0-9-]{1,63}(?:\[\.\]|\(\.\)|\.)){1,6}[A-Za-z]{2,15}\b"
)
IPV4_CANDIDATE_RE = re.compile(
    r"\b(?:\d{1,3}(?:\[\.\]|\(\.\)|\.)){3}\d{1,3}\b"
)
# Broad candidate; every match is strictly validated with ipaddress.IPv6Address
IPV6_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%\w+)?(?![A-Za-z0-9:])"
)
EMAIL_CANDIDATE_RE = re.compile(
    r"\b[A-Za-z0-9._%+\-]+(?:\[@\]|\(@\)|@)[A-Za-z0-9.\-\[\]()]+(?:\[\.\]|\(\.\)|\.)[A-Za-z]{2,15}\b"
)
BTC_RE = re.compile(r"\b(?:bc1[ac-hj-np-z02-9]{25,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")
REG_KEY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)\\[A-Za-z0-9\\\-_ .%{}()]{4,}",
    re.I,
)
WIN_FILEPATH_RE = re.compile(
    r"(?:[A-Za-z]:\\|%(?:TEMP|TMP|APPDATA|LOCALAPPDATA|USERPROFILE|PROGRAMDATA|SYSTEMROOT|WINDIR)%\\)"
    r"[A-Za-z0-9_.\\\- %$()]{3,}\.(?:exe|dll|bat|cmd|ps1|psm1|vbs|vbe|js|jse|hta|lnk|sys|scr|msi)",
    re.I,
)
UNIX_FILEPATH_RE = re.compile(
    r"(?:/tmp|/var/tmp|/dev/shm|/etc/cron[^\s/]*|/usr/local/bin)/[A-Za-z0-9_.\-/]{2,}"
)
MUTEX_RE = re.compile(r"\b(?:Global|Local)\\[A-Za-z0-9_\-{}.]{4,}", re.I)
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")
HEX_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")

SAFE_DOMAINS = {
    "microsoft.com", "windows.com", "schemas.microsoft.com",
    "msdn.microsoft.com", "go.microsoft.com", "support.microsoft.com",
    "schemas.openxmlformats.org", "w3.org", "ietf.org",
    "verisign.com", "digicert.com", "globalsign.com",
    "purl.org", "mozilla.org", "adobe.com", "ns.adobe.com",
}

# File / code extensions that look like TLDs in static strings (e.g. svchost.exe, os.path, config.py)
NON_DOMAIN_TLDS = {
    "exe", "dll", "sys", "drv", "ocx", "cpl", "scr", "msi", "cab",
    "ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "hta", "py", "pyc", "sh",
    "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf",
    "txt", "csv", "log", "ini", "cfg", "conf", "yaml", "yml", "toml", "json", "xml", "html", "htm", "css",
    "zip", "rar", "7z", "gz", "tar", "bz2", "xz",
    "png", "jpg", "jpeg", "gif", "bmp", "svg", "ico",
    "pdb", "lib", "obj", "exp", "def", "res", "rc", "cpp", "hpp", "java", "class", "jar", "apk",
    "local", "internal", "localhost", "lan",
}

SUSPICIOUS_TLDS = {"xyz", "top", "club", "shop", "site", "onion", "tk", "pw", "cc", "ws", "ru", "su"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy", "cutt.ly", "is.gd"}

# Strict schema-clean order for legacy flat IOC dict
IOC_KINDS: Tuple[str, ...] = (
    "urls",
    "domains",
    "ipv4",
    "ipv6",
    "emails",
    "btc",
    "eth",
    "registry",
    "filepaths",
    "mutexes",
    "base64_blobs",
)


def refang_ioc(raw: str) -> str:
    """Normalize common IOC defanging tokens into canonical form."""
    val = (raw or "").strip()
    val = _DEFANG_PROTO_RE.sub(lambda m: f"http{m.group(1).lower()}://", val)
    val = _DEFANG_DOT_RE.sub(".", val)
    val = _DEFANG_COLON_RE.sub(":", val)
    val = _DEFANG_AT_RE.sub("@", val)
    return val


_DOC_IPV4_NETS = (
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
)


def is_valid_public_ipv4(ip_str: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip_str)
    except Exception:
        return False
    if any(addr in net for net in _DOC_IPV4_NETS):
        return True
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
    )


def is_valid_ipv6(ip_str: str) -> bool:
    """Validate IPv6 address while rejecting degenerate/non-routable/malformed tokens."""
    clean = ip_str.split("%", 1)[0].strip()
    if ":" not in clean or len(clean) < 4:
        return False
    # Reject bare "::", "::1", or trivial double-colon numbers like "1::2" without real hex structure
    if clean in ("::", "::1"):
        return False
    try:
        addr = ipaddress.IPv6Address(clean)
    except Exception:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_link_local or addr.is_multicast:
        return False
    # Require at least 3 colons or an IPv4-mapped suffix to avoid false-positive hex pairs
    if clean.count(":") < 3 and "." not in clean:
        return False
    return True


def _is_valid_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    if len(d) < 4 or len(d) > 253 or ".." in d:
        return False
    if d in SAFE_DOMAINS or any(d.endswith("." + s) for s in SAFE_DOMAINS):
        return False
    parts = d.split(".")
    if len(parts) < 2:
        return False
    tld = parts[-1]
    if not tld.isalpha() or len(tld) < 2 or tld in NON_DOMAIN_TLDS:
        return False
    if any(not p or len(p) > 63 or p.startswith("-") or p.endswith("-") for p in parts):
        return False
    # Reject all-numeric labels right before TLD like "1.2.3.4" or "v1.0"
    if all(p.isdigit() for p in parts[:-1]):
        return False
    return True


def _clean_url(raw_url: str) -> str:
    norm = refang_ioc(raw_url)
    return norm.rstrip(".,;:'\")]}]>")


def _extract_source_chunks(
    strings: Sequence[str] | Sequence[Dict[str, str]],
    default_source: str,
) -> List[Tuple[str, str]]:
    """Normalize input into (text, source_label) pairs."""
    chunks: List[Tuple[str, str]] = []
    for item in strings or []:
        if isinstance(item, dict):
            txt = str(item.get("text") or item.get("value") or "")
            src = str(item.get("source") or default_source)
        else:
            txt = str(item)
            src = default_source
        if txt:
            chunks.append((txt, src))
    return chunks


def extract_detailed(
    strings: Sequence[str] | Sequence[Dict[str, str]],
    *,
    default_source: str = "extracted_strings",
    flagged_values: Optional[Iterable[str]] = None,
    confirmed_malicious: Optional[Iterable[str]] = None,
) -> Dict[str, Any]:
    """Extract normalized IOCs with per-indicator metadata and strict classification attribution.

    Every extracted IOC starts with classification='extracted'. It is elevated to:
      - 'flagged_suspicious' only when corroborated by static/spam rule hits (flagged_values)
      - 'confirmed_malicious' only when backed by threat-intelligence hits (confirmed_malicious)
    """
    flagged_set = {refang_ioc(str(v)).lower() for v in (flagged_values or []) if v}
    confirmed_set = {refang_ioc(str(v)).lower() for v in (confirmed_malicious or []) if v}

    chunks = _extract_source_chunks(strings, default_source)

    flat: Dict[str, List[str]] = {k: [] for k in IOC_KINDS}
    seen_by_kind: Dict[str, Dict[str, Dict[str, Any]]] = {k: {} for k in IOC_KINDS}

    def _record(
        kind: str,
        raw: str,
        normalized: str,
        source: str,
        base_conf: float,
    ) -> None:
        key = normalized.lower() if kind in ("domains", "ipv6", "emails", "eth", "urls") else normalized
        if kind == "urls":
            try:
                parsed = urlparse(normalized)
                if not parsed.scheme or not parsed.netloc:
                    return
                key = normalized
            except Exception:
                return

        defanged = raw.strip() != normalized.strip()
        if key in confirmed_set:
            cls = "confirmed_malicious"
            conf = max(base_conf, 0.95)
        elif key in flagged_set:
            cls = "flagged_suspicious"
            conf = max(base_conf, 0.78)
        else:
            cls = "extracted"
            conf = base_conf

        existing = seen_by_kind[kind].get(key)
        if existing:
            if source not in existing["sources"]:
                existing["sources"].append(source)
                existing["source"] = ", ".join(existing["sources"][:3])
            if defanged and not existing["defanged"]:
                existing["defanged"] = True
                existing["raw"] = raw
            return

        rec = {
            "type": kind,
            "value": normalized,
            "raw": raw,
            "defanged": defanged,
            "source": source,
            "sources": [source],
            "confidence": round(min(0.99, max(0.10, conf)), 2),
            "classification": cls,
        }
        seen_by_kind[kind][key] = rec

    for txt, src in chunks:
        # 1. URLs
        for m in URL_CANDIDATE_RE.finditer(txt):
            raw = m.group(0).rstrip(".,;:'\")]}]>")
            norm = _clean_url(raw)
            try:
                host = (urlparse(norm).hostname or "").lower()
            except ValueError:
                continue
            if not host or host in SAFE_DOMAINS or any(host.endswith("." + s) for s in SAFE_DOMAINS):
                continue
            conf = 0.86 if (host in URL_SHORTENERS or host.split(".")[-1] in SUSPICIOUS_TLDS) else 0.72
            _record("urls", raw, norm, src, conf)

        # 2. Emails (before domains so user@domain doesn't lose context)
        for m in EMAIL_CANDIDATE_RE.finditer(txt):
            raw = m.group(0)
            norm = refang_ioc(raw).lower()
            dom = norm.split("@", 1)[1] if "@" in norm else ""
            if _is_valid_domain(dom):
                _record("emails", raw, norm, src, 0.70)

        # 3. IPv4
        for m in IPV4_CANDIDATE_RE.finditer(txt):
            raw = m.group(0)
            norm = refang_ioc(raw)
            if is_valid_public_ipv4(norm):
                _record("ipv4", raw, norm, src, 0.75)

        # 4. IPv6
        for m in IPV6_CANDIDATE_RE.finditer(txt):
            raw = m.group(0)
            norm = refang_ioc(raw).lower()
            if is_valid_ipv6(norm):
                canonical = str(ipaddress.IPv6Address(norm.split("%", 1)[0]))
                _record("ipv6", raw, canonical, src, 0.74)

        # 5. Domains
        for m in DOMAIN_CANDIDATE_RE.finditer(txt):
            raw = m.group(0)
            norm = refang_ioc(raw).lower().strip(".")
            if _is_valid_domain(norm):
                tld = norm.rsplit(".", 1)[-1]
                conf = 0.78 if tld in SUSPICIOUS_TLDS else 0.60
                _record("domains", raw, norm, src, conf)

        # 6. Crypto wallets
        for m in BTC_RE.finditer(txt):
            raw = m.group(0)
            _record("btc", raw, raw, src, 0.76)
        for m in ETH_RE.finditer(txt):
            raw = m.group(0)
            _record("eth", raw, raw.lower(), src, 0.74)

        # 7. Registry, filepaths, mutexes, base64 blobs
        for m in REG_KEY_RE.finditer(txt):
            raw = m.group(0).strip()
            conf = 0.80 if "\\currentversion\\run" in raw.lower() else 0.62
            _record("registry", raw, raw, src, conf)

        for rx in (WIN_FILEPATH_RE, UNIX_FILEPATH_RE):
            for m in rx.finditer(txt):
                raw = m.group(0).strip()
                _record("filepaths", raw, raw, src, 0.62)

        for m in MUTEX_RE.finditer(txt):
            raw = m.group(0).strip()
            _record("mutexes", raw, raw, src, 0.70)

        for m in B64_RE.finditer(txt):
            raw = m.group(0)
            if not HEX_RE.match(raw):
                _record("base64_blobs", raw, raw, src, 0.45)

    caps = {
        "urls": 50, "domains": 50, "ipv4": 50, "ipv6": 30,
        "emails": 30, "btc": 20, "eth": 20,
        "registry": 30, "filepaths": 30, "mutexes": 20, "base64_blobs": 15,
    }
    records: List[Dict[str, Any]] = []
    for kind in IOC_KINDS:
        items = sorted(seen_by_kind[kind].values(), key=lambda r: r["value"])[:caps[kind]]
        flat[kind] = [r["value"] for r in items]
        for r in items:
            r_clean = {k: v for k, v in r.items() if k != "sources"}
            records.append(r_clean)

    return {
        "iocs": flat,
        "records": records,
    }


def extract(
    strings: Sequence[str] | Sequence[Dict[str, str]],
    *,
    default_source: str = "extracted_strings",
    flagged_values: Optional[Iterable[str]] = None,
    confirmed_malicious: Optional[Iterable[str]] = None,
) -> Dict[str, List[str]]:
    """Backward-compatible flat IOC extraction mapping kind -> normalized list."""
    return extract_detailed(
        strings,
        default_source=default_source,
        flagged_values=flagged_values,
        confirmed_malicious=confirmed_malicious,
    )["iocs"]
