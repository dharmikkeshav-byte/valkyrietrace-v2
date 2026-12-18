"""Optional external Threat Intelligence enrichment (VirusTotal v3 & MalwareBazaar).

Opt-in via THREAT_INTEL_ENABLED=1. Performs hash-only lookups by default, enforces
SQLite TTL caching, sliding-window rate limiting, strict timeouts, and graceful fallback.
"""
from __future__ import annotations

import base64
import threading
import time
from collections import deque
from typing import Any, Deque, Dict, List, Optional

import requests

import config
import db

VT_BASE_URL = "https://www.virustotal.com/api/v3"
MB_API_URL = "https://mb-api.abuse.ch/api/v1/"

_RATE_LOCK = threading.Lock()
_RATE_WINDOWS: Dict[str, Deque[float]] = {
    "virustotal": deque(),
    "malwarebazaar": deque(),
}


def reset_rate_limiters() -> None:
    """Clear in-memory rate-limit windows (for unit tests)."""
    with _RATE_LOCK:
        for q in _RATE_WINDOWS.values():
            q.clear()


def _allow_request(provider: str, limit_per_min: int, now_ts: Optional[float] = None) -> bool:
    if limit_per_min <= 0:
        return False
    now = now_ts if now_ts is not None else time.time()
    cutoff = now - 60.0
    with _RATE_LOCK:
        q = _RATE_WINDOWS.setdefault(provider, deque())
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit_per_min:
            return False
        q.append(now)
        return True


def _cache_key(provider: str, ioc_type: str, ioc_value: str) -> str:
    return f"{provider}:{ioc_type}:{ioc_value.strip().lower()}"


def _vt_get(endpoint: str, provider_ioc_type: str, ioc_value: str) -> Dict[str, Any]:
    if not config.VIRUSTOTAL_API_KEY:
        return {"provider": "virustotal", "status": "not_configured", "ioc_type": provider_ioc_type, "ioc_value": ioc_value}

    now_int = int(time.time())
    ckey = _cache_key("virustotal", provider_ioc_type, ioc_value)
    cached = db.get_ti_cache(ckey, now_int)
    if cached is not None:
        return cached

    if not _allow_request("virustotal", config.VT_RATE_LIMIT_PER_MIN):
        return {"provider": "virustotal", "status": "rate_limited", "ioc_type": provider_ioc_type, "ioc_value": ioc_value}

    url = f"{VT_BASE_URL}/{endpoint}"
    try:
        rsp = requests.get(
            url,
            headers={"x-apikey": config.VIRUSTOTAL_API_KEY, "Accept": "application/json"},
            timeout=config.THREAT_INTEL_TIMEOUT_SECONDS,
        )
    except requests.Timeout:
        return {"provider": "virustotal", "status": "error", "error": "Request timed out", "ioc_type": provider_ioc_type, "ioc_value": ioc_value}
    except Exception as exc:
        return {"provider": "virustotal", "status": "error", "error": type(exc).__name__, "ioc_type": provider_ioc_type, "ioc_value": ioc_value}

    if rsp.status_code == 404:
        out = {"provider": "virustotal", "status": "not_found", "ioc_type": provider_ioc_type, "ioc_value": ioc_value, "cached": False}
        db.set_ti_cache(ckey, "virustotal", provider_ioc_type, ioc_value, "not_found", out, now_int, now_int + config.THREAT_INTEL_TTL_SECONDS)
        return out
    if rsp.status_code == 429:
        return {"provider": "virustotal", "status": "rate_limited", "ioc_type": provider_ioc_type, "ioc_value": ioc_value}
    if rsp.status_code >= 400:
        return {"provider": "virustotal", "status": "error", "http_status": rsp.status_code, "ioc_type": provider_ioc_type, "ioc_value": ioc_value}

    try:
        body = rsp.json()
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        mal = int(stats.get("malicious", 0) or 0)
        susp = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        threat_cls = attrs.get("popular_threat_classification") or {}
        family = threat_cls.get("suggested_threat_label") or ""
        out = {
            "provider": "virustotal",
            "status": "ok",
            "ioc_type": provider_ioc_type,
            "ioc_value": ioc_value,
            "malicious_count": mal,
            "suspicious_count": susp,
            "harmless_count": harmless,
            "undetected_count": undetected,
            "total_engines": mal + susp + harmless + undetected,
            "reputation": attrs.get("reputation"),
            "malware_family": family,
            "tags": (attrs.get("tags") or [])[:10],
            "last_analysis_date": attrs.get("last_analysis_date"),
            "is_malicious": mal > 0,
            "cached": False,
        }
        db.set_ti_cache(ckey, "virustotal", provider_ioc_type, ioc_value, "ok", out, now_int, now_int + config.THREAT_INTEL_TTL_SECONDS)
        return out
    except Exception as exc:
        return {"provider": "virustotal", "status": "error", "error": f"Parse error ({type(exc).__name__})", "ioc_type": provider_ioc_type, "ioc_value": ioc_value}


def lookup_vt_hash(sha256: str) -> Dict[str, Any]:
    return _vt_get(f"files/{sha256.strip().lower()}", "sha256", sha256.strip().lower())


def lookup_vt_domain(domain: str) -> Dict[str, Any]:
    return _vt_get(f"domains/{domain.strip().lower()}", "domain", domain.strip().lower())


def lookup_vt_ip(ip_addr: str) -> Dict[str, Any]:
    return _vt_get(f"ip_addresses/{ip_addr.strip()}", "ip", ip_addr.strip())


def lookup_vt_url(url: str) -> Dict[str, Any]:
    url_id = base64.urlsafe_b64encode(url.strip().encode("utf-8")).decode("ascii").rstrip("=")
    return _vt_get(f"urls/{url_id}", "url", url.strip())


def lookup_mb_hash(sha256: str) -> Dict[str, Any]:
    """Query MalwareBazaar API v1 for SHA-256 hash intelligence using Auth-Key header."""
    h = sha256.strip().lower()
    if not config.MALWAREBAZAAR_API_KEY:
        return {"provider": "malwarebazaar", "status": "not_configured", "ioc_type": "sha256", "ioc_value": h}

    now_int = int(time.time())
    ckey = _cache_key("malwarebazaar", "sha256", h)
    cached = db.get_ti_cache(ckey, now_int)
    if cached is not None:
        return cached

    if not _allow_request("malwarebazaar", config.MB_RATE_LIMIT_PER_MIN):
        return {"provider": "malwarebazaar", "status": "rate_limited", "ioc_type": "sha256", "ioc_value": h}

    try:
        rsp = requests.post(
            MB_API_URL,
            headers={"Auth-Key": config.MALWAREBAZAAR_API_KEY, "Accept": "application/json"},
            data={"query": "get_info", "hash": h},
            timeout=config.THREAT_INTEL_TIMEOUT_SECONDS,
        )
    except requests.Timeout:
        return {"provider": "malwarebazaar", "status": "error", "error": "Request timed out", "ioc_type": "sha256", "ioc_value": h}
    except Exception as exc:
        return {"provider": "malwarebazaar", "status": "error", "error": type(exc).__name__, "ioc_type": "sha256", "ioc_value": h}

    if rsp.status_code == 404:
        out = {"provider": "malwarebazaar", "status": "not_found", "ioc_type": "sha256", "ioc_value": h, "cached": False}
        db.set_ti_cache(ckey, "malwarebazaar", "sha256", h, "not_found", out, now_int, now_int + config.THREAT_INTEL_TTL_SECONDS)
        return out
    if rsp.status_code == 429:
        return {"provider": "malwarebazaar", "status": "rate_limited", "ioc_type": "sha256", "ioc_value": h}
    if rsp.status_code >= 400:
        return {"provider": "malwarebazaar", "status": "error", "http_status": rsp.status_code, "ioc_type": "sha256", "ioc_value": h}

    try:
        body = rsp.json()
        qstatus = str(body.get("query_status") or "").lower()
        if qstatus in ("file_not_found", "hash_not_found", "no_hash_provided", "illegal_hash"):
            out = {
                "provider": "malwarebazaar",
                "status": "not_found",
                "query_status": qstatus,
                "ioc_type": "sha256",
                "ioc_value": h,
                "cached": False,
            }
            db.set_ti_cache(ckey, "malwarebazaar", "sha256", h, "not_found", out, now_int, now_int + config.THREAT_INTEL_TTL_SECONDS)
            return out
        if qstatus != "ok":
            return {"provider": "malwarebazaar", "status": "error", "query_status": qstatus, "ioc_type": "sha256", "ioc_value": h}

        items = body.get("data") or []
        info = items[0] if items else {}
        sig = info.get("signature") or ""
        out = {
            "provider": "malwarebazaar",
            "status": "ok",
            "ioc_type": "sha256",
            "ioc_value": h,
            "malware_family": sig,
            "tags": (info.get("tags") or [])[:10],
            "first_seen": info.get("first_seen"),
            "last_seen": info.get("last_seen"),
            "delivery_method": info.get("delivery_method"),
            "file_type": info.get("file_type"),
            "is_malicious": True,
            "cached": False,
        }
        db.set_ti_cache(ckey, "malwarebazaar", "sha256", h, "ok", out, now_int, now_int + config.THREAT_INTEL_TTL_SECONDS)
        return out
    except Exception as exc:
        return {"provider": "malwarebazaar", "status": "error", "error": f"Parse error ({type(exc).__name__})", "ioc_type": "sha256", "ioc_value": h}


def enrich(
    hashes: Dict[str, str],
    *,
    iocs: Optional[Dict[str, List[str]]] = None,
    ioc_records: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Perform opt-in hash-only (plus optional IOC) threat-intel enrichment."""
    sha256 = (hashes or {}).get("sha256", "").strip().lower()
    if not config.THREAT_INTEL_ENABLED:
        return {
            "enabled": False,
            "status": "disabled",
            "source": "external_threat_intel",
            "hash_lookup_only": not config.THREAT_INTEL_ALLOW_UPLOAD,
            "sha256": sha256,
            "providers": {
                "virustotal": {"status": "disabled"},
                "malwarebazaar": {"status": "disabled"},
            },
            "ioc_lookups": [],
            "confirmed_malicious_iocs": [],
            "malware_family": "",
            "note": "Threat Intelligence lookups are disabled (set THREAT_INTEL_ENABLED=1 to enable hash lookups).",
        }

    if not sha256:
        return {
            "enabled": True,
            "status": "error",
            "source": "external_threat_intel",
            "hash_lookup_only": not config.THREAT_INTEL_ALLOW_UPLOAD,
            "providers": {},
            "ioc_lookups": [],
            "confirmed_malicious_iocs": [],
            "error": "Missing SHA-256 hash",
        }

    vt_res = lookup_vt_hash(sha256)
    mb_res = lookup_mb_hash(sha256)

    confirmed_iocs: List[str] = []
    ioc_lookups: List[Dict[str, Any]] = []
    if config.THREAT_INTEL_ENRICH_IOCS and iocs and config.VIRUSTOTAL_API_KEY:
        for dom in (iocs.get("domains") or [])[:2]:
            r = lookup_vt_domain(dom)
            ioc_lookups.append(r)
            if r.get("status") == "ok" and r.get("is_malicious"):
                confirmed_iocs.append(dom.lower())
        for ip in (iocs.get("ipv4") or [])[:2]:
            r = lookup_vt_ip(ip)
            ioc_lookups.append(r)
            if r.get("status") == "ok" and r.get("is_malicious"):
                confirmed_iocs.append(ip)

    # Elevate matching ioc_records ONLY when backed by real Threat Intel detection evidence
    confirmed_set = set(confirmed_iocs)
    if ioc_records and confirmed_set:
        for rec in ioc_records:
            if str(rec.get("value") or "").lower() in confirmed_set:
                rec["classification"] = "confirmed_malicious"
                rec["confidence"] = max(float(rec.get("confidence") or 0.0), 0.95)
                rec["source"] = f"{rec.get('source', 'extracted_strings')}, virustotal"

    statuses = [vt_res.get("status"), mb_res.get("status")]
    if "ok" in statuses:
        overall_status = "ok"
    elif all(s == "not_configured" for s in statuses):
        overall_status = "not_configured"
    elif "rate_limited" in statuses:
        overall_status = "rate_limited"
    elif "not_found" in statuses:
        overall_status = "not_found"
    else:
        overall_status = "error"

    vt_mal = int(vt_res.get("malicious_count", 0) or 0) if vt_res.get("status") == "ok" else 0
    mb_mal = bool(mb_res.get("status") == "ok" and mb_res.get("is_malicious"))
    family = mb_res.get("malware_family") or vt_res.get("malware_family") or ""

    return {
        "enabled": True,
        "status": overall_status,
        "source": "external_threat_intel",
        "hash_lookup_only": not config.THREAT_INTEL_ALLOW_UPLOAD,
        "sha256": sha256,
        "providers": {
            "virustotal": vt_res,
            "malwarebazaar": mb_res,
        },
        "ioc_lookups": ioc_lookups,
        "confirmed_malicious_iocs": confirmed_iocs,
        "is_known_malicious": vt_mal > 0 or mb_mal,
        "malware_family": family,
    }
