"""Evidence-based MITRE ATT&CK mapper with confidence, source attribution, and detection status."""
from __future__ import annotations

import re
from typing import Any, Dict, List

_TID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

TECHNIQUES: Dict[str, tuple[str, str]] = {
    "T1059":     ("Command and Scripting Interpreter",  "Execution"),
    "T1059.001": ("PowerShell",                         "Execution"),
    "T1059.003": ("Windows Command Shell",              "Execution"),
    "T1059.004": ("Unix Shell",                         "Execution"),
    "T1059.005": ("Visual Basic",                       "Execution"),
    "T1059.006": ("Python",                             "Execution"),
    "T1059.007": ("JavaScript",                         "Execution"),
    "T1055":     ("Process Injection",                  "Defense Evasion"),
    "T1055.002": ("Portable Executable Injection",      "Defense Evasion"),
    "T1055.003": ("Thread Execution Hijacking",         "Defense Evasion"),
    "T1055.004": ("Asynchronous Procedure Call",        "Defense Evasion"),
    "T1055.012": ("Process Hollowing",                  "Defense Evasion"),
    "T1071":     ("Application Layer Protocol",         "Command and Control"),
    "T1071.001": ("Web Protocols (HTTP/S)",             "Command and Control"),
    "T1095":     ("Non-Application Layer Protocol",     "Command and Control"),
    "T1105":     ("Ingress Tool Transfer",              "Command and Control"),
    "T1129":     ("Shared Modules",                     "Execution"),
    "T1140":     ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1543.003": ("Windows Service",                    "Persistence"),
    "T1053.005": ("Scheduled Task",                     "Persistence"),
    "T1056.001": ("Keylogging",                         "Collection"),
    "T1486":     ("Data Encrypted for Impact",          "Impact"),
    "T1057":     ("Process Discovery",                  "Discovery"),
    "T1082":     ("System Information Discovery",       "Discovery"),
    "T1622":     ("Debugger Evasion",                   "Defense Evasion"),
    "T1497.003": ("Time Based Evasion",                 "Defense Evasion"),
    "T1027":     ("Obfuscated Files or Information",    "Defense Evasion"),
    "T1027.002": ("Software Packing",                   "Defense Evasion"),
    "T1221":     ("Template Injection",                 "Defense Evasion"),
    "T1562.001": ("Disable or Modify Tools",            "Defense Evasion"),
    "T1003.001": ("LSASS Memory",                       "Credential Access"),
    "T1134":     ("Access Token Manipulation",          "Privilege Escalation"),
    "T1204.002": ("User Execution: Malicious File",     "Execution"),
    "T1566.001": ("Phishing: Spearphishing Attachment", "Initial Access"),
}

# Ubiquitous Windows APIs present in almost all benign executables:
# NEVER map standalone without corroborating cluster or evasion context.
UBIQUITOUS_APIS = {
    "LoadLibraryA",
    "LoadLibraryW",
    "GetProcAddress",
    "Sleep",
    "GetTickCount",
    "GetTickCount64",
    "VirtualAlloc",
    "OpenProcess",
    "Process32First",
    "FindResourceA",
    "LockResource",
    "CryptGenRandom",
}

API_TO_TECHNIQUES: Dict[str, List[str]] = {
    "VirtualAllocEx":            ["T1055.002"],
    "VirtualProtectEx":          ["T1055.002"],
    "WriteProcessMemory":        ["T1055.002"],
    "CreateRemoteThread":        ["T1055.003"],
    "CreateRemoteThreadEx":      ["T1055.003"],
    "NtCreateThreadEx":          ["T1055.003"],
    "QueueUserAPC":              ["T1055.004"],
    "NtUnmapViewOfSection":      ["T1055.012"],
    "GetThreadContext":          ["T1055"],
    "SetThreadContext":          ["T1055"],
    "ResumeThread":              ["T1055.012"],
    "WinExec":                   ["T1059", "T1059.003"],
    "ShellExecuteA":             ["T1059"],
    "ShellExecuteW":             ["T1059"],
    "CreateProcessA":            ["T1059"],
    "CreateProcessW":            ["T1059"],
    "URLDownloadToFileA":        ["T1105"],
    "URLDownloadToFileW":        ["T1105"],
    "InternetOpenA":             ["T1071.001"],
    "InternetOpenW":             ["T1071.001"],
    "InternetReadFile":          ["T1071.001"],
    "HttpSendRequestA":          ["T1071.001"],
    "HttpSendRequestW":          ["T1071.001"],
    "WinHttpOpen":               ["T1071.001"],
    "WSAStartup":                ["T1095"],
    "RegSetValueExA":            ["T1547.001"],
    "RegSetValueExW":            ["T1547.001"],
    "RegCreateKeyExA":           ["T1547.001"],
    "RegCreateKeyExW":           ["T1547.001"],
    "SetWindowsHookExA":         ["T1056.001"],
    "SetWindowsHookExW":         ["T1056.001"],
    "GetAsyncKeyState":          ["T1056.001"],
    "CryptEncrypt":              ["T1486"],
    "CryptDecrypt":              ["T1140"],
    "BCryptEncrypt":             ["T1486"],
    "IsDebuggerPresent":         ["T1622"],
    "CheckRemoteDebuggerPresent":["T1622"],
    "NtQueryInformationProcess": ["T1622"],
    "AdjustTokenPrivileges":     ["T1134"],
    "OpenProcessToken":          ["T1134"],
    "OpenSCManagerA":            ["T1543.003"],
    "OpenSCManagerW":            ["T1543.003"],
    "CreateServiceA":            ["T1543.003"],
    "CreateServiceW":            ["T1543.003"],
}

_CONF_RANK = {"low": 1, "medium": 2, "high": 3}
_STATUS_RANK = {"inferred": 1, "suspected": 2, "confirmed": 3}


def _upsert_hit(
    hits: Dict[str, Dict[str, str]],
    tid: str,
    *,
    evidence: str,
    evidence_source: str,
    confidence: str,
    detection_status: str,
) -> None:
    if not _TID_RE.match(tid or ""):
        return
    name, tactic = TECHNIQUES.get(tid, (tid, "Unknown"))
    existing = hits.get(tid)
    if existing is None:
        hits[tid] = {
            "id": tid,
            "name": name,
            "tactic": tactic,
            "evidence": evidence,
            "evidence_source": evidence_source,
            "confidence": confidence,
            "detection_status": detection_status,
        }
        return

    # Append novel evidence and retain strongest confidence/status
    if evidence and evidence not in existing["evidence"]:
        existing["evidence"] = f"{existing['evidence']} | {evidence}".strip(" |")
    if _CONF_RANK.get(confidence, 0) > _CONF_RANK.get(existing.get("confidence", ""), 0):
        existing["confidence"] = confidence
        existing["evidence_source"] = evidence_source
    if _STATUS_RANK.get(detection_status, 0) > _STATUS_RANK.get(existing.get("detection_status", ""), 0):
        existing["detection_status"] = detection_status


def map_static(static: Dict[str, Any]) -> List[Dict[str, str]]:
    """Map static telemetry to MITRE ATT&CK with confidence, source, and status attribution."""
    hits: Dict[str, Dict[str, str]] = {}

    # 1. Corroborated API combination clusters (highest signal for PE APIs)
    for combo in static.get("api_combinations", []):
        tid = combo.get("mitre_id", "")
        sources = combo.get("sources") or []
        api_desc = ", ".join(
            f"{a['api']} ({'/'.join(a.get('sources') or [])})"
            for a in (combo.get("apis") or [])
        )
        has_import = "pe_import" in sources
        _upsert_hit(
            hits,
            tid,
            evidence=f"{combo.get('name')}: {api_desc}",
            evidence_source="api_combination",
            confidence="high" if has_import else "medium",
            detection_status="suspected" if has_import else "inferred",
        )

    # 2. Separated imported_apis vs. string_apis (with legacy fallback)
    has_separated = ("imported_apis" in static) or ("string_apis" in static)
    imported = static.get("imported_apis", []) if has_separated else [
        a for a in static.get("suspicious_apis", [])
        if a.get("source") != "extracted_string" and "[string reference]" not in (a.get("reason") or "")
    ]
    string_only = static.get("string_apis", []) if has_separated else [
        a for a in static.get("suspicious_apis", [])
        if a.get("source") == "extracted_string" or "[string reference]" in (a.get("reason") or "")
    ]

    for item in imported:
        api = item.get("api", "")
        if api in UBIQUITOUS_APIS:
            continue
        dll = item.get("dll")
        loc = f"{dll}!{api}" if dll else api
        for tid in API_TO_TECHNIQUES.get(api, []):
            _upsert_hit(
                hits,
                tid,
                evidence=f"PE import observed: {loc}",
                evidence_source="pe_import",
                confidence="medium",
                detection_status="suspected",
            )

    for item in string_only:
        api = item.get("api", "")
        if api in UBIQUITOUS_APIS:
            continue
        for tid in API_TO_TECHNIQUES.get(api, []):
            _upsert_hit(
                hits,
                tid,
                evidence=f"API name in extracted strings: {api}",
                evidence_source="string_match",
                confidence="low",
                detection_status="inferred",
            )

    # Corroborated timing evasion: Sleep/GetTickCount ONLY when paired with debugger evasion or packing
    all_api_names = {a.get("api", "") for a in (imported + string_only)}
    has_debug_evasion = bool(all_api_names & {"IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess"})
    if (all_api_names & {"Sleep", "GetTickCount", "GetTickCount64"}) and (has_debug_evasion or static.get("packer_hints")):
        _upsert_hit(
            hits,
            "T1497.003",
            evidence="Timing APIs combined with anti-debug or packer indicators",
            evidence_source="api_combination",
            confidence="medium" if has_debug_evasion else "low",
            detection_status="inferred",
        )

    # 3. Script, PDF, OLE, and ELF indicators
    for ind in static.get("script_indicators", []):
        tid = ind.get("mitre_id", "")
        if not tid:
            continue
        label = ind.get("indicator", "")
        if label.startswith("PDF "):
            src = "pdf_object"
            conf = "medium" if label == "PDF /URI" else "high"
            status = "suspected" if label == "PDF /URI" else "confirmed"
        elif "VBA Macros" in label:
            src = "ole_macro"
            conf = "high"
            status = "confirmed"
        elif label.startswith("ELF Symbol:"):
            src = "elf_symbol"
            conf = "medium"
            status = "suspected"
        else:
            src = "script_indicator"
            conf = "high"
            status = "confirmed"

        _upsert_hit(
            hits,
            tid,
            evidence=f"{label} ({ind.get('match', '')})",
            evidence_source=src,
            confidence=conf,
            detection_status=status,
        )

    # 4. Packer / obfuscation indicators
    if static.get("packer_hints"):
        hints = static["packer_hints"][:3]
        is_explicit_packer = any("Packer section detected:" in h for h in static["packer_hints"])
        for tid in ("T1027", "T1027.002"):
            _upsert_hit(
                hits,
                tid,
                evidence="; ".join(hints),
                evidence_source="packer_indicator",
                confidence="high" if is_explicit_packer else "medium",
                detection_status="confirmed" if is_explicit_packer else "suspected",
            )

    # 5. OOXML template injection
    ooxml = static.get("ooxml") or {}
    if ooxml.get("has_external_rels"):
        _upsert_hit(
            hits,
            "T1221",
            evidence="External relationship/template target inside OOXML document",
            evidence_source="ooxml_structure",
            confidence="high",
            detection_status="confirmed",
        )

    # 6. Legacy OLE auto-exec & keywords
    ole = static.get("ole") or {}
    if ole.get("has_vba_macros") and ole.get("auto_exec_markers"):
        _upsert_hit(
            hits,
            "T1204.002",
            evidence=f"OLE VBA auto-exec markers: {', '.join(ole['auto_exec_markers'][:3])}",
            evidence_source="ole_macro",
            confidence="high",
            detection_status="confirmed",
        )

    return sorted(hits.values(), key=lambda x: (x["tactic"], x["id"]))


def merge(static_hits: List[Dict[str, str]], ai_hits: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """Merge deterministic static MITRE hits with validated AI-inferred techniques."""
    by_id: Dict[str, Dict[str, str]] = {h["id"]: dict(h) for h in static_hits if _TID_RE.match(h.get("id", ""))}
    for h in ai_hits or []:
        tid = (h.get("id") or "").strip().upper()
        if not _TID_RE.match(tid):
            continue
        ev_ai = (h.get("evidence") or "").strip()
        if tid in by_id:
            ev_old = by_id[tid].get("evidence", "")
            if ev_ai and ev_ai not in ev_old:
                by_id[tid]["evidence"] = f"{ev_old} | AI: {ev_ai}".strip(" |")
        else:
            meta = TECHNIQUES.get(tid)
            by_id[tid] = {
                "id": tid,
                "name": h.get("name") or (meta[0] if meta else tid),
                "tactic": h.get("tactic") or (meta[1] if meta else "Unknown"),
                "evidence": ev_ai or "Inferred by AI triage from static dossier",
                "evidence_source": "ai_inference",
                "confidence": "low",
                "detection_status": "inferred",
            }
    return sorted(by_id.values(), key=lambda x: (x.get("tactic", ""), x["id"]))
