"""Deterministic + LLM-merged MITRE ATT&CK mapper."""
from __future__ import annotations

from typing import Any, Dict, List

TECHNIQUES: Dict[str, tuple[str, str]] = {
    "T1059":     ("Command and Scripting Interpreter",  "Execution"),
    "T1059.001": ("PowerShell",                         "Execution"),
    "T1059.003": ("Windows Command Shell",              "Execution"),
    "T1059.005": ("Visual Basic",                       "Execution"),
    "T1059.007": ("JavaScript",                         "Execution"),
    "T1055":     ("Process Injection",                  "Defense Evasion"),
    "T1055.002": ("Portable Executable Injection",      "Defense Evasion"),
    "T1055.003": ("Thread Execution Hijacking",         "Defense Evasion"),
    "T1055.004": ("Asynchronous Procedure Call",        "Defense Evasion"),
    "T1071":     ("Application Layer Protocol",         "Command and Control"),
    "T1071.001": ("Web Protocols (HTTP/S)",             "Command and Control"),
    "T1095":     ("Non-Application Layer Protocol",     "Command and Control"),
    "T1105":     ("Ingress Tool Transfer",              "Command and Control"),
    "T1129":     ("Shared Modules",                     "Execution"),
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

API_TO_TECHNIQUES: Dict[str, List[str]] = {
    "VirtualAlloc":              ["T1055"],
    "VirtualAllocEx":            ["T1055.002"],
    "WriteProcessMemory":        ["T1055.002"],
    "CreateRemoteThread":        ["T1055.003"],
    "NtCreateThreadEx":          ["T1055.003"],
    "QueueUserAPC":              ["T1055.004"],
    "LoadLibraryA":              ["T1129"],
    "LoadLibraryW":              ["T1129"],
    "GetProcAddress":            ["T1129"],
    "WinExec":                   ["T1059", "T1059.003"],
    "ShellExecuteA":             ["T1059"],
    "ShellExecuteW":             ["T1059"],
    "CreateProcessA":            ["T1059"],
    "CreateProcessW":            ["T1059"],
    "URLDownloadToFileA":        ["T1105"],
    "InternetOpenA":             ["T1071.001"],
    "InternetReadFile":          ["T1071.001"],
    "HttpSendRequestA":          ["T1071.001"],
    "WinHttpOpen":               ["T1071.001"],
    "WSAStartup":                ["T1095"],
    "RegSetValueExA":            ["T1547.001"],
    "RegCreateKeyExA":           ["T1547.001"],
    "SetWindowsHookExA":         ["T1056.001"],
    "GetAsyncKeyState":          ["T1056.001"],
    "CryptEncrypt":              ["T1486"],
    "BCryptEncrypt":             ["T1486"],
    "OpenProcess":               ["T1057"],
    "Process32First":            ["T1057"],
    "IsDebuggerPresent":         ["T1622"],
    "CheckRemoteDebuggerPresent":["T1622"],
    "NtQueryInformationProcess": ["T1622"],
    "GetTickCount":              ["T1497.003"],
    "Sleep":                     ["T1497.003"],
    "AdjustTokenPrivileges":     ["T1134"],
    "OpenSCManagerA":            ["T1543.003"],
    "CreateServiceA":            ["T1543.003"],
}


def map_static(static: Dict[str, Any]) -> List[Dict[str, str]]:
    hits: Dict[str, Dict[str, str]] = {}

    for s in static.get("suspicious_apis", []):
        api = s.get("api", "")
        for tid in API_TO_TECHNIQUES.get(api, []):
            name, tactic = TECHNIQUES.get(tid, (tid, "Unknown"))
            hits.setdefault(tid, {
                "id": tid, "name": name, "tactic": tactic,
                "evidence": f"API observed: {api}",
            })

    for ind in static.get("script_indicators", []):
        tid = ind.get("mitre_id", "")
        if tid:
            name, tactic = TECHNIQUES.get(tid, (tid, "Execution"))
            hits.setdefault(tid, {
                "id": tid, "name": name, "tactic": tactic,
                "evidence": f"{ind['indicator']} ({ind['match']})",
            })

    if static.get("packer_hints"):
        for tid in ("T1027", "T1027.002"):
            name, tactic = TECHNIQUES[tid]
            hits.setdefault(tid, {
                "id": tid, "name": name, "tactic": tactic,
                "evidence": "; ".join(static["packer_hints"][:3]),
            })

    ooxml = static.get("ooxml") or {}
    if ooxml.get("has_external_rels"):
        name, tactic = TECHNIQUES["T1221"]
        hits.setdefault("T1221", {
            "id": "T1221",
            "name": name,
            "tactic": tactic,
            "evidence": "External relationship/template target inside OOXML document",
        })

    return sorted(hits.values(), key=lambda x: (x["tactic"], x["id"]))


def merge(static_hits: List[Dict[str, str]], ai_hits: List[Dict[str, str]]) -> List[Dict[str, str]]:
    by_id: Dict[str, Dict[str, str]] = {h["id"]: dict(h) for h in static_hits}
    for h in ai_hits or []:
        tid = h.get("id")
        if not tid:
            continue
        if tid in by_id:
            ev_old = by_id[tid].get("evidence", "")
            ev_ai = h.get("evidence", "")
            if ev_ai and ev_ai not in ev_old:
                by_id[tid]["evidence"] = f"{ev_old} | AI: {ev_ai}".strip(" |")
        else:
            meta = TECHNIQUES.get(tid)
            entry = dict(h)
            if meta:
                entry.setdefault("name", meta[0])
                entry.setdefault("tactic", meta[1])
            by_id[tid] = entry
    return sorted(by_id.values(), key=lambda x: (x.get("tactic", ""), x["id"]))
