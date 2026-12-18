"""Auto-generates YARA and Sigma detection rules from an analysis dossier."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Dict, List


def _safe_ident(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", name)
    if not cleaned or cleaned[0].isdigit():
        cleaned = "sample_" + cleaned
    return cleaned[:48]


def generate_yara(static: Dict[str, Any], iocs: Dict[str, List[str]], ai: Dict[str, Any]) -> str:
    fname = static.get("filename", "sample.bin")
    hashes = static.get("hashes") or {}
    sha256 = hashes.get("sha256", "")
    rule_name = f"ValkyrieTrace_{_safe_ident(fname)}"
    verdict = ai.get("verdict", "suspicious")
    sev = ai.get("severity", "medium")
    date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    strings_lines: List[str] = []
    idx = 1

    # Suspicious APIs
    for api in (static.get("suspicious_apis") or [])[:8]:
        val = api["api"].replace('"', '\\"')
        strings_lines.append(f'        $api_{idx} = "{val}" ascii wide')
        idx += 1

    # Script indicators
    for ind in (static.get("script_indicators") or [])[:5]:
        val = ind["match"].replace("\\", "\\\\").replace('"', '\\"')
        strings_lines.append(f'        $scr_{idx} = "{val}" ascii wide nocase')
        idx += 1

    # High-signal IOCs (urls, domains, registry, mutexes)
    for kind in ("urls", "domains", "registry", "mutexes"):
        for item in (iocs.get(kind) or [])[:3]:
            val = item.replace("\\", "\\\\").replace('"', '\\"')
            strings_lines.append(f'        $ioc_{idx} = "{val}" ascii wide nocase')
            idx += 1

    is_pe = bool((static.get("pe") or {}).get("is_pe"))
    pe_cond = "uint16(0) == 0x5A4D and " if is_pe else ""

    if strings_lines:
        threshold = max(1, min(3, len(strings_lines)))
        cond = f"{pe_cond}{threshold} of them"
    else:
        strings_lines.append(f'        $note = "sha256:{sha256}"')
        cond = f'hash.sha256(0, filesize) == "{sha256}"'

    header_import = 'import "hash"\n\n' if not strings_lines or "hash.sha256" in cond else ""
    joined_strings = "\n".join(strings_lines)
    return (
        f"{header_import}rule {rule_name}\n"
        "{\n"
        "    meta:\n"
        f'        author = "ValkyrieTrace AutoGen"\n'
        f'        date = "{date_str}"\n'
        f'        sample = "{fname}"\n'
        f'        sha256 = "{sha256}"\n'
        f'        verdict = "{verdict}"\n'
        f'        severity = "{sev}"\n'
        "    strings:\n"
        f"{joined_strings}\n"
        "    condition:\n"
        f"        {cond}\n"
        "}"
    )


def generate_sigma(static: Dict[str, Any], iocs: Dict[str, List[str]], mitre: List[Dict[str, str]], ai: Dict[str, Any]) -> str:
    fname = static.get("filename", "sample.bin")
    sha256 = (static.get("hashes") or {}).get("sha256", "")
    sev = (ai.get("severity") or "medium").lower()
    if sev not in ("low", "medium", "high", "critical"):
        sev = "medium"
    date_str = datetime.now(timezone.utc).strftime("%Y/%m/%d")

    tags = [f"attack.{m['id'].lower()}" for m in (mitre or [])[:8] if m.get("id")]
    if not tags:
        tags = ["attack.execution"]
    tags_yaml = "\n".join(f"    - {t}" for t in tags)

    cmds: List[str] = []
    for ind in (static.get("script_indicators") or [])[:5]:
        cmds.append(ind["match"])
    for url in (iocs.get("urls") or [])[:3]:
        cmds.append(url)
    for dom in (iocs.get("domains") or [])[:3]:
        cmds.append(dom)

    if cmds:
        cmd_block = "\n".join(f"            - '{c}'" for c in cmds)
        detection = (
            "    selection_cmd:\n"
            "        CommandLine|contains:\n"
            f"{cmd_block}\n"
            "    selection_hash:\n"
            f"        Hashes|contains: '{sha256}'\n"
            "    condition: selection_cmd or selection_hash"
        )
    else:
        detection = (
            "    selection:\n"
            f"        Hashes|contains: '{sha256}'\n"
            "    condition: selection"
        )

    return (
        f"title: ValkyrieTrace Detection - {fname}\n"
        f"id: valkyrie-{sha256[:12] if sha256 else '000000000000'}\n"
        "status: experimental\n"
        f"description: Auto-generated behavioral/hash rule for {fname} ({ai.get('verdict', 'suspicious')})\n"
        "author: ValkyrieTrace AutoGen\n"
        f"date: {date_str}\n"
        "tags:\n"
        f"{tags_yaml}\n"
        "logsource:\n"
        "    category: process_creation\n"
        "    product: windows\n"
        "detection:\n"
        f"{detection}\n"
        f"level: {sev}"
    )
