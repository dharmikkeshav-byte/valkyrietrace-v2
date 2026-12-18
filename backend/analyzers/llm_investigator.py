"""LLM-driven investigation + gated document verdicting & conditional recommendations."""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

import config
from analyzers import rule_generator

SYSTEM_PROMPT = """You are a senior malware reverse engineer and threat hunter.
Given a static-analysis dossier, return STRICT JSON ONLY (no markdown fences):
{
  "executive_summary": "<=120 word plain-English summary",
  "verdict": "clean" | "informational" | "benign" | "suspicious" | "malicious",
  "malware_family": "<best-guess family or empty string>",
  "severity": "none" | "low" | "medium" | "high" | "critical",
  "confidence": 0.0-1.0,
  "attack_chain": [
    {"step": 1, "stage": "<MITRE Tactic>", "action": "<short action>", "evidence": "<dossier evidence>"}
  ],
  "mitre": [
    {"id": "Txxxx[.yyy]", "name": "<technique>", "tactic": "<tactic>", "evidence": "<why>"}
  ],
  "ioc_assessment": {
    "high_confidence": ["..."],
    "low_confidence": ["..."],
    "comments": "<short>"
  },
  "process_tree": [
    {"parent": "<proc>", "child": "<proc>", "via": "<api or technique>"}
  ],
  "recommendations": ["<imperative recommendation>"]
}"""


def _network_observables(iocs: Dict[str, Any]) -> List[str]:
    return (iocs.get("urls") or []) + (iocs.get("domains") or []) + (iocs.get("ipv4") or [])


def _has_active_execution_primitives(static: Dict[str, Any]) -> bool:
    pe = static.get("pe") or {}
    if pe.get("is_pe"):
        return True
    if static.get("script_indicators"):
        return True
    pdf_prims = (static.get("pdf") or {}).get("primitives") or {}
    active_pdf_keys = {"/JS", "/JavaScript", "/Launch", "/OpenAction", "/AA", "/SubmitForm", "/GoToR", "/EmbeddedFile"}
    if any(k in pdf_prims for k in active_pdf_keys):
        return True
    if (static.get("ooxml") or {}).get("has_vba_macros"):
        return True
    for child in (static.get("archive") or {}).get("children", []):
        if (child.get("pe") or {}).get("is_pe") or child.get("script_indicators"):
            return True
        cmime = (child.get("mime_type") or "").lower()
        if any(x in cmime for x in ("powershell", "bat", "vbscript", "javascript", "hta", "python", "shellscript", "dosexec", "elf", "mach-binary")):
            return True
    mime = (static.get("mime_type") or "").lower()
    if any(x in mime for x in ("powershell", "bat", "vbscript", "javascript", "hta", "python", "shellscript", "dosexec", "elf", "mach-binary")):
        return True
    return False


def _build_recommendations(static: Dict[str, Any], iocs: Dict[str, Any], verdict: str) -> List[str]:
    """Generate dynamic containment & hunting recommendations strictly from observed findings."""
    v = (verdict or "clean").lower()
    net_iocs = _network_observables(iocs)
    apis = static.get("suspicious_apis") or []
    scripts = static.get("script_indicators") or []
    has_signatures = bool(apis or scripts or net_iocs or static.get("packer_hints"))
    has_exec = _has_active_execution_primitives(static)
    arch = static.get("archive") or {}
    unscanned = arch.get("unscanned_entries") or []

    if v in ("inconclusive", "suspicious_unscanned", "unknown") or unscanned:
        recs: List[str] = []
        for u in unscanned[:4]:
            recs.append(
                f"Do not open or execute unscanned archive entry `{u['path']}` "
                f"({u.get('size_bytes', 0):,} bytes, status={u.get('status')}: {u.get('reason')})."
            )
        recs.append(
            "Decrypt or extract the unreadable payload inside an isolated analysis VM and resubmit the inner artifact for inspection."
        )
        if len(net_iocs) > 0:
            recs.append("Block extracted external URLs, domains, and IPs at DNS/proxy egress.")
        if has_signatures:
            recs.append("Deploy the generated YARA and Sigma rules into detection pipelines before containment.")
        recs.append("Hunt across EDR/email telemetry for the outer archive SHA-256 hash.")
        return recs

    if v in ("clean", "low", "informational", "benign") and len(net_iocs) == 0:
        recs = [
            "No active malicious primitives or network observables detected. No containment actions required; verify source provenance if unexpected."
        ]
        if has_exec:
            recs.append("Validate behavior inside an isolated sandbox VM before executing or opening.")
        return recs

    recs = []
    if len(net_iocs) > 0:
        recs.append("Block extracted external URLs, domains, and IPs at DNS/proxy egress.")
    if v in ("suspicious", "malicious") and has_signatures:
        recs.append("Deploy the generated YARA and Sigma rules into detection pipelines before containment.")
    if has_exec:
        recs.append("Validate behavior inside an isolated sandbox VM before executing or opening.")
    if v in ("suspicious", "malicious"):
        recs.append("Hunt across EDR telemetry for matching SHA-256 hashes and anomalous process activity.")

    if not recs:
        recs.append("No active malicious primitives or network observables detected. No containment actions required; verify source provenance if unexpected.")
    return recs


def _evaluate_verdict(static: Dict[str, Any], ml: Dict[str, Any], iocs: Dict[str, Any]) -> tuple[str, str, float]:
    """Tiered deterministic Verdict & Risk Scoring Matrix (Tier 0-3)."""
    apis = static.get("suspicious_apis") or []
    scripts = static.get("script_indicators") or []
    net_iocs = _network_observables(iocs)
    score = int(static.get("static_risk_score", 0))
    ml_p = float((ml or {}).get("calibrated_probability") or (ml or {}).get("malicious_probability") or 0.0)
    ml_anom = float((ml or {}).get("anomaly_score") or 0.0)
    ml_is_anom = bool((ml or {}).get("is_anomaly"))
    is_doc = bool(static.get("is_document"))

    if is_doc:
        pdf = static.get("pdf") or {}
        ooxml = static.get("ooxml") or {}
        prims = pdf.get("primitives") or {}
        has_open_action = ("/OpenAction" in prims) or ("/AA" in prims)
        has_exec_action = any(k in prims for k in ("/JavaScript", "/JS", "/Launch", "/SubmitForm")) or bool(ooxml.get("has_vba_macros"))
        has_embedded = ("/EmbeddedFile" in prims)
        has_hex_obf = bool(pdf.get("hex_obfuscated_tags"))
        has_uri = ("/URI" in prims) or (len(net_iocs) > 0)
        has_malformed = bool(pdf.get("malformed_xref") or pdf.get("embedded_executable"))

        # Tier 3: /JavaScript / /Launch / /SubmitForm combined with /OpenAction, embedded exe, or malformed XREF, or score >= 70
        if (has_exec_action and (has_open_action or has_malformed or has_embedded)) or score >= 70:
            sev = "critical" if (score >= 90 and has_malformed) else "high"
            return "malicious", sev, 0.92

        # Tier 2: /OpenAction or /AA, OR /EmbeddedFile, OR obfuscated PDF tags (#xx), OR score 40-69
        if has_open_action or has_embedded or has_hex_obf or has_exec_action or score >= 40:
            sev = "high" if score >= 55 else "medium"
            return "suspicious", sev, 0.78

        # Tier 1: External /URI links present OR (high structural/ML score >= 0.70), with 0 execution primitives
        if has_uri or max(ml_p, ml_anom) >= 0.70 or score >= 16:
            return "suspicious", "low", 0.66

        # Tier 0: 0 active scripts, 0 external URIs, 0 embedded files, normal structure
        return "clean", "none", 0.90

    if static.get("is_archive"):
        arch = static.get("archive") or {}
        scanned_scores = [
            int(c["static_risk_score"])
            for c in (arch.get("children") or [])
            if c.get("static_risk_score") is not None
        ]
        max_scanned = max(scanned_scores, default=0)
        if max_scanned >= 70 or (ml_p >= 0.80 and (apis or scripts or static.get("packer_hints"))):
            return "malicious", "high", 0.86
        if arch.get("has_unscanned_entries") or arch.get("has_encrypted_entries"):
            # Do NOT return CLEAN when any entry could not be extracted/scanned
            return "inconclusive", "medium", 0.35
        if max_scanned >= 28 or (max(ml_p, ml_anom) >= 0.65 and (apis or scripts or net_iocs or static.get("packer_hints"))) or len(scripts) >= 1 or len(net_iocs) >= 2 or arch.get("zip_bomb_warnings"):
            sev = "high" if max_scanned >= 55 else "medium"
            return "suspicious", sev, 0.72
        if max(ml_p, ml_anom) >= 0.75:
            return "informational", "low", 0.70
        return "clean", "none", 0.88

    # Binary / script path
    if score >= 55 or ml_p >= 0.80 or len(scripts) >= 3:
        return "malicious", "high", 0.80
    if score >= 28 or ml_p >= 0.58 or ml_is_anom or len(scripts) >= 1 or len(net_iocs) >= 2:
        return "suspicious", "medium", 0.66
    return "benign", "low", 0.76


def _apply_document_gate(res: Dict[str, Any], static: Dict[str, Any], ml: Dict[str, Any], iocs: Dict[str, Any]) -> Dict[str, Any]:
    """Enforce Tier 0-3 document & archive gating and dynamic recommendations."""
    if static.get("is_document") or static.get("is_archive"):
        verdict, sev, conf = _evaluate_verdict(static, ml, iocs)
        res["verdict"] = verdict
        res["severity"] = sev
        res["confidence"] = max(float(res.get("confidence") or 0), conf) if verdict in ("malicious", "suspicious") else conf

    res["recommendations"] = _build_recommendations(static, iocs, res.get("verdict", "clean"))
    return res


def _build_user_prompt(static: Dict[str, Any], ml: Dict[str, Any], iocs: Dict[str, Any]) -> str:
    pe = static.get("pe") or {}
    trimmed_imports = [
        {"dll": e.get("dll"), "functions": (e.get("functions") or [])[:25]}
        for e in (pe.get("imports") or [])[:20]
    ]
    dossier = {
        "filename": static.get("filename"),
        "filetype": static.get("filetype"),
        "mime_type": static.get("mime_type"),
        "is_document": static.get("is_document"),
        "size_bytes": static.get("size_bytes"),
        "hashes": static.get("hashes"),
        "entropy": static.get("entropy"),
        "raw_entropy": static.get("raw_entropy"),
        "static_risk_score": static.get("static_risk_score"),
        "packer_hints": static.get("packer_hints"),
        "suspicious_apis": static.get("suspicious_apis"),
        "script_indicators": static.get("script_indicators"),
        "pdf": static.get("pdf") or None,
        "ooxml": static.get("ooxml") or None,
        "pe_summary": {
            "arch": pe.get("arch"),
            "is_dll": pe.get("is_dll"),
            "is_exe": pe.get("is_exe"),
            "is_driver": pe.get("is_driver"),
            "sections": (pe.get("sections") or [])[:12],
            "imports": trimmed_imports,
        } if pe.get("is_pe") else None,
        "iocs": iocs,
        "ml_classifier": ml,
        "strings_sample": (static.get("strings_sample") or [])[:100],
    }
    return "Analyze this dossier and output strict JSON:\n\n" + json.dumps(dossier, indent=2, default=str)


def _extract_json(text: str) -> Dict[str, Any]:
    text = text.strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    first, last = text.find("{"), text.rfind("}")
    if first != -1 and last > first:
        text = text[first : last + 1]
    return json.loads(text)


def _call_anthropic(prompt: str) -> Dict[str, Any]:
    from anthropic import Anthropic
    client = Anthropic(api_key=config.ANTHROPIC_API_KEY)
    msg = client.messages.create(
        model=config.ANTHROPIC_MODEL,
        max_tokens=2200,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": prompt}],
    )
    txt = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
    return _extract_json(txt)


def _call_openai_compat(prompt: str, *, api_key: str, base_url: str | None, model: str, force_json: bool = True) -> Dict[str, Any]:
    from openai import OpenAI
    kwargs: Dict[str, Any] = {"api_key": api_key or "ollama"}
    if base_url:
        kwargs["base_url"] = base_url
    client = OpenAI(**kwargs)
    req: Dict[str, Any] = {
        "model": model,
        "temperature": 0.1,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
    }
    if force_json:
        req["response_format"] = {"type": "json_object"}
    try:
        rsp = client.chat.completions.create(**req)
    except Exception:
        req.pop("response_format", None)
        rsp = client.chat.completions.create(**req)
    return _extract_json(rsp.choices[0].message.content or "{}")


def _heuristic_fallback(static: Dict[str, Any], ml: Dict[str, Any], iocs: Dict[str, Any]) -> Dict[str, Any]:
    apis = [a["api"] for a in static.get("suspicious_apis", [])]
    scripts = static.get("script_indicators", [])
    score = int(static.get("static_risk_score", 0))
    ml_p = float((ml or {}).get("malicious_probability") or 0.0)
    net_iocs = _network_observables(iocs)

    verdict, sev, conf = _evaluate_verdict(static, ml, iocs)

    fname = static.get("filename", "sample.bin")
    chain: List[Dict[str, Any]] = []
    has_exec = _has_active_execution_primitives(static)
    tree: List[Dict[str, str]] = (
        [{"parent": "explorer.exe", "child": fname, "via": "User / Initial Execution"}]
        if has_exec else []
    )

    if scripts:
        for s in scripts[:3]:
            chain.append({
                "step": len(chain) + 1,
                "stage": "Execution",
                "action": s["indicator"],
                "evidence": f"Matched `{s['match']}` — {s['reason']}",
            })
        if any("PowerShell" in s["indicator"] or "IEX" in s["indicator"] for s in scripts):
            tree.append({"parent": fname, "child": "powershell.exe", "via": "T1059.001 Encoded/Dynamic Script"})
        elif any("PDF" in s["indicator"] for s in scripts):
            tree = [{"parent": "pdf_reader.exe", "child": fname, "via": "PDF Active Action / Script"}]

    if any(a in apis for a in ("URLDownloadToFileA", "InternetOpenA", "HttpSendRequestA", "WinHttpOpen")) or net_iocs:
        ev = ", ".join(net_iocs[:3]) if net_iocs else "WinINet/WinHTTP APIs present"
        chain.append({
            "step": len(chain) + 1,
            "stage": "Command and Control",
            "action": "Contact external staging or C2 infrastructure",
            "evidence": ev,
        })

    if any(a in apis for a in ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx")):
        chain.append({
            "step": len(chain) + 1,
            "stage": "Defense Evasion",
            "action": "Inject payload into a remote host process",
            "evidence": "Process injection API cluster detected",
        })
        tree.append({"parent": fname, "child": "svchost.exe", "via": "T1055 Process Injection"})

    if any(a in apis for a in ("RegSetValueExA", "RegCreateKeyExA")) or iocs.get("registry"):
        chain.append({
            "step": len(chain) + 1,
            "stage": "Persistence",
            "action": "Modify Windows Registry Run keys",
            "evidence": (iocs.get("registry") or ["Registry-write APIs"])[0],
        })

    if any(a in apis for a in ("CryptEncrypt", "BCryptEncrypt")):
        chain.append({
            "step": len(chain) + 1,
            "stage": "Impact",
            "action": "Perform bulk cryptographic operations",
            "evidence": "Encryption API imports detected",
        })

    if not chain:
        unscanned = (static.get("archive") or {}).get("unscanned_entries") or []
        if unscanned:
            for u in unscanned[:4]:
                chain.append({
                    "step": len(chain) + 1,
                    "stage": "Inspection Blocked",
                    "action": f"Unscanned archive entry ({u.get('status')})",
                    "evidence": f"{u.get('path')} ({u.get('size_bytes', 0):,} bytes) — {u.get('reason')}",
                })
        else:
            chain.append({
                "step": 1,
                "stage": "Triage",
                "action": "Baseline static & structural inspection completed",
                "evidence": "No active malicious primitives or high-risk behavioral indicators detected",
            })

    family = ""
    if any("Mimikatz" in s["match"] or "lsass" in s["match"].lower() for s in scripts):
        family = "CredentialHarvester.Generic"
    elif scripts and net_iocs:
        family = "ScriptDropper.Generic"
    elif static.get("packer_hints"):
        family = "PackedBinary.Generic"

    pdf_info = static.get("pdf") or {}
    arch_info = static.get("archive") or {}
    outer_ent = static.get("outer_entropy")
    if outer_ent is None:
        outer_ent = static.get("raw_entropy")
    outer_ent_str = f"{outer_ent}/8.0" if outer_ent is not None else "N/A"
    inner_ent = arch_info.get("max_child_entropy")
    inner_ent_str = f"{inner_ent}/8.0" if inner_ent is not None else "N/A (unreadable/encrypted)"

    if pdf_info.get("is_pdf"):
        entropy_note = f"structural entropy {static.get('entropy')}/8.0 (raw {outer_ent_str} across compressed streams)"
    elif arch_info.get("is_archive"):
        entropy_note = (
            f"unpacked {arch_info.get('scanned_count', 0)}/{arch_info.get('leaf_count', 0)} inner file(s) "
            f"across {arch_info.get('max_depth_reached', 1)} level(s), "
            f"max inner entropy {inner_ent_str} (outer archive entropy {outer_ent_str})"
        )
    else:
        entropy_note = f"entropy {outer_ent_str}"

    ml_raw_p = (ml or {}).get("calibrated_probability")
    if ml_raw_p is None:
        ml_raw_p = (ml or {}).get("malicious_probability")
    ml_anom = (ml or {}).get("anomaly_score")
    if ml_raw_p is not None:
        ml_str = f"calibrated malware probability {float(ml_raw_p):.0%}"
    elif ml_anom is not None:
        ml_str = f"unsupervised/heuristic anomaly score {ml_anom}"
    else:
        ml_str = "N/A (unscanned)"

    unscanned_note = ""
    unscanned_list = arch_info.get("unscanned_entries") or []
    if unscanned_list:
        details = "; ".join(
            f"{u['path']} ({u.get('size_bytes', 0):,} bytes, {u.get('status')}: {u.get('reason')})"
            for u in unscanned_list[:3]
        )
        unscanned_note = f" WARNING: Archive contains unreadable/encrypted entry — payload was not inspected ({details})."

    summary = (
        f"Static & anomaly triage for {fname} ({static.get('filetype')}) yielded a "
        f"static risk score of {score}/100, {entropy_note}, and ML {ml_str}. "
        f"Detected {len(apis)} suspicious APIs, {len(scripts)} script/active indicators, and "
        f"{len(net_iocs)} network observables. Verdict: {verdict.upper()}.{unscanned_note}"
    )

    return {
        "executive_summary": summary,
        "verdict": verdict,
        "malware_family": family,
        "severity": sev,
        "confidence": conf,
        "attack_chain": chain,
        "mitre": [],
        "ioc_assessment": {
            "high_confidence": net_iocs[:6],
            "low_confidence": (iocs.get("filepaths") or [])[:4],
            "comments": "No network IOCs observed." if not net_iocs else "Deterministic heuristic IOC triage.",
        },
        "process_tree": tree,
        "recommendations": _build_recommendations(static, iocs, verdict),
        "_provider": "heuristic",
    }


def _apply_spam_overlay(
    res: Dict[str, Any],
    static: Dict[str, Any],
    iocs: Dict[str, Any],
    spam: Dict[str, Any] | None,
) -> Dict[str, Any]:
    """Promote spam/phishing verdicts when content analysis flags spam/phishing on non-malicious files."""
    if not spam or not spam.get("analyzed") or not spam.get("is_spam"):
        return res

    cur_verdict = (res.get("verdict") or "").lower()
    spam_cls = (spam.get("classification") or "spam").lower()
    spam_score = int(spam.get("spam_score") or 0)

    if cur_verdict in ("clean", "benign", "informational", "suspicious"):
        res["verdict"] = spam_cls
        res["severity"] = "high" if spam_score >= 70 else "medium"
        res["confidence"] = max(float(res.get("confidence") or 0.0), float(spam.get("confidence") or 0.78))

    signals = spam.get("signals") or []
    if signals:
        sig_names = ", ".join(s["indicator"] for s in signals[:4])
        res["executive_summary"] = (
            f"{res.get('executive_summary', '')} "
            f"Spam/Phishing Engine: {spam_cls.upper()} ({spam_score}/100) — detected {sig_names}."
        ).strip()
        chain = res.get("attack_chain") or []
        if len(chain) == 1 and chain[0].get("stage") == "Triage":
            chain = []
        for s in signals[:3]:
            chain.append({
                "step": len(chain) + 1,
                "stage": "Initial Access",
                "action": s["indicator"],
                "evidence": s["evidence"],
            })
        res["attack_chain"] = chain

    recs = res.get("recommendations") or []
    if cur_verdict in ("clean", "benign", "informational") or any("No containment actions required" in r for r in recs):
        recs = []
    spam_recs = [
        f"Quarantine message/file as {spam_cls.upper()} and block sender/Reply-To domains at the email gateway.",
        "Do not click embedded links, submit credentials, or open attachments without out-of-band verification.",
    ]
    if spam.get("extracted_links") or _network_observables(iocs):
        spam_recs.append("Block extracted external URLs, domains, and IPs at DNS/proxy egress.")
    res["recommendations"] = list(dict.fromkeys(spam_recs + recs))
    return res


def investigate(
    static: Dict[str, Any],
    ml: Dict[str, Any],
    iocs: Dict[str, Any],
    *,
    spam: Dict[str, Any] | None = None,
) -> Dict[str, Any]:
    provider = config.llm_provider()
    prompt = _build_user_prompt(static, ml, iocs)
    try:
        if provider == "anthropic":
            res = _call_anthropic(prompt)
        elif provider == "groq":
            res = _call_openai_compat(prompt, api_key=config.GROQ_API_KEY, base_url=config.GROQ_BASE_URL, model=config.GROQ_MODEL)
        elif provider == "openrouter":
            res = _call_openai_compat(prompt, api_key=config.OPENROUTER_API_KEY, base_url=config.OPENROUTER_BASE_URL, model=config.OPENROUTER_MODEL)
        elif provider == "together":
            res = _call_openai_compat(prompt, api_key=config.TOGETHER_API_KEY, base_url=config.TOGETHER_BASE_URL, model=config.TOGETHER_MODEL)
        elif provider == "ollama":
            res = _call_openai_compat(prompt, api_key="ollama", base_url=config.OLLAMA_BASE_URL or "http://127.0.0.1:11434/v1", model=config.OLLAMA_MODEL, force_json=False)
        elif provider == "openai":
            res = _call_openai_compat(prompt, api_key=config.OPENAI_API_KEY, base_url=config.OPENAI_BASE_URL or None, model=config.OPENAI_MODEL)
        else:
            res = _heuristic_fallback(static, ml, iocs)
        res.setdefault("_provider", provider)
        res = _apply_document_gate(res, static, ml, iocs)
        return _apply_spam_overlay(res, static, iocs, spam)
    except Exception as exc:
        fb = _heuristic_fallback(static, ml, iocs)
        fb["_provider"] = f"{provider}-fallback"
        fb["_error"] = str(exc)
        fb = _apply_document_gate(fb, static, ml, iocs)
        return _apply_spam_overlay(fb, static, iocs, spam)


def _offline_chat_reply(dossier: Dict[str, Any], question: str) -> str:
    """Smart deterministic SOC analyst response when no external LLM key is set."""
    q = question.lower()
    stat = dossier.get("static") or {}
    ai = dossier.get("ai") or {}
    ml = dossier.get("ml") or {}
    iocs = dossier.get("iocs") or {}
    mitre = dossier.get("mitre") or []

    if "yara" in q:
        rule = rule_generator.generate_yara(stat, iocs, ai)
        return f"Here is a YARA rule generated from `{stat.get('filename')}`'s hashes, indicators, and APIs:\n\n```yara\n{rule}\n```"

    if "sigma" in q:
        rule = rule_generator.generate_sigma(stat, iocs, mitre, ai)
        return f"Here is a Sigma detection rule targeting this sample's behaviors and hash:\n\n```yaml\n{rule}\n```"

    if "remediat" in q or "contain" in q or "step" in q:
        recs = ai.get("recommendations") or []
        bullets = "\n".join(f"- {r}" for r in recs)
        return f"**Recommended Containment & Triage Steps for `{stat.get('filename')}`:**\n{bullets}"

    if "manager" in q or "plain" in q or "non-technical" in q or "summary" in q:
        return (
            f"**Plain-English Summary:**\n\n"
            f"The file `{stat.get('filename')}` was classified as **{(ai.get('verdict') or 'unknown').upper()}** "
            f"with **{(ai.get('severity') or 'unknown').upper()}** severity. "
            f"{ai.get('executive_summary', '')}"
        )

    apis = [a["api"] for a in (stat.get("suspicious_apis") or [])[:6]]
    scripts = [s["indicator"] for s in (stat.get("script_indicators") or [])[:5]]
    net = _network_observables(iocs)
    m_ids = [f"`{m['id']}` ({m['name']})" for m in mitre[:6]]

    return (
        f"**Dossier Evidence Breakdown for `{stat.get('filename')}`** *(offline heuristic analyst)*:\n"
        f"- **Verdict & Scores:** `{(ai.get('verdict') or 'unknown').upper()}` · Static risk `{stat.get('static_risk_score', 0)}/100` · "
        f"ML anomaly `{round((ml.get('malicious_probability') or 0) * 100)}%` · Structural entropy `{stat.get('entropy')}/8.0`\n"
        f"- **Suspicious APIs:** {', '.join(f'`{a}`' for a in apis) if apis else 'None detected'}\n"
        f"- **Script / Active Indicators:** {', '.join(scripts) if scripts else 'None detected'}\n"
        f"- **Network IOCs:** {', '.join(f'`{n}`' for n in net[:5]) if net else 'None extracted'}\n"
        f"- **MITRE ATT&CK:** {', '.join(m_ids) if m_ids else 'None mapped'}"
    )


def chat(dossier: Dict[str, Any], history: List[Dict[str, str]]) -> Dict[str, str]:
    provider = config.llm_provider()
    last_user = next((m["content"] for m in reversed(history or []) if m.get("role") == "user"), "")

    if provider == "heuristic":
        return {"response": _offline_chat_reply(dossier, last_user), "provider": "heuristic"}

    stat = dossier.get("static") or {}
    ai = dossier.get("ai") or {}
    context = {
        "filename": stat.get("filename"),
        "filetype": stat.get("filetype"),
        "hashes": stat.get("hashes"),
        "entropy": stat.get("entropy"),
        "static_risk_score": stat.get("static_risk_score"),
        "suspicious_apis": stat.get("suspicious_apis"),
        "script_indicators": stat.get("script_indicators"),
        "iocs": dossier.get("iocs"),
        "mitre": dossier.get("mitre"),
        "verdict": ai.get("verdict"),
        "severity": ai.get("severity"),
        "executive_summary": ai.get("executive_summary"),
        "attack_chain": ai.get("attack_chain"),
    }
    sys_msg = (
        "You are ValkyrieTrace's senior SOC analyst. Answer concisely using ONLY "
        "the provided dossier. You may write YARA/Sigma rules and containment steps."
    )
    msgs = [
        {"role": "user", "content": "Dossier JSON:\n```json\n" + json.dumps(context, default=str)[:9000] + "\n```"},
        {"role": "assistant", "content": f"Dossier loaded for `{stat.get('filename')}`."},
    ] + (history or [])

    try:
        if provider == "anthropic":
            from anthropic import Anthropic
            rsp = Anthropic(api_key=config.ANTHROPIC_API_KEY).messages.create(
                model=config.ANTHROPIC_MODEL, max_tokens=1500, system=sys_msg, messages=msgs
            )
            txt = "".join(b.text for b in rsp.content if getattr(b, "type", "") == "text")
            return {"response": txt, "provider": provider}

        from openai import OpenAI
        cfg = {
            "groq": (config.GROQ_API_KEY, config.GROQ_BASE_URL, config.GROQ_MODEL),
            "openrouter": (config.OPENROUTER_API_KEY, config.OPENROUTER_BASE_URL, config.OPENROUTER_MODEL),
            "together": (config.TOGETHER_API_KEY, config.TOGETHER_BASE_URL, config.TOGETHER_MODEL),
            "ollama": ("ollama", config.OLLAMA_BASE_URL or "http://127.0.0.1:11434/v1", config.OLLAMA_MODEL),
            "openai": (config.OPENAI_API_KEY, config.OPENAI_BASE_URL or None, config.OPENAI_MODEL),
        }[provider]
        kw: Dict[str, Any] = {"api_key": cfg[0] or "ollama"}
        if cfg[1]:
            kw["base_url"] = cfg[1]
        rsp = OpenAI(**kw).chat.completions.create(
            model=cfg[2], temperature=0.2, messages=[{"role": "system", "content": sys_msg}] + msgs
        )
        return {"response": rsp.choices[0].message.content or "", "provider": provider}
    except Exception:
        return {"response": _offline_chat_reply(dossier, last_user), "provider": f"{provider}-offline"}
