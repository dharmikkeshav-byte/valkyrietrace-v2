"""Forensic PDF report generator using ReportLab, matplotlib, and networkx."""
from __future__ import annotations

import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

import config

DARK   = colors.HexColor("#0B111E")
NAVY   = colors.HexColor("#112240")
ACCENT = colors.HexColor("#0284C7")
SOFT   = colors.HexColor("#F1F5F9")
WARN   = colors.HexColor("#FEF3C7")
BORDER = colors.HexColor("#CBD5E1")
RED    = colors.HexColor("#B91C1C")
AMBER  = colors.HexColor("#B45309")
GREEN  = colors.HexColor("#15803D")


def _verdict_color(val: str):
    return {
        "malicious": RED,
        "phishing": RED,
        "critical": RED,
        "high": RED,
        "suspicious": AMBER,
        "spam": AMBER,
        "inconclusive": AMBER,
        "suspicious_unscanned": AMBER,
        "unknown": AMBER,
        "medium": AMBER,
        "benign": GREEN,
        "clean": GREEN,
        "low": GREEN,
        "none": GREEN,
        "informational": ACCENT,
    }.get((val or "").lower(), NAVY)


def _esc(text: Any) -> str:
    s = str(text if text is not None else "")
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _process_tree_png(tree: List[Dict[str, str]]) -> bytes | None:
    if not tree:
        return None
    G = nx.DiGraph()
    for e in tree:
        G.add_edge(e.get("parent") or "?", e.get("child") or "?", via=e.get("via", ""))
    if G.number_of_edges() == 0:
        return None

    roots = [n for n, d in G.in_degree() if d == 0] or [next(iter(G.nodes))]
    depth: Dict[str, int] = {}
    for r in roots:
        for n, d in nx.single_source_shortest_path_length(G, r).items():
            depth[n] = max(depth.get(n, 0), d)
    layers: Dict[int, List[str]] = {}
    for n, d in depth.items():
        layers.setdefault(d, []).append(n)
    pos = {}
    for d, nodes in layers.items():
        for i, n in enumerate(sorted(nodes)):
            pos[n] = (i - (len(nodes) - 1) / 2.0, -d)

    fig, ax = plt.subplots(figsize=(7.0, 3.4), dpi=150)
    nx.draw_networkx_edges(G, pos, ax=ax, arrows=True, edge_color="#0284C7", width=1.6, arrowsize=14)
    nx.draw_networkx_nodes(G, pos, ax=ax, node_color="#E0F2FE", edgecolors="#0B111E", linewidths=1.3, node_size=2200)
    nx.draw_networkx_labels(G, pos, ax=ax, font_size=8, font_color="#0B111E")
    edge_labels = {(u, v): (d.get("via") or "")[:24] for u, v, d in G.edges(data=True) if d.get("via")}
    if edge_labels:
        nx.draw_networkx_edge_labels(G, pos, edge_labels=edge_labels, ax=ax, font_size=7, font_color="#334155")
    ax.axis("off")
    fig.tight_layout()
    buf = io.BytesIO()
    fig.savefig(buf, format="png", bbox_inches="tight")
    plt.close(fig)
    return buf.getvalue()


def _std_table_style() -> TableStyle:
    return TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 7.8),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ])


def _kv_table_style() -> TableStyle:
    return TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), SOFT),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ])


def generate(payload: Dict[str, Any]) -> Path:
    aid = payload["analysis_id"]
    out_path = Path(config.REPORT_DIR) / f"{aid}.pdf"
    stat = payload.get("static") or {}
    ai   = payload.get("ai") or {}
    ml   = payload.get("ml") or {}
    ti   = payload.get("threat_intel") or {}
    iocs = payload.get("iocs") or {}
    ioc_records = payload.get("ioc_records") or []
    mitre = payload.get("mitre") or []
    hashes = stat.get("hashes") or {}

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("VTitle", parent=styles["Heading1"], fontSize=20, textColor=DARK, spaceAfter=4))
    styles.add(ParagraphStyle("VSub", parent=styles["Normal"], fontSize=10, textColor=ACCENT, spaceAfter=12))
    styles.add(ParagraphStyle("VH1", parent=styles["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=6))
    styles.add(ParagraphStyle("VBody", parent=styles["Normal"], fontSize=9.0, leading=12.5))
    styles.add(ParagraphStyle("VNote", parent=styles["Normal"], fontSize=8.4, leading=11.5, textColor=AMBER))
    styles.add(ParagraphStyle("VWrap", parent=styles["Normal"], fontName="Courier", fontSize=7.6, leading=10.2, wordWrap="CJK"))
    styles.add(ParagraphStyle("VBodyWrap", parent=styles["Normal"], fontSize=8.0, leading=10.8, wordWrap="CJK"))

    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=A4,
        leftMargin=16 * mm,
        rightMargin=16 * mm,
        topMargin=16 * mm,
        bottomMargin=16 * mm,
    )
    story: List[Any] = []

    story.append(Paragraph("ValkyrieTrace · Threat Triage Dossier", styles["VTitle"]))
    story.append(Paragraph(
        f"Analysis ID: {_esc(aid)} &nbsp;|&nbsp; Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
        styles["VSub"],
    ))

    verdict = (ai.get("verdict") or "unknown").upper()
    severity = (ai.get("severity") or "unknown").upper()
    is_cal = bool(ml.get("probability_calibrated"))
    cal_prob = ml.get("calibrated_probability") if ml.get("calibrated_probability") is not None else ml.get("malicious_probability")
    anom_score = ml.get("anomaly_score")
    if is_cal and cal_prob is not None:
        ml_hdr = "Calibrated ML"
        ml_str = f"{round(float(cal_prob) * 100)}%"
    elif anom_score is not None:
        ml_hdr = "ML Anomaly"
        ml_str = f"{anom_score}"
    elif cal_prob is not None:
        ml_hdr = "ML Score"
        ml_str = f"{round(float(cal_prob) * 100)}%"
    else:
        ml_hdr = "ML Anomaly"
        ml_str = "N/A"

    static_score = stat.get("static_risk_score")
    risk_str = "N/A" if static_score is None else f"{static_score}/100"

    kpi = Table(
        [
            ["Verdict", "Severity", "Confidence", "Static Risk", ml_hdr],
            [verdict, severity, f"{round((ai.get('confidence') or 0) * 100)}%", risk_str, ml_str],
        ],
        colWidths=[35 * mm] * 5,
    )
    kpi.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, 1), SOFT),
        ("TEXTCOLOR", (0, 1), (0, 1), _verdict_color(verdict)),
        ("TEXTCOLOR", (1, 1), (1, 1), _verdict_color(severity)),
        ("FONTNAME", (0, 0), (-1, -1), "Helvetica-Bold"),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("BOX", (0, 0), (-1, -1), 0.75, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.extend([kpi, Spacer(1, 10)])

    story.append(Paragraph("Executive Summary", styles["VH1"]))
    story.append(Paragraph(_esc(ai.get("executive_summary") or "No summary available."), styles["VBody"]))

    # Limitations & Uncertainty
    limitations: List[str] = []
    if not ai.get("runtime_behavior_available"):
        limitations.append(ai.get("uncertainty_and_limitations") or "No runtime execution data available; findings reflect static analysis only.")
    if ml.get("is_prototype"):
        limitations.append("ML Prototype Notice: Current Isolation Forest baseline was trained on synthetic distributions; anomaly scores are not calibrated malware probabilities.")
    pe = stat.get("pe") or {}
    if pe.get("has_signature") and not pe.get("signature_verified"):
        limitations.append(pe.get("signature_note") or "Authenticode security directory present; cryptographic signature verification is not performed offline.")
    if limitations:
        story.append(Paragraph("Limitations &amp; Uncertainty", styles["VH1"]))
        for lim in limitations:
            story.append(Paragraph(f"• {_esc(lim)}", styles["VNote"]))

    story.append(Paragraph("Artifact Metadata", styles["VH1"]))
    arch = stat.get("archive") or {}
    outer_ent = stat.get("outer_entropy")
    if outer_ent is None:
        outer_ent = stat.get("raw_entropy")
    ent_val = stat.get("entropy")

    def _fmt_ent(v: Any) -> str:
        return "N/A" if v is None else f"{v} / 8.0"

    hash_prefix = "Outer Artifact " if arch.get("is_archive") else ""
    meta_rows = [
        ["Filename", Paragraph(_esc(stat.get("filename")), styles["VWrap"])],
        ["File Type", Paragraph(_esc(stat.get("filetype")), styles["VBodyWrap"])],
        ["Size", f"{int(stat.get('size_bytes') or 0):,} bytes"],
    ]
    if arch.get("is_archive"):
        meta_rows.append(["Outer Archive Entropy", _fmt_ent(outer_ent)])
        meta_rows.append(["Inner Max Entropy", "N/A (unreadable/encrypted)" if ent_val is None else _fmt_ent(ent_val)])
    elif (stat.get("pdf") or {}).get("is_pdf"):
        meta_rows.append(["Structural Entropy", _fmt_ent(ent_val)])
        meta_rows.append(["Outer Raw Entropy", _fmt_ent(outer_ent)])
    else:
        meta_rows.append(["Entropy", _fmt_ent(outer_ent if outer_ent is not None else ent_val)])

    meta_rows.extend([
        [f"{hash_prefix}MD5", Paragraph(_esc(hashes.get("md5")), styles["VWrap"])],
        [f"{hash_prefix}SHA-1", Paragraph(_esc(hashes.get("sha1")), styles["VWrap"])],
        [f"{hash_prefix}SHA-256", Paragraph(_esc(hashes.get("sha256")), styles["VWrap"])],
        ["AI Engine", _esc(ai.get("_provider") or "heuristic")],
    ])
    if pe.get("is_pe"):
        if pe.get("has_overlay"):
            meta_rows.append(["PE Overlay", f"offset={pe.get('overlay_offset')}, size={pe.get('overlay_size', 0):,} B, entropy={pe.get('overlay_entropy')}"])
        meta_rows.append(["PE Authenticode", _esc(pe.get("signature_note") or ("Present (unverified)" if pe.get("has_signature") else "None"))])
    meta_tbl = Table(meta_rows, colWidths=[42 * mm, 133 * mm])
    meta_tbl.setStyle(_kv_table_style())
    story.append(meta_tbl)

    # Runtime Execution Telemetry (never invent static process trees)
    story.append(Paragraph("Runtime Execution Telemetry", styles["VH1"]))
    has_runtime = bool(ai.get("runtime_behavior_available")) and bool(ai.get("process_tree"))
    if has_runtime:
        png = _process_tree_png(ai.get("process_tree") or [])
        if png:
            story.append(Image(io.BytesIO(png), width=165 * mm, height=80 * mm))
    else:
        story.append(Paragraph(
            _esc(ai.get("dynamic_trace_note") or "No runtime execution data available — static analysis only."),
            styles["VBody"],
        ))

    # ML Provenance & Explainability
    if ml:
        story.append(Paragraph("ML Model Provenance &amp; Explainability", styles["VH1"]))
        ml_metrics = ml.get("metrics") or {}
        ml_rows = [
            ["Algorithm", _esc(ml.get("model_algorithm") or "—")],
            ["Score Type", _esc(ml.get("score_type") or ("calibrated" if is_cal else "unsupervised_anomaly_score"))],
            ["Probability Calibrated", "YES" if is_cal else "No (anomaly/heuristic score only)"],
            ["Dataset / Provenance", _esc(ml.get("dataset_source") or ("synthetic_prototype" if ml.get("is_prototype") else "—"))],
            ["Threshold / Label", f"{ml.get('threshold', 'n/a')} · {_esc(ml.get('label') or '—')}"],
        ]
        if ml_metrics.get("roc_auc") is not None or ml_metrics.get("test_auc") is not None:
            ml_rows.append(["Test Metrics", _esc(f"ROC-AUC={ml_metrics.get('roc_auc', ml_metrics.get('test_auc'))}, PR-AUC={ml_metrics.get('pr_auc', 'n/a')}, F1={ml_metrics.get('f1', 'n/a')}")])
        ml_tbl = Table(ml_rows, colWidths=[45 * mm, 130 * mm])
        ml_tbl.setStyle(_kv_table_style())
        story.append(ml_tbl)

        explanations = ml.get("explanations") or []
        if explanations:
            story.append(Spacer(1, 5))
            exp_rows = [["Top Feature", "Value", "Contribution / Z-Score", "Direction"]]
            for ex in explanations[:8]:
                val_c = ex.get("contribution") if ex.get("contribution") is not None else ex.get("z_score")
                exp_rows.append([
                    Paragraph(_esc(ex.get("feature")), styles["VWrap"]),
                    str(ex.get("value", "")),
                    str(val_c if val_c is not None else ""),
                    _esc(ex.get("direction") or ""),
                ])
            et = Table(exp_rows, colWidths=[60 * mm, 28 * mm, 42 * mm, 45 * mm])
            et.setStyle(_std_table_style())
            story.append(et)

    # Threat Intelligence
    story.append(Paragraph("External Threat Intelligence", styles["VH1"]))
    if not ti:
        story.append(Paragraph("No threat intelligence metadata recorded (legacy or disabled analysis).", styles["VBody"]))
    else:
        provs = ti.get("providers") or {}
        vt = provs.get("virustotal") or {}
        mb = provs.get("malwarebazaar") or {}
        ti_rows = [
            ["Overall TI Status", f"{_esc((ti.get('status') or 'disabled').upper())} (hash-only={bool(ti.get('hash_lookup_only', True))})"],
            ["VirusTotal", _esc(f"status={vt.get('status', 'n/a')}" + (f", malicious={vt.get('malicious_count')}/{vt.get('total_engines')}" if vt.get("status") == "ok" else ""))],
            ["MalwareBazaar", _esc(f"status={mb.get('status', 'n/a')}" + (f", family={mb.get('malware_family')}" if mb.get("malware_family") else ""))],
        ]
        ti_tbl = Table(ti_rows, colWidths=[45 * mm, 130 * mm])
        ti_tbl.setStyle(_kv_table_style())
        story.append(ti_tbl)

    # Separated APIs & API Combinations
    imp_apis = stat.get("imported_apis") or []
    str_apis = stat.get("string_apis") or []
    combos = stat.get("api_combinations") or []
    legacy_apis = stat.get("suspicious_apis") or []
    if imp_apis or str_apis or combos or legacy_apis:
        story.append(Paragraph("Suspicious APIs &amp; Behavioral Combinations", styles["VH1"]))
        if combos:
            crows = [["Cluster", "MITRE", "Matched APIs & Sources"]]
            for c in combos[:10]:
                api_txt = ", ".join(f"{a['api']} ({'/'.join(a.get('sources') or [])})" for a in (c.get("apis") or []))
                crows.append([
                    Paragraph(_esc(c.get("name")), styles["VBodyWrap"]),
                    _esc(c.get("mitre_id") or ""),
                    Paragraph(_esc(api_txt), styles["VBodyWrap"]),
                ])
            ct_api = Table(crows, colWidths=[50 * mm, 24 * mm, 101 * mm])
            ct_api.setStyle(_std_table_style())
            story.extend([ct_api, Spacer(1, 5)])

        api_rows = [["API", "Source", "Context"]]
        if imp_apis or str_apis:
            for a in imp_apis[:15]:
                api_rows.append([Paragraph(_esc(a.get("api")), styles["VWrap"]), "pe_import", Paragraph(_esc(a.get("reason")), styles["VBodyWrap"])])
            for a in str_apis[:15]:
                api_rows.append([Paragraph(_esc(a.get("api")), styles["VWrap"]), "extracted_string", Paragraph(_esc(a.get("reason")), styles["VBodyWrap"])])
        else:
            for a in legacy_apis[:20]:
                api_rows.append([Paragraph(_esc(a.get("api")), styles["VWrap"]), _esc(a.get("source") or "legacy"), Paragraph(_esc(a.get("reason")), styles["VBodyWrap"])])
        if len(api_rows) > 1:
            atbl = Table(api_rows, colWidths=[45 * mm, 32 * mm, 98 * mm])
            atbl.setStyle(_std_table_style())
            story.append(atbl)

    chain = ai.get("attack_chain") or []
    if chain:
        story.append(Paragraph("Attack Chain Capabilities (Static Triage)", styles["VH1"]))
        rows = [["#", "Stage", "Status", "Action", "Evidence"]]
        for c in chain:
            rows.append([
                str(c.get("step", "")),
                Paragraph(_esc(c.get("stage")), styles["VBodyWrap"]),
                _esc(c.get("status") or "inferred"),
                Paragraph(_esc(c.get("action")), styles["VBodyWrap"]),
                Paragraph(_esc(c.get("evidence")), styles["VBodyWrap"]),
            ])
        ct = Table(rows, colWidths=[9 * mm, 28 * mm, 24 * mm, 50 * mm, 64 * mm])
        ct.setStyle(_std_table_style())
        story.append(ct)

    if arch.get("is_archive") and arch.get("children"):
        story.append(Paragraph("Archive Contents (Recursive Unpack)", styles["VH1"]))
        arows = [["Inner Path", "Status", "Type / Details", "Inner SHA-256", "Entropy", "Risk"]]
        for c in arch["children"][:30]:
            c_status = c.get("extraction_status") or ("encrypted" if c.get("encrypted") else "ok")
            c_ent = "N/A" if c.get("entropy") is None else str(c.get("entropy"))
            c_risk = "N/A" if c.get("static_risk_score") is None else f"{c.get('static_risk_score')}/100"
            c_sha = c.get("sha256") or "N/A"
            c_detail = c.get("filetype") or ""
            if c.get("error"):
                c_detail = f"{c_detail}: {c['error']}"
            arows.append([
                Paragraph(_esc(c.get("path")), styles["VWrap"]),
                Paragraph(_esc(c_status.upper()), styles["VBodyWrap"]),
                Paragraph(_esc(c_detail), styles["VBodyWrap"]),
                Paragraph(_esc(c_sha), styles["VWrap"]),
                c_ent,
                c_risk,
            ])
        at = Table(arows, colWidths=[45 * mm, 18 * mm, 42 * mm, 38 * mm, 16 * mm, 16 * mm])
        at.setStyle(_std_table_style())
        story.append(at)

    if mitre:
        story.append(Paragraph("MITRE ATT&amp;CK Coverage", styles["VH1"]))
        mrows = [["ID", "Tactic", "Technique", "Status", "Conf.", "Source", "Evidence"]]
        for m in mitre[:25]:
            mrows.append([
                _esc(m.get("id")),
                Paragraph(_esc(m.get("tactic")), styles["VBodyWrap"]),
                Paragraph(_esc(m.get("name")), styles["VBodyWrap"]),
                _esc(m.get("detection_status") or "inferred"),
                _esc(m.get("confidence") or "—"),
                _esc(m.get("evidence_source") or "—"),
                Paragraph(_esc(m.get("evidence")), styles["VBodyWrap"]),
            ])
        mt = Table(mrows, colWidths=[20 * mm, 24 * mm, 32 * mm, 18 * mm, 14 * mm, 22 * mm, 45 * mm])
        mt.setStyle(_std_table_style())
        story.append(mt)

    if ioc_records:
        story.append(Paragraph("Extracted Indicators of Compromise", styles["VH1"]))
        irows = [["Type", "Normalized Value", "Raw / Defanged", "Class.", "Conf.", "Source"]]
        for rec in ioc_records[:40]:
            raw_disp = rec.get("raw") if rec.get("defanged") else "—"
            irows.append([
                _esc(rec.get("type")),
                Paragraph(_esc(rec.get("value")), styles["VWrap"]),
                Paragraph(_esc(raw_disp), styles["VWrap"]),
                _esc(rec.get("classification") or "extracted"),
                str(rec.get("confidence") if rec.get("confidence") is not None else "—"),
                _esc(rec.get("source") or "extracted_strings"),
            ])
        it = Table(irows, colWidths=[18 * mm, 52 * mm, 34 * mm, 24 * mm, 14 * mm, 33 * mm])
        it.setStyle(_std_table_style())
        story.append(it)
    else:
        ioc_rows = [["Type", "Value"]]
        for k, vals in iocs.items():
            for v in (vals or [])[:8]:
                ioc_rows.append([_esc(k), Paragraph(_esc(v), styles["VBodyWrap"])])
        if len(ioc_rows) > 1:
            story.append(Paragraph("Extracted Indicators of Compromise", styles["VH1"]))
            it = Table(ioc_rows, colWidths=[30 * mm, 145 * mm])
            it.setStyle(_std_table_style())
            story.append(it)

    spam = payload.get("spam") or {}
    if spam.get("analyzed"):
        story.append(Paragraph("Spam &amp; Phishing Assessment", styles["VH1"]))
        s_rows = [
            ["Classification", (spam.get("classification") or "clean").upper()],
            ["Spam / Phishing Score", f"{spam.get('spam_score', 0)} / 100"],
        ]
        for sig in (spam.get("signals") or [])[:8]:
            s_rows.append([Paragraph(_esc(sig.get("indicator")), styles["VBodyWrap"]), Paragraph(_esc(sig.get("evidence")), styles["VBodyWrap"])])
        stbl = Table(s_rows, colWidths=[50 * mm, 125 * mm])
        stbl.setStyle(_kv_table_style())
        story.append(stbl)

    recs = ai.get("recommendations") or []
    if recs:
        story.append(Paragraph("Containment &amp; Hunting Recommendations", styles["VH1"]))
        for r in recs:
            story.append(Paragraph(f"• {_esc(r)}", styles["VBody"]))

    doc.build(story)
    return out_path
