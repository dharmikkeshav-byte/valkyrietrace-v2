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
    s = str(text or "")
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


def generate(payload: Dict[str, Any]) -> Path:
    aid = payload["analysis_id"]
    out_path = Path(config.REPORT_DIR) / f"{aid}.pdf"
    stat = payload.get("static") or {}
    ai   = payload.get("ai") or {}
    ml   = payload.get("ml") or {}
    iocs = payload.get("iocs") or {}
    mitre = payload.get("mitre") or []
    hashes = stat.get("hashes") or {}

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle("VTitle", parent=styles["Heading1"], fontSize=20, textColor=DARK, spaceAfter=4))
    styles.add(ParagraphStyle("VSub", parent=styles["Normal"], fontSize=10, textColor=ACCENT, spaceAfter=12))
    styles.add(ParagraphStyle("VH1", parent=styles["Heading2"], fontSize=13, textColor=NAVY, spaceBefore=12, spaceAfter=6))
    styles.add(ParagraphStyle("VBody", parent=styles["Normal"], fontSize=9.2, leading=13))
    styles.add(ParagraphStyle("VWrap", parent=styles["Normal"], fontName="Courier", fontSize=7.8, leading=10.5, wordWrap="CJK"))
    styles.add(ParagraphStyle("VBodyWrap", parent=styles["Normal"], fontSize=8.2, leading=11, wordWrap="CJK"))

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
    ml_prob = ml.get("malicious_probability")
    ml_str = "N/A" if ml_prob is None else f"{round(ml_prob * 100)}%"
    static_score = stat.get("static_risk_score")
    risk_str = "N/A" if static_score is None else f"{static_score}/100"

    kpi = Table(
        [
            ["Verdict", "Severity", "Confidence", "Static Risk", "ML Anomaly"],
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
        ["Size", f"{stat.get('size_bytes', 0):,} bytes"],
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
        ["Provider", _esc(ai.get("_provider") or "heuristic")],
    ])
    meta_tbl = Table(meta_rows, colWidths=[40 * mm, 135 * mm])
    meta_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), SOFT),
        ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
        ("FONTNAME", (1, 0), (1, -1), "Courier"),
        ("FONTSIZE", (0, 0), (-1, -1), 8.2),
        ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
        ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]))
    story.append(meta_tbl)

    png = _process_tree_png(ai.get("process_tree") or [])
    if png:
        story.append(Paragraph("Hypothesized Execution Tree", styles["VH1"]))
        story.append(Image(io.BytesIO(png), width=165 * mm, height=80 * mm))

    chain = ai.get("attack_chain") or []
    if chain:
        story.append(Paragraph("Attack Chain Reconstruction", styles["VH1"]))
        rows = [["#", "Stage", "Action", "Evidence"]]
        for c in chain:
            rows.append([
                str(c.get("step", "")),
                Paragraph(_esc(c.get("stage")), styles["VBody"]),
                Paragraph(_esc(c.get("action")), styles["VBody"]),
                Paragraph(_esc(c.get("evidence")), styles["VBody"]),
            ])
        ct = Table(rows, colWidths=[10 * mm, 35 * mm, 55 * mm, 75 * mm])
        ct.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8.2),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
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
        at.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 7.8),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(at)

    if mitre:
        story.append(Paragraph("MITRE ATT&amp;CK Coverage", styles["VH1"]))
        mrows = [["ID", "Tactic", "Technique", "Evidence"]]
        for m in mitre[:25]:
            mrows.append([
                _esc(m.get("id")),
                Paragraph(_esc(m.get("tactic")), styles["VBody"]),
                Paragraph(_esc(m.get("name")), styles["VBody"]),
                Paragraph(_esc(m.get("evidence")), styles["VBody"]),
            ])
        mt = Table(mrows, colWidths=[24 * mm, 36 * mm, 48 * mm, 67 * mm])
        mt.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8.2),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]))
        story.append(mt)

    ioc_rows = [["Type", "Value"]]
    for k, vals in iocs.items():
        for v in (vals or [])[:8]:
            ioc_rows.append([_esc(k), Paragraph(_esc(v), styles["VBody"])])
    if len(ioc_rows) > 1:
        story.append(Paragraph("Extracted Indicators of Compromise", styles["VH1"]))
        it = Table(ioc_rows, colWidths=[30 * mm, 145 * mm])
        it.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8.2),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
        ]))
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
        stbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), SOFT),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8.2),
            ("BOX", (0, 0), (-1, -1), 0.6, BORDER),
            ("INNERGRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(stbl)

    recs = ai.get("recommendations") or []
    if recs:
        story.append(Paragraph("Containment & Hunting Recommendations", styles["VH1"]))
        for r in recs:
            story.append(Paragraph(f"• {_esc(r)}", styles["VBody"]))

    doc.build(story)
    return out_path
