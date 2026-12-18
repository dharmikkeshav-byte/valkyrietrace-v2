"""Integration tests for Section D: async jobs, comparison API, PDF alignment, and frontend XSS checks."""
from __future__ import annotations

import io
import re
import sys
import time
from pathlib import Path
from unittest.mock import patch

BACKEND_DIR = Path(__file__).resolve().parent.parent
FRONTEND_JS = BACKEND_DIR.parent / "frontend" / "js" / "app.js"
sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402
from reports import pdf_report  # noqa: E402


def test_async_job_progression_validation_and_sanitized_failure() -> None:
    app = create_app()
    c = app.test_client()

    # Invalid / missing job IDs
    assert c.get("/api/jobs/bad!job").status_code == 400
    assert c.get("/api/jobs/deadbeef1234").status_code == 404

    # Submit async demo job and poll until completed
    rsp = c.post("/api/analyze-demo/powershell_dropper?async=1")
    assert rsp.status_code == 202
    job_info = rsp.get_json()
    job_id = job_info["job_id"]
    aid = job_info["analysis_id"]

    final_job = None
    for _ in range(80):
        jr = c.get(f"/api/jobs/{job_id}?include_result=1")
        assert jr.status_code == 200
        j = jr.get_json()
        if j["status"] in ("completed", "failed"):
            final_job = j
            break
        time.sleep(0.05)

    assert final_job is not None and final_job["status"] == "completed", final_job
    assert final_job["progress_pct"] == 100
    assert final_job["stage"] == "completed"
    assert final_job["result"]["analysis_id"] == aid
    c.delete(f"/api/analysis/{aid}")

    # Simulated failure must sanitize error (no local paths or tracebacks exposed)
    with patch("app._run_pipeline", side_effect=RuntimeError("C:\\secret\\internal\\path\\boom")):
        fail_rsp = c.post(
            "/api/analyze?async=1",
            data={"file": (io.BytesIO(b"hello world"), "fail_sample.txt")},
            content_type="multipart/form-data",
        )
        assert fail_rsp.status_code == 202
        fail_jid = fail_rsp.get_json()["job_id"]
        fail_job = None
        for _ in range(40):
            j = c.get(f"/api/jobs/{fail_jid}").get_json()
            if j["status"] == "failed":
                fail_job = j
                break
            time.sleep(0.05)
        assert fail_job is not None and fail_job["status"] == "failed"
        assert "C:\\secret" not in fail_job["error"]
        assert "RuntimeError" in fail_job["error"]


def test_compare_endpoint_valid_identical_invalid_and_missing() -> None:
    app = create_app()
    c = app.test_client()

    # Invalid & missing IDs
    assert c.get("/api/compare?a=bad!id&b=1234567890ab").status_code == 400
    assert c.get("/api/compare?a=1234567890ab&b=abcdef123456").status_code == 404

    r1 = c.post("/api/analyze-demo/powershell_dropper").get_json()
    r2 = c.post("/api/analyze-demo/benign_utility").get_json()
    aid1, aid2 = r1["analysis_id"], r2["analysis_id"]

    try:
        cmp_rsp = c.get(f"/api/compare?a={aid1}&b={aid2}")
        assert cmp_rsp.status_code == 200
        cmp = cmp_rsp.get_json()
        assert cmp["identical_analysis"] is False
        assert cmp["same_sha256"] is False
        assert cmp["score_deltas"]["static_risk_delta"] != 0
        assert len(cmp["mitre"]["only_a"]) > 0
        assert "threat_intel_delta" in cmp

        same_rsp = c.get(f"/api/compare?a={aid1}&b={aid1}")
        assert same_rsp.status_code == 200
        same = same_rsp.get_json()
        assert same["identical_analysis"] is True
        assert same["same_sha256"] is True
        assert same["score_deltas"]["static_risk_delta"] == 0
    finally:
        c.delete(f"/api/analysis/{aid1}")
        c.delete(f"/api/analysis/{aid2}")


def test_pdf_report_upgraded_and_legacy_payloads(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(pdf_report.config, "REPORT_DIR", tmp_path)

    # 1. Full upgraded payload (empty process_tree, no fabricated runtime edges)
    upgraded = {
        "analysis_id": "upgr12345678",
        "static": {
            "filename": "upgraded.exe",
            "filetype": "PE/DOS executable",
            "size_bytes": 40960,
            "entropy": 6.8,
            "raw_entropy": 6.8,
            "static_risk_score": 72,
            "hashes": {"md5": "a" * 32, "sha1": "b" * 40, "sha256": "c" * 64},
            "pe": {
                "is_pe": True,
                "has_overlay": True,
                "overlay_offset": 32768,
                "overlay_size": 8192,
                "overlay_entropy": 7.5,
                "has_signature": True,
                "signature_verified": False,
                "signature_note": "Authenticode security directory present; verification NOT performed offline.",
            },
            "imported_apis": [{"api": "VirtualAllocEx", "dll": "KERNEL32.dll", "source": "pe_import", "reason": "inject"}],
            "string_apis": [{"api": "InternetOpenA", "source": "extracted_string", "reason": "net [string reference]"}],
            "api_combinations": [{"name": "Test Cluster", "mitre_id": "T1055.002", "apis": [{"api": "VirtualAllocEx", "sources": ["pe_import"]}]}],
        },
        "ml": {
            "model_algorithm": "PureIsolationForest",
            "score_type": "unsupervised_anomaly_score",
            "probability_calibrated": False,
            "is_prototype": True,
            "dataset_source": "synthetic_prototype",
            "anomaly_score": 0.61,
            "threshold": 0.53,
            "label": "anomalous",
            "explanations": [{"feature": "max_section_entropy", "value": 7.5, "z_score": 2.1, "direction": "anomalous_deviation"}],
        },
        "threat_intel": {
            "enabled": True,
            "status": "not_found",
            "hash_lookup_only": True,
            "providers": {"virustotal": {"status": "not_found"}, "malwarebazaar": {"status": "not_found"}},
        },
        "ioc_records": [
            {"type": "url", "value": "http://evil.invalid/a", "raw": "hxxp://evil[.]invalid/a", "defanged": True, "source": "extracted_strings", "confidence": 0.78, "classification": "extracted"},
        ],
        "mitre": [
            {"id": "T1055.002", "tactic": "Defense Evasion", "name": "Portable Executable Injection", "detection_status": "suspected", "confidence": "high", "evidence_source": "api_combination", "evidence": "Cluster matched"},
        ],
        "ai": {
            "verdict": "suspicious",
            "severity": "high",
            "confidence": 0.78,
            "executive_summary": "Static indicators present; no runtime execution data available.",
            "runtime_behavior_available": False,
            "dynamic_trace_note": "No runtime execution data available; findings reflect static analysis only.",
            "process_tree": [],
            "attack_chain": [{"step": 1, "stage": "Defense Evasion", "status": "inferred", "action": "Inferred capability", "evidence": "VirtualAllocEx"}],
            "recommendations": ["Inspect inside isolated VM."],
        },
    }
    p_up = pdf_report.generate(upgraded)
    assert p_up.exists() and p_up.read_bytes().startswith(b"%PDF") and p_up.stat().st_size > 1000

    # 2. Minimal legacy pre-upgrade DB payload (missing Section B/C/D keys)
    legacy = {
        "analysis_id": "legc12345678",
        "static": {
            "filename": "legacy_sample.bin",
            "filetype": "Plain text",
            "size_bytes": 128,
            "entropy": 3.4,
            "hashes": {"md5": "1" * 32, "sha1": "2" * 40, "sha256": "3" * 64},
            "suspicious_apis": [{"api": "WinExec", "reason": "Legacy command execution"}],
            "static_risk_score": 25,
        },
        "ml": {"malicious_probability": 0.31, "anomaly_score": 0.48, "threshold": 0.56, "model_algorithm": "PureIsolationForest"},
        "iocs": {"domains": ["legacy.example.invalid"]},
        "mitre": [{"id": "T1059", "tactic": "Execution", "name": "Command and Scripting Interpreter", "evidence": "WinExec"}],
        "ai": {
            "verdict": "benign",
            "severity": "low",
            "confidence": 0.76,
            "executive_summary": "Legacy record summary.",
            "recommendations": ["No action needed."],
        },
    }
    p_leg = pdf_report.generate(legacy)
    assert p_leg.exists() and p_leg.read_bytes().startswith(b"%PDF") and p_leg.stat().st_size > 1000


def test_frontend_js_uses_html_escaping_on_untrusted_fields() -> None:
    js_src = FRONTEND_JS.read_text(encoding="utf-8")
    assert "function esc(" in js_src
    # Inspect every innerHTML assignment / template line to verify untrusted fields go through esc()
    html_lines = [ln for ln in js_src.splitlines() if "innerHTML" in ln or ("<" in ln and "${" in ln and "textContent" not in ln)]
    joined_html = "\n".join(html_lines)
    for dangerous in (
        "${stat.filename}",
        "${it.filename}",
        "${c.path}",
        "${x.value}",
        "${m.evidence}",
        "${s.evidence}",
        "${err.message}",
    ):
        assert dangerous not in joined_html, f"Unescaped HTML interpolation found in app.js: {dangerous}"
    assert re.search(r"localStorage\.getItem\(\"valkyrie:viewMode\"\)", js_src)
