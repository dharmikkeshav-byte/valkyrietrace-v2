"""Phase 1 regression tests for configuration, persistence, string extraction, and API security fixes."""
from __future__ import annotations

import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

import config  # noqa: E402
import db  # noqa: E402
from analyzers import anomaly_ml, static_engine  # noqa: E402
from app import create_app  # noqa: E402
from utils.file_utils import detect_file_info, extract_strings  # noqa: E402


def test_extract_strings_preserves_utf16le_with_many_ascii(tmp_path: Path) -> None:
    lines = [f"ascii_entry_line_{i:04d}" for i in range(2500)]
    ascii_blob = ("\n".join(lines) + "\n").encode("ascii")
    utf16_blob = "http://utf16-c2.example.invalid/stage2\x00".encode("utf-16-le")
    sample = tmp_path / "mixed.bin"
    sample.write_bytes(ascii_blob + utf16_blob)

    extracted = extract_strings(sample, min_len=6, max_strings=2000)
    assert any("utf16-c2.example.invalid" in s for s in extracted), "UTF-16LE string dropped by ASCII cap"


def test_bmp_magic_false_positive_guarded(tmp_path: Path) -> None:
    txt = tmp_path / "notes.txt"
    txt.write_text("BMO status report: everything nominal.", encoding="utf-8")
    label, mime = detect_file_info(txt)
    assert mime == "text/plain", f"Expected text/plain, got {label} ({mime})"


def test_predict_archive_is_idempotent(tmp_path: Path) -> None:
    zpath = tmp_path / "bundle.zip"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("hello.txt", b"Hello clean world! " * 20)
    static_data = static_engine.analyze(zpath)
    first = anomaly_ml.predict(static_data)
    second = anomaly_ml.predict(static_data)
    assert first["malicious_probability"] == second["malicious_probability"]
    assert first["label"] == second["label"]


def test_save_payload_preserves_chat_messages() -> None:
    app = create_app()
    c = app.test_client()
    res = c.post("/api/analyze-demo/benign_utility").get_json()
    aid = res["analysis_id"]
    try:
        chat_rsp = c.post(f"/api/chat/{aid}", json={"message": "Summarize this file."})
        assert chat_rsp.status_code == 200
        db.save_payload(res)
        msgs = db.list_chat(aid)
        assert len(msgs) >= 2, "Chat messages were wiped on re-save!"
    finally:
        c.delete(f"/api/analysis/{aid}")


def test_aid_validation_and_delete_cleanup() -> None:
    app = create_app()
    c = app.test_client()

    bad = c.get("/api/analysis/..%2F..%2Fconfig")
    assert bad.status_code in (400, 404)
    bad2 = c.get("/api/report/bad!id")
    assert bad2.status_code == 400

    res = c.post("/api/analyze-demo/benign_utility").get_json()
    aid = res["analysis_id"]
    cache_file = Path(config.ANALYSIS_CACHE) / f"{aid}.json"
    pdf_file = Path(config.REPORT_DIR) / f"{aid}.pdf"
    assert cache_file.exists()
    assert pdf_file.exists()

    del_rsp = c.delete(f"/api/analysis/{aid}")
    assert del_rsp.status_code == 200 and del_rsp.get_json()["deleted"] is True
    assert not cache_file.exists()
    assert not pdf_file.exists()


def test_history_invalid_limit_returns_400() -> None:
    app = create_app()
    c = app.test_client()
    rsp = c.get("/api/history?limit=abc")
    assert rsp.status_code == 400
