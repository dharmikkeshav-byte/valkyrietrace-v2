"""Unit and integration tests for archive extraction status, entropy consistency, and PDF generation."""
from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402


def _make_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_encrypted_or_unreadable_archive_is_not_clean() -> None:
    app = create_app()
    c = app.test_client()

    # Build a ZIP whose entry header marks flag_bits=0x1 (encrypted) or unsupported compress_type
    raw_zip = bytearray(_make_zip({"secret_payload.xls": b"A" * 2048}))
    # Set bit 0 (encrypted) in both local file header (offset 6) and central directory (search PK\x01\x02)
    raw_zip[6] = raw_zip[6] | 0x01
    cd_idx = raw_zip.find(b"PK\x01\x02")
    assert cd_idx != -1
    raw_zip[cd_idx + 8] = raw_zip[cd_idx + 8] | 0x01

    rsp = c.post(
        "/api/analyze",
        data={"file": (io.BytesIO(bytes(raw_zip)), "encrypted_sample.zip")},
        content_type="multipart/form-data",
    )
    assert rsp.status_code == 200
    res = rsp.get_json()

    assert res["ai"]["verdict"] != "clean", res["ai"]
    assert res["ai"]["verdict"] == "inconclusive", res["ai"]
    assert res["ai"]["confidence"] < 0.5, res["ai"]
    assert res["static"]["static_risk_score"] > 0, res["static"]

    child = res["static"]["archive"]["children"][0]
    assert child["extraction_status"] == "encrypted", child
    assert child["entropy"] is None, child
    assert child["sha256"] is None, child
    assert child["error"], child

    # Verify outer entropy single source of truth matches Executive Summary
    outer_ent = str(res["static"]["outer_entropy"])
    assert outer_ent in res["ai"]["executive_summary"], res["ai"]["executive_summary"]
    assert "N/A (unreadable/encrypted)" in res["ai"]["executive_summary"], res["ai"]["executive_summary"]
    assert "secret_payload.xls" in res["ai"]["executive_summary"], res["ai"]["executive_summary"]
    assert "secret_payload.xls" in " ".join(res["ai"]["recommendations"]), res["ai"]["recommendations"]

    pdf_rsp = c.get(res["report_url"])
    assert pdf_rsp.status_code == 200 and pdf_rsp.data.startswith(b"%PDF")
    c.delete(f"/api/analysis/{res['analysis_id']}")
    print("PASS test_encrypted_or_unreadable_archive_is_not_clean")


def test_corrupt_archive_entry_handling() -> None:
    app = create_app()
    c = app.test_client()

    raw_zip = bytearray(_make_zip({"corrupt_doc.bin": b"B" * 1024}))
    # Corrupt the deflate stream payload so zlib raises BadZipFile/zlib.error
    data_start = raw_zip.find(b"corrupt_doc.bin") + len(b"corrupt_doc.bin")
    raw_zip[data_start : data_start + 6] = b"\xff\xff\xff\xff\xff\xff"

    res = c.post(
        "/api/analyze",
        data={"file": (io.BytesIO(bytes(raw_zip)), "corrupt_sample.zip")},
        content_type="multipart/form-data",
    ).get_json()

    assert res["ai"]["verdict"] != "clean", res["ai"]
    child = res["static"]["archive"]["children"][0]
    assert child["extraction_status"] == "corrupt", child
    assert child["entropy"] is None, child
    assert "corrupt_doc.bin" in res["ai"]["executive_summary"]
    c.delete(f"/api/analysis/{res['analysis_id']}")
    print("PASS test_corrupt_archive_entry_handling")


def test_outer_vs_inner_entropy_and_hashes_for_readable_archive() -> None:
    app = create_app()
    c = app.test_client()

    payload = b"Benign plain text content.\n" * 60
    raw_zip = _make_zip({"folder/clean_notes.txt": payload})
    res = c.post(
        "/api/analyze",
        data={"file": (io.BytesIO(raw_zip), "readable.zip")},
        content_type="multipart/form-data",
    ).get_json()

    stat = res["static"]
    child = stat["archive"]["children"][0]
    assert child["extraction_status"] == "ok", child
    assert child["sha256"] is not None and child["sha256"] != stat["hashes"]["sha256"], child
    assert child["entropy"] is not None and child["entropy"] < 5.0, child
    assert str(stat["outer_entropy"]) in res["ai"]["executive_summary"], res["ai"]["executive_summary"]
    assert str(stat["archive"]["max_child_entropy"]) in res["ai"]["executive_summary"], res["ai"]["executive_summary"]
    assert res["ai"]["verdict"] == "clean", res["ai"]

    c.delete(f"/api/analysis/{res['analysis_id']}")
    print("PASS test_outer_vs_inner_entropy_and_hashes_for_readable_archive")


def test_real_b2a474dd_sample_if_present() -> None:
    sample = Path(r"C:\Users\Dhiren P Reddy\Downloads\b2a474dd1d96cfa1a34f60aad67495a90d2d61b51b0cd0512b245639de1f55d9.zip")
    if not sample.exists():
        print("SKIP test_real_b2a474dd_sample_if_present (file not on disk)")
        return
    app = create_app()
    c = app.test_client()
    res = c.post(
        "/api/analyze",
        data={"file": (io.BytesIO(sample.read_bytes()), sample.name)},
        content_type="multipart/form-data",
    ).get_json()

    assert res["ai"]["verdict"] == "inconclusive", res["ai"]
    assert res["ai"]["severity"] == "medium", res["ai"]
    assert res["ai"]["confidence"] < 0.5, res["ai"]
    assert res["static"]["static_risk_score"] > 0, res["static"]
    child = res["static"]["archive"]["children"][0]
    assert child["extraction_status"] == "encrypted", child
    assert child["entropy"] is None, child
    assert child["sha256"] is None, child
    assert str(res["static"]["outer_entropy"]) in res["ai"]["executive_summary"], res["ai"]["executive_summary"]
    assert "84,480 bytes" in res["ai"]["executive_summary"], res["ai"]["executive_summary"]

    pdf_rsp = c.get(res["report_url"])
    assert pdf_rsp.status_code == 200 and pdf_rsp.data.startswith(b"%PDF")
    print(
        "PASS test_real_b2a474dd_sample",
        "aid=" + res["analysis_id"],
        "verdict=" + res["ai"]["verdict"],
        "severity=" + res["ai"]["severity"],
        "conf=" + str(res["ai"]["confidence"]),
        "outer_ent=" + str(res["static"]["outer_entropy"]),
        "inner_ent=" + str(child["entropy"]),
    )


if __name__ == "__main__":
    test_encrypted_or_unreadable_archive_is_not_clean()
    test_corrupt_archive_entry_handling()
    test_outer_vs_inner_entropy_and_hashes_for_readable_archive()
    test_real_b2a474dd_sample_if_present()
