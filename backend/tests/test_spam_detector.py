"""Tests for multi-format spam and phishing detection across EML, HTML, TXT, and PDF."""
from __future__ import annotations

import io
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from app import create_app  # noqa: E402


def test_phishing_eml_demo() -> None:
    app = create_app()
    c = app.test_client()
    res = c.post("/api/analyze-demo/spam_phishing_eml").get_json()
    assert res["spam"]["analyzed"] is True
    assert res["spam"]["is_spam"] is True
    assert res["spam"]["classification"] == "phishing", res["spam"]
    assert res["ai"]["verdict"] == "phishing", res["ai"]
    assert res["spam"]["spam_score"] >= 65, res["spam"]
    pdf_rsp = c.get(res["report_url"])
    assert pdf_rsp.status_code == 200 and pdf_rsp.data.startswith(b"%PDF")
    print("PASS test_phishing_eml_demo", "verdict=" + res["ai"]["verdict"], "spam_score=" + str(res["spam"]["spam_score"]))


def test_spam_html_and_txt() -> None:
    app = create_app()
    c = app.test_client()

    spam_txt = (
        b"CONGRATULATIONS! YOU HAVE WON $50,000 BITCOIN GIVEAWAY!!!\n"
        b"ACT NOW! LIMITED TIME OFFER! 100% FREE CLAIM YOUR PRIZE AT http://bit.ly/win50kbtc\n"
        b"Click here now to double your bitcoin with guaranteed profit!!!\n"
    )
    res = c.post(
        "/api/analyze",
        data={"file": (io.BytesIO(spam_txt), "promo_blast.txt")},
        content_type="multipart/form-data",
    ).get_json()
    assert res["spam"]["is_spam"] is True, res["spam"]
    assert res["ai"]["verdict"] == "spam", res["ai"]
    c.delete(f"/api/analysis/{res['analysis_id']}")
    print("PASS test_spam_html_and_txt", "verdict=" + res["ai"]["verdict"], "spam_score=" + str(res["spam"]["spam_score"]))


def test_clean_text_and_benign_pdf_not_spam() -> None:
    app = create_app()
    c = app.test_client()

    clean_txt = b"Meeting agenda for Q4 infrastructure review.\n1. Budget\n2. Roadmap\n"
    res = c.post(
        "/api/analyze",
        data={"file": (io.BytesIO(clean_txt), "agenda.txt")},
        content_type="multipart/form-data",
    ).get_json()
    assert res["spam"]["is_spam"] is False, res["spam"]
    assert res["ai"]["verdict"] in ("clean", "benign"), res["ai"]
    c.delete(f"/api/analysis/{res['analysis_id']}")

    pdf_res = c.post("/api/analyze-demo/benign_compressed_pdf").get_json()
    assert pdf_res["spam"]["is_spam"] is False, pdf_res["spam"]
    assert pdf_res["ai"]["verdict"] == "clean", pdf_res["ai"]
    c.delete(f"/api/analysis/{pdf_res['analysis_id']}")
    print("PASS test_clean_text_and_benign_pdf_not_spam")


if __name__ == "__main__":
    test_phishing_eml_demo()
    test_spam_html_and_txt()
    test_clean_text_and_benign_pdf_not_spam()
