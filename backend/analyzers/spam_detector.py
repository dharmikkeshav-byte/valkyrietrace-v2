"""Spam, phishing, and scam content analyzer for emails, documents, HTML, and text files."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse

from utils.file_utils import extract_readable_text

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "rb.gy",
    "cutt.ly", "is.gd", "buff.ly", "shorturl.at", "tiny.cc",
}

PHISHING_PATTERNS: List[tuple[str, re.Pattern[str], int, str]] = [
    ("Urgent Account Threat", re.compile(r"\b(?:account\s+(?:suspended|locked|disabled|compromised|terminated)|immediate\s+action\s+required|within\s+\d+\s+hours?)\b", re.I), 22, "Urgency/account-suspension lure"),
    ("Credential / KYC Harvest", re.compile(r"\b(?:verify\s+(?:your\s+)?(?:identity|account|kyc|billing|payment)|confirm\s+your\s+(?:password|credentials)|reset\s+your\s+password|re-?enter\s+your\s+password)\b", re.I), 24, "Credential or identity verification lure"),
    ("Unauthorized Login Lure", re.compile(r"\b(?:unusual\s+sign-?in|unauthorized\s+(?:login|access|transaction)|security\s+alert)\b", re.I), 16, "Fake security alert / login lure"),
    ("Invoice / Payment Fraud", re.compile(r"\b(?:overdue\s+invoice|wire\s+transfer\s+request|updated\s+bank\s+details|urgent\s+payment|remittance\s+advice)\b", re.I), 18, "BEC / payment diversion phrasing"),
]

SPAM_PATTERNS: List[tuple[str, re.Pattern[str], int, str]] = [
    ("Prize / Lottery Scam", re.compile(r"\b(?:congratulations[,!]?\s+you(?:'ve|\s+have)?\s+won|claim\s+your\s+(?:prize|reward|winnings)|selected\s+as\s+(?:a\s+)?winner|unclaimed\s+(?:funds|inheritance))\b", re.I), 28, "Lottery / advance-fee scam lure"),
    ("Crypto / Financial Scam", re.compile(r"\b(?:double\s+your\s+(?:bitcoin|btc|eth|crypto)|guaranteed\s+(?:profit|return|roi)|free\s+(?:bitcoin|airdrop|giveaway)|make\s+\$?\d+[\d,]*\s+(?:a\s+day|per\s+week|from\s+home))\b", re.I), 26, "Crypto or get-rich-quick scam"),
    ("Aggressive Sales / Spam", re.compile(r"\b(?:100%\s+free|act\s+now|limited\s+time\s+offer|click\s+here\s+now|no\s+credit\s+check|risk[- ]free\s+trial|buy\s+now\s+and\s+save)\b", re.I), 16, "High-pressure spam marketing copy"),
    ("Bulk / Unsubscribe Marker", re.compile(r"\b(?:unsubscribe|opt[- ]out|manage\s+preferences|view\s+in\s+browser)\b", re.I), 8, "Bulk commercial email marker"),
]

BRAND_KEYWORDS = (
    "paypal", "microsoft", "office 365", "apple", "google", "amazon",
    "dhl", "fedex", "irs", "netflix", "binance", "coinbase", "bank",
)

BENCHMARK_GUARD_RE = re.compile(r"\b(?:training\s+dataset|classifier\s+benchmarking|harmless\s+triage\s+validation|test\s+artifact)\b", re.I)
EMAIL_ADDR_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")
URL_IN_TEXT_RE = re.compile(r"https?://[^\s<>\"')]+", re.I)


def _domain_from_email(val: str) -> str:
    m = EMAIL_ADDR_RE.search(val or "")
    return m.group(1).lower() if m else ""


def _domain_from_url(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except Exception:
        return ""


def analyze(path: Path, static_data: Dict[str, Any], iocs: Dict[str, Any]) -> Dict[str, Any]:
    mime_type = (static_data.get("mime_type") or "").lower()
    extracted = extract_readable_text(Path(path), mime_type=mime_type)
    text = str(extracted.get("text") or "")
    headers: Dict[str, str] = extracted.get("headers") or {}
    anchors = extracted.get("anchors") or []

    if not text and not headers:
        return {
            "analyzed": False,
            "is_spam": False,
            "classification": "not_applicable",
            "spam_score": 0,
            "confidence": 0.0,
            "signals": [],
            "extracted_links": [],
        }

    signals: List[Dict[str, Any]] = []
    score = 0
    phish_hits = 0
    spam_hits = 0

    # 1. Email header inspection (.eml)
    from_dom = _domain_from_email(headers.get("From", ""))
    reply_dom = _domain_from_email(headers.get("Reply-To", ""))
    ret_dom = _domain_from_email(headers.get("Return-Path", ""))
    if from_dom and reply_dom and from_dom != reply_dom:
        signals.append({
            "category": "header",
            "indicator": "Reply-To Domain Mismatch",
            "evidence": f"From @{from_dom} vs Reply-To @{reply_dom}",
            "weight": 25,
        })
        score += 25
        phish_hits += 1
    if from_dom and ret_dom and from_dom != ret_dom and not ret_dom.endswith("." + from_dom):
        signals.append({
            "category": "header",
            "indicator": "Return-Path Mismatch",
            "evidence": f"From @{from_dom} vs Return-Path @{ret_dom}",
            "weight": 15,
        })
        score += 15
    auth_blob = (headers.get("Authentication-Results", "") + " " + headers.get("Received-SPF", "")).lower()
    if any(fail in auth_blob for fail in ("spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail")):
        signals.append({
            "category": "header",
            "indicator": "Email Auth Failure (SPF/DKIM/DMARC)",
            "evidence": (headers.get("Authentication-Results") or headers.get("Received-SPF") or "")[:120],
            "weight": 25,
        })
        score += 25
        phish_hits += 1

    full_text = (headers.get("Subject", "") + "\n" + text).strip()

    # 2. Phishing & Scam regexes
    for label, rx, wt, desc in PHISHING_PATTERNS:
        m = rx.search(full_text)
        if m:
            signals.append({"category": "phishing", "indicator": label, "evidence": m.group(0), "weight": wt})
            score += wt
            phish_hits += 1

    for label, rx, wt, desc in SPAM_PATTERNS:
        m = rx.search(full_text)
        if m:
            signals.append({"category": "spam", "indicator": label, "evidence": m.group(0), "weight": wt})
            score += wt
            spam_hits += 1

    # 3. Links, shorteners, and HTML anchor mismatches
    links = sorted(set((iocs.get("urls") or []) + URL_IN_TEXT_RE.findall(full_text)))[:30]
    shortener_hits = [u for u in links if _domain_from_url(u) in URL_SHORTENERS]
    if shortener_hits:
        signals.append({
            "category": "links",
            "indicator": "URL Shortener Detected",
            "evidence": ", ".join(shortener_hits[:3]),
            "weight": 18,
        })
        score += 18

    for href, label_txt in anchors:
        if "http" in label_txt.lower():
            shown_dom = _domain_from_url(label_txt)
            real_dom = _domain_from_url(href)
            if shown_dom and real_dom and shown_dom != real_dom:
                signals.append({
                    "category": "phishing",
                    "indicator": "Deceptive Hyperlink Target",
                    "evidence": f"Displays {shown_dom} -> links to {real_dom}",
                    "weight": 30,
                })
                score += 30
                phish_hits += 1
                break

    # 4. Brand impersonation + external link
    lower_txt = full_text.lower()
    mentioned_brands = [b for b in BRAND_KEYWORDS if b in lower_txt]
    if mentioned_brands and links and phish_hits > 0:
        non_matching = [u for u in links if not any(b.replace(" ", "") in _domain_from_url(u) for b in mentioned_brands)]
        if non_matching:
            signals.append({
                "category": "phishing",
                "indicator": "Brand Impersonation + External Link",
                "evidence": f"Mentions {mentioned_brands[0]} with external URL {non_matching[0][:80]}",
                "weight": 18,
            })
            score += 18
            phish_hits += 1

    # 5. Formatting spam signals (excessive exclamation/dollar signs or ALL CAPS)
    if len(re.findall(r"!{3,}|\${2,}", full_text)) >= 2:
        signals.append({"category": "spam", "indicator": "Aggressive Punctuation (!!!/$$$)", "evidence": "Multiple hype markers", "weight": 12})
        score += 12
        spam_hits += 1
    caps_words = re.findall(r"\b[A-Z]{5,}\b", full_text)
    if len(caps_words) >= 6:
        signals.append({"category": "spam", "indicator": "Excessive ALL-CAPS Shouting", "evidence": ", ".join(caps_words[:5]), "weight": 10})
        score += 10
        spam_hits += 1

    # Guard against benign ML/NLP training dataset docs that explain phishing without active links/headers
    if BENCHMARK_GUARD_RE.search(full_text) and not headers and not links and not shortener_hits:
        score = min(score, 18)

    score = min(100, score)

    if score >= 65 and phish_hits >= 2:
        classification = "phishing"
        conf = 0.86
    elif score >= 45:
        classification = "phishing" if phish_hits > spam_hits else "spam"
        conf = 0.78
    elif score >= 20:
        classification = "promotional"
        conf = 0.68
    else:
        classification = "clean"
        conf = 0.88

    return {
        "analyzed": True,
        "is_spam": score >= 45,
        "classification": classification,
        "spam_score": score,
        "confidence": conf,
        "signals": signals,
        "headers": headers,
        "extracted_links": links[:20],
    }
