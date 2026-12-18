"""Tests for Phase 2 ML dataset pipeline, leakage prevention, model comparison, calibration, and SHAP."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

BACKEND_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BACKEND_DIR))

from analyzers import anomaly_ml  # noqa: E402
from ml_models import train_model  # noqa: E402
from ml_models.dataset_pipeline import (  # noqa: E402
    PE_FEATURE_NAMES,
    load_ember_jsonl,
    split_dataset,
)


def _make_ember_record(
    *,
    idx: int,
    label: int,
    sha256: str,
    family: str,
    appeared: str,
    malicious_profile: bool,
) -> dict:
    rng = np.random.default_rng(1000 + idx)
    if malicious_profile:
        ent = float(np.clip(rng.normal(7.2, 0.35), 5.8, 7.99))
        imports = {
            "KERNEL32.dll": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
            "WININET.dll": ["InternetOpenA", "HttpSendRequestA"],
        }
        sections = [
            {"name": "UPX0", "size": 0, "vsize": 65536, "entropy": 0.0, "props": ["MEM_EXECUTE", "MEM_WRITE", "MEM_READ"]},
            {"name": "UPX1", "size": 32768, "vsize": 32768, "entropy": ent, "props": ["MEM_EXECUTE", "MEM_READ"]},
        ]
        has_sig = 0
    else:
        ent = float(np.clip(rng.normal(5.3, 0.45), 3.0, 6.6))
        imports = {
            "KERNEL32.dll": ["GetCurrentProcessId", "GetSystemTimeAsFileTime", "HeapAlloc"],
            "USER32.dll": ["MessageBoxW"],
        }
        sections = [
            {"name": ".text", "size": 65536, "vsize": 65000, "entropy": ent, "props": ["MEM_EXECUTE", "MEM_READ"]},
            {"name": ".rdata", "size": 16384, "vsize": 16000, "entropy": 4.2, "props": ["MEM_READ"]},
        ]
        has_sig = 1

    return {
        "sha256": sha256,
        "appeared": appeared,
        "label": label,
        "avclass": family,
        "general": {
            "size": 120000 if not malicious_profile else 45000,
            "vsize": 131072,
            "has_debug": 0 if malicious_profile else 1,
            "exports": 2 if not malicious_profile else 0,
            "imports": sum(len(v) for v in imports.values()),
            "has_relocations": 1,
            "has_resources": 1,
            "has_signature": has_sig,
            "has_tls": 1 if malicious_profile else 0,
        },
        "header": {
            "coff": {"characteristics": ["EXECUTABLE_IMAGE"]},
            "optional": {"subsystem": "WINDOWS_GUI"},
        },
        "section": {"sections": sections},
        "imports": imports,
        "exports": ["Init"] if not malicious_profile else [],
        "strings": {"entropy": ent},
    }


def test_ember_loader_deduplicates_and_verifies_labels(tmp_path: Path) -> None:
    jsonl = tmp_path / "sample_ember.jsonl"
    recs = [
        _make_ember_record(idx=1, label=-1, sha256="a" * 64, family="unk", appeared="2024-01", malicious_profile=True),
        _make_ember_record(idx=2, label=1, sha256="b" * 64, family="emotet", appeared="2024-01", malicious_profile=True),
        _make_ember_record(idx=3, label=1, sha256="b" * 64, family="emotet", appeared="2024-01", malicious_profile=True),
        _make_ember_record(idx=4, label=0, sha256="c" * 64, family="clean_app", appeared="2024-01", malicious_profile=False),
    ]
    jsonl.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    ds = load_ember_jsonl([jsonl])
    assert ds.stats["raw_records"] == 4
    assert ds.stats["dropped_unlabeled"] == 1
    assert ds.stats["duplicates_removed"] == 1
    assert ds.stats["final_samples"] == 2
    assert ds.X.shape == (2, len(PE_FEATURE_NAMES))


def test_family_group_split_prevents_leakage(tmp_path: Path) -> None:
    jsonl = tmp_path / "families.jsonl"
    recs = []
    for i in range(60):
        is_mal = i % 2 == 1
        fam = f"fam_{i % 10}"
        recs.append(_make_ember_record(
            idx=i,
            label=1 if is_mal else 0,
            sha256=f"{i:064x}",
            family=fam,
            appeared="",
            malicious_profile=is_mal,
        ))
    jsonl.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    ds = load_ember_jsonl([jsonl])
    splits = split_dataset(ds, seed=42)
    assert splits["strategy"] == "family_group_isolated"

    tr_fams = {ds.families[i] for i in splits["train_idx"]}
    val_fams = {ds.families[i] for i in splits["val_idx"]}
    te_fams = {ds.families[i] for i in splits["test_idx"]}
    assert tr_fams.isdisjoint(te_fams), "Family leaked between train and test!"
    assert val_fams.isdisjoint(te_fams), "Family leaked between val and test!"
    assert tr_fams.isdisjoint(val_fams), "Family leaked between train and val!"


def test_supervised_benchmark_and_calibrated_shap_inference(tmp_path: Path) -> None:
    jsonl = tmp_path / "train_ember.jsonl"
    recs = []
    for i in range(160):
        is_mal = i % 2 == 1
        month = f"2024-{(i // 16) + 1:02d}"
        fam_prefix = "mal_fam" if is_mal else "ben_fam"
        recs.append(_make_ember_record(
            idx=i,
            label=1 if is_mal else 0,
            sha256=f"{i:064x}",
            family=f"{fam_prefix}_{(i // 2) % 8}",
            appeared=month,
            malicious_profile=is_mal,
        ))
    jsonl.write_text("\n".join(json.dumps(r) for r in recs) + "\n", encoding="utf-8")

    ds = load_ember_jsonl([jsonl])
    model_path = tmp_path / "supervised_model.pkl"
    report_path = tmp_path / "evaluation_report.json"

    report = train_model.train_supervised_benchmark(ds, model_out=model_path, report_out=report_path, seed=42)
    assert report["is_prototype"] is False
    assert len(report["supervised_leaderboard"]) >= 3
    winner_test = report["supervised_leaderboard"][0]["test_metrics"]
    for key in ("accuracy", "precision", "recall", "f1", "roc_auc", "pr_auc", "fpr", "fnr", "confusion_matrix"):
        assert key in winner_test, f"Missing metric {key}"
    assert "roc_auc" in report["isolation_forest_baseline"] or "test_roc_auc" in report["isolation_forest_baseline"]

    # Verify inference path loads the calibrated model and produces SHAP/perturbation explanations
    old_sup = anomaly_ml.config.SUPERVISED_MODEL_PATH
    try:
        anomaly_ml.config.SUPERVISED_MODEL_PATH = model_path
        anomaly_ml.clear_model_cache()
        fake_pe_static = {
            "size_bytes": 46000,
            "entropy": 7.3,
            "packer_hints": ["Packer section detected: UPX0"],
            "suspicious_apis": [{"api": "VirtualAllocEx", "reason": "inject"}],
            "script_indicators": [],
            "pe": {
                "is_pe": True,
                "is_dll": False,
                "is_driver": False,
                "import_dll_count": 2,
                "import_func_count": 5,
                "exports": [],
                "has_signature": False,
                "has_tls": True,
                "sections": [
                    {"name": "UPX0", "virtual_size": 65536, "raw_size": 0, "entropy": 0.0, "rwx": True},
                    {"name": "UPX1", "virtual_size": 32768, "raw_size": 32768, "entropy": 7.3, "rwx": False},
                ],
                "imports": [
                    {"dll": "KERNEL32.dll", "functions": ["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"]},
                    {"dll": "WININET.dll", "functions": ["InternetOpenA", "HttpSendRequestA"]},
                ],
            },
        }
        res = anomaly_ml.predict(fake_pe_static)
        assert res["probability_calibrated"] is True
        assert res["score_type"] == "calibrated_malware_probability"
        assert res["calibrated_probability"] is not None
        assert res["anomaly_score"] is None
        assert len(res["explanations"]) > 0
    finally:
        anomaly_ml.config.SUPERVISED_MODEL_PATH = old_sup
        anomaly_ml.clear_model_cache()


def test_prototype_iforest_does_not_claim_calibrated_probability(tmp_path: Path) -> None:
    proto_path = tmp_path / "proto_iforest.json"
    train_model.train_prototype_iforest(output_path=proto_path)

    old_sup = anomaly_ml.config.SUPERVISED_MODEL_PATH
    old_if = anomaly_ml.config.MODEL_PATH
    try:
        anomaly_ml.config.SUPERVISED_MODEL_PATH = tmp_path / "missing_supervised.pkl"
        anomaly_ml.config.MODEL_PATH = proto_path
        anomaly_ml.clear_model_cache()

        pe_static = {
            "size_bytes": 40960,
            "entropy": 7.6,
            "packer_hints": ["High-entropy section"],
            "suspicious_apis": [{"api": "VirtualAllocEx", "reason": "inject"}],
            "script_indicators": [],
            "pe": {
                "is_pe": True,
                "is_dll": False,
                "is_driver": False,
                "import_dll_count": 1,
                "import_func_count": 3,
                "exports": [],
                "sections": [{"name": ".text", "virtual_size": 10000, "raw_size": 10000, "entropy": 7.6, "rwx": True}],
                "imports": [{"dll": "KERNEL32.dll", "functions": ["VirtualAllocEx"]}],
            },
        }
        res = anomaly_ml.predict(pe_static)
        assert res["is_prototype"] is True
        assert res["probability_calibrated"] is False
        assert res["score_type"] == "unsupervised_anomaly_score"
        assert res["calibrated_probability"] is None
        assert res["malicious_probability"] is None
        assert isinstance(res["anomaly_score"], float)
        assert len(res["explanations"]) > 0
    finally:
        anomaly_ml.config.SUPERVISED_MODEL_PATH = old_sup
        anomaly_ml.config.MODEL_PATH = old_if
        anomaly_ml.clear_model_cache()
