"""Pure Python + NumPy Isolation Forest anomaly detector for ValkyrieTrace.

Runs without scikit-learn Cython extensions so it works cleanly under strict
Windows Application Control policies while still implementing genuine
Isolation Forest path-length anomaly scoring.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any, Dict, List

import numpy as np

import config

FEATURE_NAMES: List[str] = [
    "size_kb",
    "entropy",
    "section_count",
    "import_dll_count",
    "import_func_count",
    "is_dll",
    "is_driver",
    "is_packed",
    "max_section_entropy",
    "suspicious_api_count",
    "has_network_apis",
    "has_inject_apis",
    "has_crypto_apis",
    "script_indicator_count",
]

NETWORK_APIS = {"InternetOpenA", "InternetReadFile", "HttpSendRequestA", "WinHttpOpen", "URLDownloadToFileA", "WSAStartup"}
INJECT_APIS  = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtCreateThreadEx", "QueueUserAPC"}
CRYPTO_APIS  = {"CryptEncrypt", "BCryptEncrypt", "CryptGenRandom"}

_MODEL_CACHE: Dict[str, Any] = {}


def c_factor(n: int) -> float:
    """Average path length of unsuccessful search in a BST of size n."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    h = math.log(n - 1) + 0.5772156649
    return 2.0 * h - (2.0 * (n - 1) / n)


def _build_tree(X: np.ndarray, rng: np.random.Generator, depth: int, max_depth: int) -> Dict[str, Any]:
    n = X.shape[0]
    if depth >= max_depth or n <= 1:
        return {"leaf": True, "size": int(n)}

    mins = X.min(axis=0)
    maxs = X.max(axis=0)
    valid = np.where((maxs - mins) > 1e-9)[0]
    if len(valid) == 0:
        return {"leaf": True, "size": int(n)}

    feat = int(rng.choice(valid))
    split = float(rng.uniform(mins[feat], maxs[feat]))
    left_mask = X[:, feat] < split
    return {
        "leaf": False,
        "f": feat,
        "t": split,
        "l": _build_tree(X[left_mask], rng, depth + 1, max_depth),
        "r": _build_tree(X[~left_mask], rng, depth + 1, max_depth),
    }


def _path_length(node: Dict[str, Any], x: np.ndarray, depth: int = 0) -> float:
    if node.get("leaf"):
        return float(depth) + c_factor(int(node.get("size", 1)))
    if x[node["f"]] < node["t"]:
        return _path_length(node["l"], x, depth + 1)
    return _path_length(node["r"], x, depth + 1)


class PureIsolationForest:
    """Serializable pure-NumPy Isolation Forest."""

    def __init__(self, n_trees: int = 80, sample_size: int = 256, seed: int = 42):
        self.n_trees = n_trees
        self.sample_size = sample_size
        self.seed = seed
        self.mean: List[float] = []
        self.std: List[float] = []
        self.trees: List[Dict[str, Any]] = []
        self.threshold: float = 0.56

    def fit(self, X_benign: np.ndarray) -> "PureIsolationForest":
        rng = np.random.default_rng(self.seed)
        mean = X_benign.mean(axis=0)
        std = X_benign.std(axis=0)
        std = np.where(std < 1e-6, 1.0, std)
        self.mean = mean.tolist()
        self.std = std.tolist()

        Xs = (X_benign - mean) / std
        max_depth = math.ceil(math.log2(max(2, self.sample_size)))
        self.trees = []
        n = Xs.shape[0]
        for _ in range(self.n_trees):
            idx = rng.choice(n, size=min(self.sample_size, n), replace=False)
            self.trees.append(_build_tree(Xs[idx], rng, 0, max_depth))

        scores = self.score_samples(X_benign)
        self.threshold = float(np.quantile(scores, 0.90))
        return self

    def score_samples(self, X: np.ndarray) -> np.ndarray:
        mean = np.array(self.mean, dtype=float)
        std = np.array(self.std, dtype=float)
        Xs = (X - mean) / std
        cn = c_factor(self.sample_size) or 1.0
        out = np.zeros(Xs.shape[0], dtype=float)
        for i, row in enumerate(Xs):
            avg_path = sum(_path_length(t, row, 0) for t in self.trees) / max(1, len(self.trees))
            out[i] = 2.0 ** (-avg_path / cn)
        return out

    def to_dict(self, metrics: Dict[str, Any] | None = None) -> Dict[str, Any]:
        return {
            "algorithm": "PureIsolationForest",
            "version": "1.0",
            "n_trees": self.n_trees,
            "sample_size": self.sample_size,
            "threshold": round(self.threshold, 4),
            "feature_names": FEATURE_NAMES,
            "mean": self.mean,
            "std": self.std,
            "trees": self.trees,
            "metrics": metrics or {},
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PureIsolationForest":
        obj = cls(n_trees=data["n_trees"], sample_size=data["sample_size"])
        obj.mean = data["mean"]
        obj.std = data["std"]
        obj.trees = data["trees"]
        obj.threshold = float(data.get("threshold", 0.56))
        return obj


def featurize(static: Dict[str, Any]) -> List[float]:
    pe = static.get("pe") or {}
    sections = pe.get("sections", [])
    apis = {a["api"] for a in static.get("suspicious_apis", [])}
    scripts = static.get("script_indicators", [])
    # static["entropy"] is already structural_entropy for documents, or max_child_entropy (may be None) for unscanned archives
    raw_ent = static.get("entropy")
    eff_entropy = float(raw_ent) if raw_ent is not None else 0.0
    return [
        float(static.get("size_bytes", 0)) / 1024.0,
        eff_entropy,
        float(len(sections)),
        float(pe.get("import_dll_count", 0)),
        float(pe.get("import_func_count", 0)),
        float(1 if pe.get("is_dll") else 0),
        float(1 if pe.get("is_driver") else 0),
        float(1 if static.get("packer_hints") else 0),
        float(max((s["entropy"] for s in sections), default=eff_entropy)),
        float(len(apis)),
        float(1 if apis & NETWORK_APIS else 0),
        float(1 if apis & INJECT_APIS else 0),
        float(1 if apis & CRYPTO_APIS else 0),
        float(len(scripts)),
    ]


def _predict_document(static: Dict[str, Any], feats: List[float]) -> Dict[str, Any]:
    """Document-aware anomaly scorer (avoids penalizing PDFs/Office docs for missing PE IAT/sections)."""
    pdf = static.get("pdf") or {}
    ooxml = static.get("ooxml") or {}
    eff_entropy = float(static.get("entropy", 0.0))
    scripts = static.get("script_indicators", [])
    anomalies = pdf.get("structural_anomalies", []) or ooxml.get("structural_anomalies", [])

    # Structural anomaly score driven by active primitives, malformed structure, and uncompressed entropy
    raw = 0.08
    if eff_entropy >= 7.2:
        raw += 0.28
    elif eff_entropy >= 6.4:
        raw += 0.12
    raw += min(0.50, len(scripts) * 0.22)
    raw += min(0.28, len(anomalies) * 0.14)
    if pdf.get("malformed_xref"):
        raw += 0.12
    if pdf.get("encrypted"):
        raw += 0.10
    if ooxml.get("has_vba_macros"):
        raw += 0.35

    prob = round(min(0.99, max(0.02, raw)), 4)
    thresh = 0.55
    is_anomaly = prob >= thresh
    label = "malicious" if prob >= 0.72 else ("suspicious" if is_anomaly else "benign")

    return {
        "available": True,
        "malicious_probability": prob,
        "anomaly_score": prob,
        "threshold": thresh,
        "is_anomaly": bool(is_anomaly),
        "label": label,
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": "DocumentStructuralAnomaly",
        "model_version": "1.1",
        "metrics": {"test_auc": "n/a (structural)"},
    }


def _load_bundle() -> Dict[str, Any] | None:
    if "bundle" in _MODEL_CACHE:
        return _MODEL_CACHE["bundle"]
    p = Path(config.MODEL_PATH)
    if not p.exists():
        return None
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        bundle = {
            "model": PureIsolationForest.from_dict(raw),
            "metrics": raw.get("metrics", {}),
            "version": raw.get("version", "1.0"),
            "algorithm": raw.get("algorithm", "PureIsolationForest"),
        }
        _MODEL_CACHE["bundle"] = bundle
        return bundle
    except Exception:
        return None


def _predict_archive(static: Dict[str, Any], feats: List[float]) -> Dict[str, Any]:
    """Evaluate unpacked inner children instead of outer ZIP/GZIP compressed bytes."""
    archive = static.get("archive") or {}
    children = archive.get("children") or []

    child_probs: List[float] = []
    worst_algo = "ArchiveChildPropagation"

    for child in children:
        c_static = child.pop("_static", None)
        if c_static is not None and child.get("extraction_status", "ok") == "ok":
            c_ml = predict(c_static)
            p = c_ml.get("malicious_probability")
            child["ml_probability"] = p
            child["ml_label"] = c_ml.get("label")
            if p is not None:
                child_probs.append(float(p))
                worst_algo = f"ArchiveChildPropagation ({c_ml.get('model_algorithm', 'IF')})"
        else:
            child["ml_probability"] = None
            child["ml_label"] = "unscanned"

    if child_probs:
        max_p = max(child_probs)
        thresh = 0.58
        is_anom = max_p >= thresh
        label = "malicious" if max_p >= 0.72 else ("suspicious" if is_anom else "benign")
        return {
            "available": True,
            "malicious_probability": round(max_p, 4),
            "anomaly_score": round(max_p, 4),
            "threshold": thresh,
            "is_anomaly": bool(is_anom),
            "label": label,
            "features": dict(zip(FEATURE_NAMES, feats)),
            "model_algorithm": worst_algo,
            "model_version": "1.1",
            "metrics": {"test_auc": "n/a (child-propagated)"},
        }

    if archive.get("has_unscanned_entries") or archive.get("has_encrypted_entries"):
        return {
            "available": False,
            "malicious_probability": None,
            "anomaly_score": None,
            "threshold": 0.58,
            "is_anomaly": None,
            "label": "inconclusive",
            "features": dict(zip(FEATURE_NAMES, feats)),
            "model_algorithm": "ArchiveChildPropagation (unscanned)",
            "model_version": "1.1",
            "metrics": {"test_auc": "n/a (unscanned)"},
            "note": "Inner archive payload could not be extracted for ML inspection.",
        }

    return {
        "available": True,
        "malicious_probability": 0.08,
        "anomaly_score": 0.08,
        "threshold": 0.58,
        "is_anomaly": False,
        "label": "benign",
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": worst_algo,
        "model_version": "1.1",
        "metrics": {"test_auc": "n/a (empty-archive)"},
    }


def _predict_script_or_text(static: Dict[str, Any], feats: List[float]) -> Dict[str, Any]:
    """Domain-appropriate anomaly scorer for non-PE scripts, configs, and text artifacts."""
    eff_entropy = float(static.get("entropy", 0.0))
    apis = static.get("suspicious_apis") or []
    scripts = static.get("script_indicators") or []

    raw = 0.06
    if eff_entropy >= 7.2:
        raw += 0.30
    elif eff_entropy >= 6.4:
        raw += 0.12
    raw += min(0.40, len(apis) * 0.12)
    raw += min(0.55, len(scripts) * 0.22)

    prob = round(min(0.99, max(0.02, raw)), 4)
    thresh = 0.55
    is_anom = prob >= thresh
    label = "malicious" if prob >= 0.72 else ("suspicious" if is_anom else "benign")

    return {
        "available": True,
        "malicious_probability": prob,
        "anomaly_score": prob,
        "threshold": thresh,
        "is_anomaly": bool(is_anom),
        "label": label,
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": "ScriptBehaviorAnomaly",
        "model_version": "1.1",
        "metrics": {"test_auc": "n/a (non-PE)"},
    }


def predict(static: Dict[str, Any]) -> Dict[str, Any]:
    feats = featurize(static)
    if static.get("is_archive"):
        return _predict_archive(static, feats)
    if static.get("is_document"):
        return _predict_document(static, feats)
    if not (static.get("pe") or {}).get("is_pe"):
        return _predict_script_or_text(static, feats)
    bundle = _load_bundle()
    if bundle is None:
        return {
            "available": False,
            "malicious_probability": None,
            "anomaly_score": None,
            "is_anomaly": None,
            "label": None,
            "features": dict(zip(FEATURE_NAMES, feats)),
            "note": "Model missing; run ml_models/train_model.py",
        }

    model: PureIsolationForest = bundle["model"]
    x = np.array(feats, dtype=float).reshape(1, -1)
    raw_score = float(model.score_samples(x)[0])

    # Calibrate raw isolation score (typically ~0.35..0.75) into 0..1 around threshold
    prob = 1.0 / (1.0 + math.exp(-(raw_score - model.threshold) * 14.0))
    is_anomaly = raw_score >= model.threshold
    label = "malicious" if prob >= 0.65 else ("suspicious" if is_anomaly else "benign")

    return {
        "available": True,
        "malicious_probability": round(prob, 4),
        "anomaly_score": round(raw_score, 4),
        "threshold": round(model.threshold, 4),
        "is_anomaly": bool(is_anomaly),
        "label": label,
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": bundle["algorithm"],
        "model_version": bundle["version"],
        "metrics": bundle.get("metrics", {}),
    }
