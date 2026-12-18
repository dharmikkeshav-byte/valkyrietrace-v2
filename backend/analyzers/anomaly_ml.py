"""ML malware & anomaly inference engine with strict calibration vs. anomaly separation.

Supports:
  1) Calibrated supervised PE classifiers (Random Forest, LightGBM, XGBoost,
     Gradient Boosting, Logistic Regression) trained via dataset_pipeline + train_model.
  2) Pure-NumPy Isolation Forest unsupervised anomaly detector fallback (prototype when
     trained on synthetic baseline; explicitly never reported as calibrated probability).
  3) Format-aware structural/script heuristic anomaly scorers for documents, scripts,
     and recursively unpacked archives.
"""
from __future__ import annotations

import json
import math
import pickle
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

import config
from ml_models.dataset_pipeline import PE_FEATURE_NAMES, featurize_pe_static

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

NETWORK_APIS = {
    "InternetOpenA", "InternetOpenW", "InternetReadFile",
    "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen",
    "URLDownloadToFileA", "URLDownloadToFileW", "WSAStartup",
}
INJECT_APIS = {
    "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
    "NtCreateThreadEx", "QueueUserAPC", "NtUnmapViewOfSection",
}
CRYPTO_APIS = {"CryptEncrypt", "BCryptEncrypt", "CryptGenRandom"}

_MODEL_CACHE: Dict[str, Any] = {}


def clear_model_cache() -> None:
    """Reset cached model bundles (useful after retraining or in tests)."""
    _MODEL_CACHE.clear()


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
    """Legacy 14-feature vector for backward-compatible PureIsolationForest inference."""
    pe = static.get("pe") or {}
    sections = pe.get("sections", [])
    apis = {a["api"] for a in static.get("suspicious_apis", []) if a.get("source", "pe_import") == "pe_import"}
    if not apis:
        apis = {a["api"] for a in static.get("suspicious_apis", [])}
    scripts = static.get("script_indicators", [])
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


def _explain_supervised(bundle: Dict[str, Any], x_imp: np.ndarray, feature_names: List[str]) -> List[Dict[str, Any]]:
    """Compute local per-sample SHAP or baseline-perturbation feature contributions."""
    raw_est = bundle.get("raw_estimator")
    bg = bundle.get("shap_background")
    contribs: Optional[np.ndarray] = None

    try:
        import shap
        if hasattr(raw_est, "named_steps"):
            scaler = raw_est.named_steps.get("scaler")
            clf = raw_est.named_steps.get("clf")
            if scaler is not None and clf is not None and bg is not None:
                x_s = scaler.transform(x_imp)
                bg_s = scaler.transform(bg)
                expl = shap.LinearExplainer(clf, bg_s)
                sv = expl.shap_values(x_s)
                contribs = np.asarray(sv, dtype=float).ravel()
        else:
            expl = shap.TreeExplainer(raw_est)
            sv = expl.shap_values(x_imp)
            if isinstance(sv, list):
                sv = sv[1] if len(sv) > 1 else sv[0]
            arr = np.asarray(sv, dtype=float)
            if arr.ndim == 3:
                arr = arr[0, :, 1] if arr.shape[2] > 1 else arr[0, :, 0]
            contribs = arr.ravel()
    except Exception:
        contribs = None

    if contribs is None or len(contribs) != len(feature_names):
        # Deterministic single-feature perturbation around training background median
        cal_est = bundle["calibrated_estimator"]
        base_p = float(cal_est.predict_proba(x_imp)[0, 1])
        med = np.median(bg, axis=0) if (bg is not None and len(bg)) else np.zeros(len(feature_names))
        vals: List[float] = []
        for idx in range(len(feature_names)):
            x_pert = x_imp.copy()
            x_pert[0, idx] = med[idx]
            p_wo = float(cal_est.predict_proba(x_pert)[0, 1])
            vals.append(base_p - p_wo)
        contribs = np.asarray(vals, dtype=float)

    items = []
    for name, val, contrib in zip(feature_names, x_imp[0], contribs):
        items.append({
            "feature": name,
            "value": round(float(val), 4),
            "contribution": round(float(contrib), 5),
            "direction": "malicious" if contrib > 0 else "benign",
        })
    items.sort(key=lambda d: abs(d["contribution"]), reverse=True)
    return items[:10]


def _explain_iforest(model: PureIsolationForest, feats: List[float], feature_names: List[str]) -> List[Dict[str, Any]]:
    """Explain Isolation Forest anomaly score via standardized distance from baseline mean."""
    explanations = []
    for name, val, mu, sd in zip(feature_names, feats, model.mean, model.std):
        z = (float(val) - float(mu)) / max(1e-6, float(sd))
        explanations.append({
            "feature": name,
            "value": round(float(val), 4),
            "baseline_mean": round(float(mu), 4),
            "z_score": round(z, 3),
            "contribution": round(abs(z), 3),
            "direction": "anomalous_deviation" if abs(z) >= 1.5 else "near_baseline",
        })
    explanations.sort(key=lambda d: abs(d["z_score"]), reverse=True)
    return explanations[:8]


def _load_supervised_bundle() -> Optional[Dict[str, Any]]:
    if "supervised" in _MODEL_CACHE:
        return _MODEL_CACHE["supervised"]
    p = Path(getattr(config, "SUPERVISED_MODEL_PATH", Path(config.ML_MODELS_DIR) / "supervised_model.pkl"))
    if not p.exists():
        return None
    try:
        with open(p, "rb") as fh:
            bundle = pickle.load(fh)
        _MODEL_CACHE["supervised"] = bundle
        return bundle
    except Exception:
        return None


def _load_iforest_bundle() -> Optional[Dict[str, Any]]:
    if "iforest" in _MODEL_CACHE:
        return _MODEL_CACHE["iforest"]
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
            "is_prototype": bool(raw.get("is_prototype", (raw.get("metrics") or {}).get("is_prototype", True))),
            "dataset_source": raw.get("dataset_source", (raw.get("metrics") or {}).get("dataset_source", "synthetic_prototype")),
        }
        _MODEL_CACHE["iforest"] = bundle
        return bundle
    except Exception:
        return None


def _predict_document(static: Dict[str, Any], feats: List[float]) -> Dict[str, Any]:
    """Document-aware structural anomaly scorer (explicitly NOT a calibrated ML probability)."""
    pdf = static.get("pdf") or {}
    ooxml = static.get("ooxml") or {}
    eff_entropy = float(static.get("entropy", 0.0))
    scripts = static.get("script_indicators", [])
    anomalies = pdf.get("structural_anomalies", []) or ooxml.get("structural_anomalies", [])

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

    score = round(min(0.99, max(0.02, raw)), 4)
    thresh = 0.55
    is_anomaly = score >= thresh
    label = "suspicious_structure" if is_anomaly else "baseline_structure"

    return {
        "available": True,
        "score_type": "structural_heuristic_score",
        "probability_calibrated": False,
        "is_prototype": False,
        "calibrated_probability": None,
        "malicious_probability": None,
        "anomaly_score": score,
        "threshold": thresh,
        "is_anomaly": bool(is_anomaly),
        "label": label,
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": "DocumentStructuralAnomaly",
        "model_version": "1.2",
        "metrics": {"evaluation_note": "Rule-based structural anomaly score (non-PE)"},
        "note": "Structural heuristic score for documents; not a calibrated malware probability.",
    }


def _predict_archive(static: Dict[str, Any], feats: List[float]) -> Dict[str, Any]:
    """Evaluate unpacked inner children without mutating static_data."""
    archive = static.get("archive") or {}
    children = archive.get("children") or []

    child_scores: List[float] = []
    child_calibrated_probs: List[float] = []
    worst_algo = "ArchiveChildPropagation"
    any_calibrated = False

    for child in children:
        c_static = child.get("_static")
        if c_static is not None and child.get("extraction_status", "ok") == "ok":
            c_ml = predict(c_static)
            cal_p = c_ml.get("calibrated_probability")
            anom_s = c_ml.get("anomaly_score")
            child["ml_probability"] = cal_p
            child["ml_anomaly_score"] = anom_s
            child["ml_label"] = c_ml.get("label")
            if cal_p is not None:
                any_calibrated = True
                child_calibrated_probs.append(float(cal_p))
            if anom_s is not None:
                child_scores.append(float(anom_s))
                worst_algo = f"ArchiveChildPropagation ({c_ml.get('model_algorithm', 'IF')})"
        else:
            child["ml_probability"] = None
            child["ml_anomaly_score"] = None
            child["ml_label"] = "unscanned"

    if child_calibrated_probs or child_scores:
        max_cal = max(child_calibrated_probs) if child_calibrated_probs else None
        max_anom = max(child_scores) if child_scores else max_cal
        thresh = 0.58
        primary_val = max_cal if max_cal is not None else max_anom
        is_anom = bool(primary_val is not None and primary_val >= thresh)
        label = (
            ("malicious" if max_cal >= 0.72 else ("suspicious" if is_anom else "benign"))
            if max_cal is not None
            else ("anomalous" if is_anom else "baseline")
        )
        return {
            "available": True,
            "score_type": "calibrated_malware_probability" if any_calibrated else "propagated_anomaly_score",
            "probability_calibrated": any_calibrated,
            "is_prototype": not any_calibrated,
            "calibrated_probability": round(max_cal, 4) if max_cal is not None else None,
            "malicious_probability": round(max_cal, 4) if max_cal is not None else None,
            "anomaly_score": round(float(max_anom), 4) if max_anom is not None else None,
            "threshold": thresh,
            "is_anomaly": is_anom,
            "label": label,
            "features": dict(zip(FEATURE_NAMES, feats)),
            "model_algorithm": worst_algo,
            "model_version": "1.2",
            "metrics": {"evaluation_note": "Propagated from unpacked inner archive entries"},
        }

    if archive.get("has_unscanned_entries") or archive.get("has_encrypted_entries"):
        return {
            "available": False,
            "score_type": "unscanned",
            "probability_calibrated": False,
            "calibrated_probability": None,
            "malicious_probability": None,
            "anomaly_score": None,
            "threshold": 0.58,
            "is_anomaly": None,
            "label": "inconclusive",
            "features": dict(zip(FEATURE_NAMES, feats)),
            "model_algorithm": "ArchiveChildPropagation (unscanned)",
            "model_version": "1.2",
            "metrics": {"evaluation_note": "Unscanned/encrypted inner entries"},
            "note": "Inner archive payload could not be extracted for ML inspection.",
        }

    return {
        "available": True,
        "score_type": "structural_heuristic_score",
        "probability_calibrated": False,
        "calibrated_probability": None,
        "malicious_probability": None,
        "anomaly_score": 0.08,
        "threshold": 0.58,
        "is_anomaly": False,
        "label": "baseline",
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": worst_algo,
        "model_version": "1.2",
        "metrics": {"evaluation_note": "Empty archive"},
    }


def _predict_script_or_text(static: Dict[str, Any], feats: List[float]) -> Dict[str, Any]:
    """Heuristic anomaly scorer for non-PE scripts, configs, and text artifacts."""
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

    score = round(min(0.99, max(0.02, raw)), 4)
    thresh = 0.55
    is_anom = score >= thresh
    label = "suspicious_script" if is_anom else "baseline_script"

    return {
        "available": True,
        "score_type": "script_heuristic_score",
        "probability_calibrated": False,
        "is_prototype": False,
        "calibrated_probability": None,
        "malicious_probability": None,
        "anomaly_score": score,
        "threshold": thresh,
        "is_anomaly": bool(is_anom),
        "label": label,
        "features": dict(zip(FEATURE_NAMES, feats)),
        "model_algorithm": "ScriptBehaviorAnomaly",
        "model_version": "1.2",
        "metrics": {"evaluation_note": "Rule-based script anomaly score (non-PE)"},
        "note": "Script heuristic score; not a calibrated PE malware probability.",
    }


def predict(static: Dict[str, Any]) -> Dict[str, Any]:
    feats = featurize(static)
    if static.get("is_archive"):
        return _predict_archive(static, feats)
    if static.get("is_document"):
        return _predict_document(static, feats)
    if not (static.get("pe") or {}).get("is_pe"):
        return _predict_script_or_text(static, feats)

    # 1. Prefer calibrated supervised PE model trained on a real labeled dataset
    sup_bundle = _load_supervised_bundle()
    if sup_bundle is not None:
        feat_names = sup_bundle.get("feature_names") or PE_FEATURE_NAMES
        pe_vec = featurize_pe_static(static) if feat_names == PE_FEATURE_NAMES else feats
        x_raw = np.array(pe_vec, dtype=float).reshape(1, -1)
        x_imp = sup_bundle["imputer"].transform(x_raw)
        prob = float(sup_bundle["calibrated_estimator"].predict_proba(x_imp)[0, 1])
        thresh = float(sup_bundle.get("threshold", 0.5))
        is_mal = prob >= thresh
        label = "malicious" if is_mal else ("suspicious" if prob >= max(0.35, thresh * 0.7) else "benign")
        explanations = _explain_supervised(sup_bundle, x_imp, feat_names)
        return {
            "available": True,
            "score_type": "calibrated_malware_probability",
            "probability_calibrated": True,
            "is_prototype": bool(sup_bundle.get("is_prototype", False)),
            "dataset_source": sup_bundle.get("dataset_source", "unknown"),
            "calibrated_probability": round(prob, 4),
            "malicious_probability": round(prob, 4),
            "anomaly_score": None,
            "threshold": round(thresh, 4),
            "is_anomaly": bool(is_mal),
            "label": label,
            "features": dict(zip(feat_names, pe_vec)),
            "feature_importance": sup_bundle.get("feature_importance", {}),
            "explanations": explanations,
            "model_algorithm": sup_bundle.get("algorithm", "SupervisedCalibrated"),
            "model_version": "2.0",
            "metrics": sup_bundle.get("metrics", {}),
            "split_strategy": sup_bundle.get("split_strategy"),
        }

    # 2. Fallback: Unsupervised Isolation Forest (prototype when trained on synthetic data)
    bundle = _load_iforest_bundle()
    if bundle is None:
        return {
            "available": False,
            "score_type": "unavailable",
            "probability_calibrated": False,
            "is_prototype": True,
            "calibrated_probability": None,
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
    is_anomaly = raw_score >= model.threshold
    is_proto = bool(bundle.get("is_prototype", True))

    return {
        "available": True,
        "score_type": "unsupervised_anomaly_score",
        "probability_calibrated": False,
        "is_prototype": is_proto,
        "dataset_source": bundle.get("dataset_source", "synthetic_prototype"),
        "calibrated_probability": None,
        "malicious_probability": None,
        "anomaly_score": round(raw_score, 4),
        "threshold": round(model.threshold, 4),
        "is_anomaly": bool(is_anomaly),
        "label": "anomalous" if is_anomaly else "baseline",
        "features": dict(zip(FEATURE_NAMES, feats)),
        "explanations": _explain_iforest(model, feats, FEATURE_NAMES),
        "model_algorithm": bundle["algorithm"],
        "model_version": bundle["version"],
        "metrics": bundle.get("metrics", {}),
        "note": (
            "Unsupervised Isolation Forest anomaly score (NOT a calibrated malware probability). "
            + ("Prototype baseline model trained on synthetic distributions." if is_proto else "")
        ).strip(),
    }
