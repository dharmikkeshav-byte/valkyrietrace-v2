"""Reproducible ML training, model comparison, calibration, and evaluation pipeline."""
from __future__ import annotations

import argparse
import json
import pickle
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config  # noqa: E402
from analyzers.anomaly_ml import PureIsolationForest  # noqa: E402
from ml_models.dataset_pipeline import (  # noqa: E402
    PE_FEATURE_NAMES,
    PreparedDataset,
    load_csv_dataset,
    load_ember_jsonl,
    load_pe_corpus_dir,
    split_dataset,
)

SUPERVISED_MODEL_PATH = Path(config.ML_MODELS_DIR) / "supervised_model.pkl"
EVAL_REPORT_PATH = Path(config.ML_MODELS_DIR) / "evaluation_report.json"

RNG = np.random.default_rng(42)


def _prototype_benign_sample() -> list[float]:
    """Synthetic baseline distribution for prototype unsupervised IF fallback ONLY."""
    return [
        max(4.0, float(RNG.normal(850, 650))),
        float(np.clip(RNG.normal(5.4, 0.85), 0.5, 7.6)),
        float(max(0, int(RNG.normal(5.5, 2.0)))),
        float(max(0, int(RNG.normal(8, 4)))),
        float(max(0, int(RNG.normal(125, 60)))),
        float(int(RNG.random() < 0.22)),
        float(int(RNG.random() < 0.02)),
        float(int(RNG.random() < 0.06)),
        float(np.clip(RNG.normal(5.8, 0.85), 0.5, 7.8)),
        float(max(0, int(RNG.normal(1.2, 1.3)))),
        float(int(RNG.random() < 0.30)),
        float(int(RNG.random() < 0.03)),
        float(int(RNG.random() < 0.10)),
        0.0,
    ]


def train_prototype_iforest(output_path: Path = Path(config.MODEL_PATH)) -> Dict[str, Any]:
    """Train the fallback prototype Isolation Forest when no real dataset is supplied."""
    X_benign_train = np.array([_prototype_benign_sample() for _ in range(2500)], dtype=float)
    model = PureIsolationForest(n_trees=80, sample_size=256, seed=42).fit(X_benign_train)

    metrics = {
        "is_prototype": True,
        "dataset_source": "synthetic_prototype",
        "evaluation_note": (
            "Prototype unsupervised Isolation Forest trained on synthetic baseline distributions. "
            "No real-world accuracy/AUC is claimed; anomaly scores are NOT calibrated probabilities."
        ),
        "train_benign_samples": len(X_benign_train),
        "n_trees": model.n_trees,
    }
    payload = model.to_dict(metrics=metrics)
    payload["is_prototype"] = True
    payload["dataset_source"] = "synthetic_prototype"
    output_path.write_text(json.dumps(payload), encoding="utf-8")
    print(f"[train] Saved PROTOTYPE PureIsolationForest -> {output_path.name} (synthetic baseline; not evaluated on real malware)")
    return payload


def _compute_metrics(y_true: np.ndarray, y_prob: np.ndarray, threshold: float) -> Dict[str, Any]:
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        brier_score_loss,
        confusion_matrix,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    y_pred = (y_prob >= threshold).astype(int)
    cm = confusion_matrix(y_true, y_pred, labels=[0, 1])
    tn, fp, fn, tp = [int(x) for x in cm.ravel()]
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)

    has_both = len(np.unique(y_true)) == 2
    roc_auc = float(roc_auc_score(y_true, y_prob)) if has_both else None
    pr_auc = float(average_precision_score(y_true, y_prob)) if has_both else None
    brier = float(brier_score_loss(y_true, np.clip(y_prob, 0.0, 1.0)))

    return {
        "threshold": round(float(threshold), 4),
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 4) if pr_auc is not None else None,
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "brier_score": round(brier, 4),
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def _optimize_threshold(y_val: np.ndarray, val_probs: np.ndarray, max_fpr: float = 0.05) -> float:
    """Select threshold on validation set maximizing F1 (preferring FPR <= max_fpr when achievable)."""
    from sklearn.metrics import f1_score

    candidates = np.unique(np.round(np.linspace(0.05, 0.95, 91), 4))
    best_constrained = (0.5, -1.0)
    best_any = (0.5, -1.0)
    neg = max(1, int(np.sum(y_val == 0)))

    for t in candidates:
        preds = (val_probs >= t).astype(int)
        f1 = float(f1_score(y_val, preds, zero_division=0))
        fp = int(np.sum((preds == 1) & (y_val == 0)))
        fpr = fp / neg
        if f1 > best_any[1]:
            best_any = (float(t), f1)
        if fpr <= max_fpr and f1 > best_constrained[1]:
            best_constrained = (float(t), f1)

    return best_constrained[0] if best_constrained[1] > 0 else best_any[0]


def _extract_feature_importance(estimator: Any, X_val: np.ndarray, y_val: np.ndarray, feature_names: List[str]) -> Dict[str, float]:
    from sklearn.inspection import permutation_importance

    base = estimator
    if hasattr(base, "named_steps") and "clf" in base.named_steps:
        base = base.named_steps["clf"]

    raw_imp: Optional[np.ndarray] = None
    if hasattr(base, "feature_importances_"):
        raw_imp = np.asarray(base.feature_importances_, dtype=float)
    elif hasattr(base, "coef_"):
        raw_imp = np.abs(np.asarray(base.coef_, dtype=float)).ravel()

    if raw_imp is None or len(raw_imp) != len(feature_names):
        perm = permutation_importance(estimator, X_val, y_val, n_repeats=5, random_state=42, scoring="roc_auc")
        raw_imp = np.maximum(0.0, perm.importances_mean)

    total = float(np.sum(raw_imp)) or 1.0
    pairs = [(name, round(float(val / total), 5)) for name, val in zip(feature_names, raw_imp)]
    pairs.sort(key=lambda kv: kv[1], reverse=True)
    return dict(pairs)


def _calibrate_model(estimator: Any, X_train: np.ndarray, y_train: np.ndarray, X_val: np.ndarray, y_val: np.ndarray) -> Any:
    """Calibrate predicted probabilities using isotonic/sigmoid calibration."""
    from sklearn.calibration import CalibratedClassifierCV

    has_balanced_val = int(np.sum(y_val == 1)) >= 2 and int(np.sum(y_val == 0)) >= 2
    if has_balanced_val:
        method = "isotonic" if len(y_val) >= 200 else "sigmoid"
        try:
            from sklearn.frozen import FrozenEstimator
            cal = CalibratedClassifierCV(FrozenEstimator(estimator), method=method)
            cal.fit(X_val, y_val)
            return cal
        except Exception:
            pass

    # Cross-validated calibration on training set as fallback
    n_pos = int(np.sum(y_train == 1))
    n_neg = int(np.sum(y_train == 0))
    cv_folds = max(2, min(3, n_pos, n_neg))
    cal = CalibratedClassifierCV(estimator, method="sigmoid", cv=cv_folds)
    cal.fit(X_train, y_train)
    return cal


def _build_candidates(y_train: np.ndarray, seed: int = 42, n_jobs: int = 1) -> List[Tuple[str, Any, Dict[str, List[Any]]]]:
    from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler

    pos = max(1, int(np.sum(y_train == 1)))
    neg = max(1, int(np.sum(y_train == 0)))
    spw = neg / pos

    candidates: List[Tuple[str, Any, Dict[str, List[Any]]]] = [
        (
            "RandomForest",
            RandomForestClassifier(class_weight="balanced", random_state=seed, n_jobs=n_jobs),
            {"n_estimators": [120, 240], "max_depth": [None, 12, 20], "min_samples_leaf": [1, 3]},
        ),
        (
            "GradientBoosting",
            GradientBoostingClassifier(random_state=seed),
            {"n_estimators": [100, 180], "learning_rate": [0.05, 0.1], "max_depth": [3, 5]},
        ),
        (
            "LogisticRegression",
            Pipeline([
                ("scaler", StandardScaler()),
                ("clf", LogisticRegression(class_weight="balanced", max_iter=1500, random_state=seed)),
            ]),
            {"clf__alpha": [4.0, 1.0, 0.25]},
        ),
    ]

    try:
        from lightgbm import LGBMClassifier
        candidates.append((
            "LightGBM",
            LGBMClassifier(class_weight="balanced", random_state=seed, verbose=-1, n_jobs=n_jobs),
            {"n_estimators": [120, 240], "learning_rate": [0.05, 0.1], "num_leaves": [31, 63]},
        ))
    except Exception:
        pass

    try:
        from xgboost import XGBClassifier
        candidates.append((
            "XGBoost",
            XGBClassifier(
                scale_pos_weight=spw,
                eval_metric="logloss",
                random_state=seed,
                n_jobs=n_jobs,
            ),
            {"n_estimators": [120, 220], "max_depth": [4, 6], "learning_rate": [0.05, 0.1]},
        ))
    except Exception:
        pass

    return candidates


def train_supervised_benchmark(
    ds: PreparedDataset,
    *,
    model_out: Path = SUPERVISED_MODEL_PATH,
    report_out: Path = EVAL_REPORT_PATH,
    seed: int = 42,
) -> Dict[str, Any]:
    """Run leakage-safe split, multi-model CV & tuning, calibration, and independent test evaluation."""
    from sklearn.ensemble import IsolationForest
    from sklearn.impute import SimpleImputer
    from sklearn.metrics import average_precision_score, roc_auc_score
    from sklearn.model_selection import RandomizedSearchCV, StratifiedGroupKFold, StratifiedKFold

    splits = split_dataset(ds, seed=seed)
    X_train_raw, y_train = splits["X_train"], splits["y_train"]
    X_val_raw, y_val = splits["X_val"], splits["y_val"]
    X_test_raw, y_test = splits["X_test"], splits["y_test"]

    # Fit missing-value imputer ONLY on training data to prevent leakage
    imputer = SimpleImputer(strategy="median")
    X_train = imputer.fit_transform(X_train_raw)
    X_val = imputer.transform(X_val_raw)
    X_test = imputer.transform(X_test_raw)

    train_fams = [ds.families[i] for i in splits["train_idx"]]
    pos_fams = {f for f, yv in zip(train_fams, y_train) if f and yv == 1}
    neg_fams = {f for f, yv in zip(train_fams, y_train) if f and yv == 0}
    min_class_fams = min(len(pos_fams), len(neg_fams))
    use_group_cv = (
        sum(1 for f in train_fams if f) >= int(0.5 * len(train_fams))
        and min_class_fams >= 2
    )
    n_cv = max(2, min(5, int(np.sum(y_train == 1)), int(np.sum(y_train == 0))))
    if use_group_cv:
        n_cv = min(n_cv, min_class_fams)
        cv = StratifiedGroupKFold(n_splits=n_cv)
        cv_groups = np.array([f if f else f"anon_{i}" for i, f in zip(splits["train_idx"], train_fams)])
    else:
        cv = StratifiedKFold(n_splits=n_cv, shuffle=True, random_state=seed)
        cv_groups = None

    # Avoid nested worker-pool oversubscription on small/medium datasets
    search_jobs = 1 if len(y_train) < 2000 else -1
    est_jobs = 1 if search_jobs == -1 or len(y_train) < 2000 else -1
    iter_cap = 3 if len(y_train) < 300 else 6

    leaderboard: List[Dict[str, Any]] = []
    fitted_models: Dict[str, Dict[str, Any]] = {}

    for name, est, param_grid in _build_candidates(y_train, seed=seed, n_jobs=est_jobs):
        n_iter = min(iter_cap, int(np.prod([len(v) for v in param_grid.values()])))
        search = RandomizedSearchCV(
            est,
            param_distributions=param_grid,
            n_iter=n_iter,
            scoring="roc_auc",
            cv=cv,
            random_state=seed,
            n_jobs=search_jobs,
            refit=True,
        )
        if cv_groups is not None:
            search.fit(X_train, y_train, groups=cv_groups)
        else:
            search.fit(X_train, y_train)

        best_est = search.best_estimator_
        calibrated = _calibrate_model(best_est, X_train, y_train, X_val, y_val)

        val_probs = calibrated.predict_proba(X_val)[:, 1]
        opt_thresh = _optimize_threshold(y_val, val_probs)
        val_metrics = _compute_metrics(y_val, val_probs, opt_thresh)

        test_probs = calibrated.predict_proba(X_test)[:, 1]
        test_metrics = _compute_metrics(y_test, test_probs, opt_thresh)

        feat_imp = _extract_feature_importance(best_est, X_val, y_val, ds.feature_names)

        record = {
            "algorithm": name,
            "best_params": search.best_params_,
            "cv_roc_auc": round(float(search.best_score_), 4),
            "validation_metrics": val_metrics,
            "test_metrics": test_metrics,
            "top_features": dict(list(feat_imp.items())[:10]),
        }
        leaderboard.append(record)
        fitted_models[name] = {
            "raw_estimator": best_est,
            "calibrated_estimator": calibrated,
            "threshold": opt_thresh,
            "feature_importance": feat_imp,
            "record": record,
        }

    # Unsupervised Isolation Forest baseline (fit ONLY on benign training rows; anomaly score != probability)
    X_benign_tr = X_train[y_train == 0]
    if len(X_benign_tr) >= 10:
        iforest = IsolationForest(n_estimators=150, contamination=0.10, random_state=seed, n_jobs=est_jobs)
        iforest.fit(X_benign_tr)
        val_anom = -iforest.score_samples(X_val)
        test_anom = -iforest.score_samples(X_test)
        # Threshold from benign validation 90th percentile
        benign_val_anom = val_anom[y_val == 0]
        if_thresh = float(np.quantile(benign_val_anom, 0.90)) if len(benign_val_anom) else float(np.median(val_anom))
        if_test_pred = (test_anom >= if_thresh).astype(int)
        from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
        has_both = len(np.unique(y_test)) == 2
        if_record = {
            "algorithm": "IsolationForest (Unsupervised Anomaly Baseline)",
            "score_type": "unsupervised_anomaly_score",
            "test_roc_auc": round(float(roc_auc_score(y_test, test_anom)), 4) if has_both else None,
            "test_pr_auc": round(float(average_precision_score(y_test, test_anom)), 4) if has_both else None,
            "test_accuracy_at_p90": round(float(accuracy_score(y_test, if_test_pred)), 4),
            "test_precision_at_p90": round(float(precision_score(y_test, if_test_pred, zero_division=0)), 4),
            "test_recall_at_p90": round(float(recall_score(y_test, if_test_pred, zero_division=0)), 4),
            "test_f1_at_p90": round(float(f1_score(y_test, if_test_pred, zero_division=0)), 4),
            "note": "Unsupervised anomaly score; not a calibrated malware probability.",
        }
    else:
        if_record = {"algorithm": "IsolationForest", "skipped": "Insufficient benign training samples"}

    # Select best supervised model using VALIDATION PR-AUC / ROC-AUC / F1 (never test set!)
    leaderboard.sort(
        key=lambda r: (
            r["validation_metrics"].get("roc_auc") or 0.0,
            r["validation_metrics"].get("pr_auc") or 0.0,
            r["validation_metrics"].get("f1") or 0.0,
        ),
        reverse=True,
    )
    winner_name = leaderboard[0]["algorithm"]
    winner = fitted_models[winner_name]

    # Build optional SHAP background sample for fast Tree/Linear explanations
    bg_size = min(100, len(X_train))
    bg_idx = np.random.default_rng(seed).choice(len(X_train), size=bg_size, replace=False)

    bundle = {
        "model_type": "supervised_calibrated",
        "is_prototype": False,
        "dataset_source": ds.source,
        "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "algorithm": winner_name,
        "feature_names": ds.feature_names,
        "imputer": imputer,
        "raw_estimator": winner["raw_estimator"],
        "calibrated_estimator": winner["calibrated_estimator"],
        "threshold": float(winner["threshold"]),
        "feature_importance": winner["feature_importance"],
        "shap_background": X_train[bg_idx],
        "split_strategy": splits["strategy"],
        "dataset_stats": ds.stats,
        "metrics": winner["record"]["test_metrics"],
        "validation_metrics": winner["record"]["validation_metrics"],
        "leaderboard": leaderboard,
        "isolation_forest_baseline": if_record,
    }
    with open(model_out, "wb") as fh:
        pickle.dump(bundle, fh)

    report = {
        "trained_at": bundle["trained_at"],
        "is_prototype": False,
        "dataset_source": ds.source,
        "dataset_stats": ds.stats,
        "split_strategy": splits["strategy"],
        "split_counts": {
            "train": int(len(y_train)),
            "validation": int(len(y_val)),
            "test": int(len(y_test)),
        },
        "selected_model": winner_name,
        "selection_criterion": "validation_roc_auc_pr_auc_f1",
        "supervised_leaderboard": leaderboard,
        "isolation_forest_baseline": if_record,
        "feature_importance": winner["feature_importance"],
    }
    report_out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(
        f"[train] Selected {winner_name} on {ds.source} ({splits['strategy']}) | "
        f"Test ROC-AUC={winner['record']['test_metrics']['roc_auc']} "
        f"PR-AUC={winner['record']['test_metrics']['pr_auc']} "
        f"F1={winner['record']['test_metrics']['f1']}"
    )
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Train ValkyrieTrace / Assembly.AI ML models")
    parser.add_argument("--ember-dir", type=Path, help="Directory containing EMBER JSONL files")
    parser.add_argument("--csv", type=Path, help="Path to labeled PE CSV dataset")
    parser.add_argument("--pe-corpus", type=Path, help="Directory with benign/ and malicious/ PE folders")
    parser.add_argument("--max-samples", type=int, default=None, help="Optional cap for EMBER JSONL loading")
    args = parser.parse_args()

    if args.ember_dir:
        jsonl_files = sorted(args.ember_dir.glob("*.jsonl"))
        if not jsonl_files:
            raise FileNotFoundError(f"No .jsonl files found in {args.ember_dir}")
        ds = load_ember_jsonl(jsonl_files, max_samples=args.max_samples)
        train_supervised_benchmark(ds)
    elif args.csv:
        ds = load_csv_dataset(args.csv)
        train_supervised_benchmark(ds)
    elif args.pe_corpus:
        ds = load_pe_corpus_dir(args.pe_corpus)
        train_supervised_benchmark(ds)
    else:
        train_prototype_iforest()


if __name__ == "__main__":
    main()
