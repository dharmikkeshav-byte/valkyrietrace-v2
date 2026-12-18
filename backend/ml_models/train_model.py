"""Train and evaluate ValkyrieTrace's Pure-NumPy Isolation Forest model."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config  # noqa: E402
from analyzers.anomaly_ml import PureIsolationForest  # noqa: E402

RNG = np.random.default_rng(42)


def _benign_sample() -> list[float]:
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


def _malicious_sample() -> list[float]:
    return [
        max(2.0, float(RNG.normal(420, 500))),
        float(np.clip(RNG.normal(6.7, 1.0), 1.0, 8.0)),
        float(max(0, int(RNG.normal(6.2, 2.4)))),
        float(max(0, int(RNG.normal(5, 3)))),
        float(max(0, int(RNG.normal(80, 50)))),
        float(int(RNG.random() < 0.30)),
        float(int(RNG.random() < 0.08)),
        float(int(RNG.random() < 0.48)),
        float(np.clip(RNG.normal(7.1, 0.8), 1.5, 8.0)),
        float(max(1, int(RNG.normal(5.5, 2.4)))),
        float(int(RNG.random() < 0.72)),
        float(int(RNG.random() < 0.52)),
        float(int(RNG.random() < 0.35)),
        float(max(0, int(RNG.normal(1.8, 1.5)))),
    ]


def _roc_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    order = np.argsort(-y_score)
    y_sorted = y_true[order]
    pos = np.sum(y_true == 1)
    neg = np.sum(y_true == 0)
    if pos == 0 or neg == 0:
        return 0.5
    tps = np.cumsum(y_sorted == 1)
    fps = np.cumsum(y_sorted == 0)
    tpr = tps / pos
    fpr = fps / neg
    return float(np.trapezoid(tpr, fpr) if hasattr(np, "trapezoid") else np.trapz(tpr, fpr))


def main() -> None:
    X_benign_train = np.array([_benign_sample() for _ in range(2500)], dtype=float)
    X_benign_test  = np.array([_benign_sample() for _ in range(600)], dtype=float)
    X_malic_test   = np.array([_malicious_sample() for _ in range(600)], dtype=float)

    model = PureIsolationForest(n_trees=80, sample_size=256, seed=42).fit(X_benign_train)

    X_test = np.vstack([X_benign_test, X_malic_test])
    y_test = np.array([0] * len(X_benign_test) + [1] * len(X_malic_test))
    scores = model.score_samples(X_test)
    auc = _roc_auc(y_test, scores)

    preds = (scores >= model.threshold).astype(int)
    acc = float(np.mean(preds == y_test))

    metrics = {
        "test_auc": round(auc, 4),
        "test_accuracy": round(acc, 4),
        "train_benign_samples": len(X_benign_train),
        "n_trees": model.n_trees,
    }
    payload = model.to_dict(metrics=metrics)
    Path(config.MODEL_PATH).write_text(json.dumps(payload), encoding="utf-8")
    print(f"[train] Saved PureIsolationForest -> {config.MODEL_PATH.name} | AUC={auc:.4f} ACC={acc:.4f}")


if __name__ == "__main__":
    main()
