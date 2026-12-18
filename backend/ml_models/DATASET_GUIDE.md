# Machine Learning Dataset & Evaluation Guide

## Prototype vs. Production Models

Out of the box, if no labeled real-world malware/benign PE dataset is provided, ValkyrieTrace / Assembly.AI trains an **unsupervised prototype Isolation Forest** (`valkyrie_iforest.json`).

- **Prototype mode (`is_prototype: true`)**:
  - Trained on synthetic baseline distributions only.
  - Emits an **unsupervised anomaly score** (`anomaly_score`), **NOT** a calibrated malware probability (`calibrated_probability: null`, `malicious_probability: null`).
  - Do **not** cite prototype evaluation numbers as real-world detection accuracy.

## Supported Real-World Datasets

1. **EMBER 2018 / EMBER 2024** (Elastic Malware Benchmark for End-to-End Research)
   - Contains labeled PE metadata JSONL files (`train_features_*.jsonl`, `test_features.jsonl`) with temporal `appeared` timestamps, `sha256` hashes, and `avclass` malware family tags.
   - Reference: https://github.com/elastic/ember

2. **BODMAS / Tabular PE Feature CSVs**
   - Labeled CSV files containing `PE_FEATURE_NAMES` (or custom numeric features) plus `label` (`0` = benign, `1` = malicious), optional `sha256`, `family`, and `appeared` columns.

3. **Local Labeled PE Corpus Directory**
   - Organize clean PE files under `<corpus>/benign/` and malicious PE files under `<corpus>/malicious/<family>/`.
   - `dataset_pipeline.load_pe_corpus_dir()` extracts the exact 28-feature vector via `static_engine.analyze()`.

## Training & Benchmarking Commands

```powershell
# Train and benchmark all models on EMBER JSONL files:
backend\venv\Scripts\python.exe backend\ml_models\train_model.py --ember-dir path\to\ember2018 --max-samples 50000

# Train on a labeled CSV dataset:
backend\venv\Scripts\python.exe backend\ml_models\train_model.py --csv path\to\pe_dataset.csv

# Train on a local benign/malicious PE directory:
backend\venv\Scripts\python.exe backend\ml_models\train_model.py --pe-corpus path\to\corpus
```

## Leakage Prevention & Evaluation Protocol

1. **Label verification**: Drops unlabeled (`-1`) or non-binary rows.
2. **Deduplication**: Deduplicates by `sha256` and feature vector hash before splitting.
3. **Leakage-resistant splitting**:
   - Uses explicit temporal `train`/`test` splits when present (e.g., EMBER).
   - Otherwise uses time-ordered splitting if timestamps cover >=80% of samples.
   - Otherwise uses family-group splitting (`GroupShuffleSplit` / `StratifiedGroupKFold`) so no malware family leaks across splits.
4. **Model comparison**: Benchmarks Random Forest, LightGBM, XGBoost, Gradient Boosting / HistGradientBoosting, Logistic Regression, and Isolation Forest (anomaly baseline).
5. **Calibration & Thresholding**: Fits `CalibratedClassifierCV` (isotonic/sigmoid) and optimizes classification threshold on the validation set — **never** on the independent test set.
6. **Test Metrics Reported**: Accuracy, Precision, Recall, F1, ROC-AUC, PR-AUC, FPR, FNR, Confusion Matrix, Brier score, and global + per-sample SHAP feature explanations.
