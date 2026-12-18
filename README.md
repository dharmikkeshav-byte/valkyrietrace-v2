# ValkyrieTrace

**Zero-Detonation Static Malware Triage, IOC Attribution & Threat Hunting Workbench**

ValkyrieTrace combines format-aware static analysis (PE, ELF, PDF, OOXML, legacy OLE/CFB, Scripts, Archives), normalized IOC extraction & attribution, evidence-weighted MITRE ATT&CK mapping, calibrated/explainable ML scoring, opt-in hash-only Threat Intelligence lookups, AI-assisted investigation with prompt-injection guardrails, SQLite hunt history, side-by-side comparison, and forensic PDF report generation.

## Quick Start (Offline / No API Keys Required)

### Windows (PowerShell)
```powershell
cd backend
python -m venv venv
venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
venv\Scripts\python.exe run.py
```

### Linux / macOS
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
python run.py
```

Open `http://127.0.0.1:5050` in your browser. Without LLM or Threat Intelligence keys, ValkyrieTrace runs 100% offline using its deterministic static triage engine and heuristic analyst mode.

## Optional Supervised ML Pipeline (Real Datasets)

Core runtime dependencies stay lightweight in `backend/requirements.txt`. To benchmark and train calibrated supervised PE classifiers (`RandomForest`, `LightGBM`, `XGBoost`, `GradientBoosting`, `LogisticRegression` + `SHAP` explainability) on real labeled datasets (EMBER 2018/2024, labeled CSVs, or a local PE corpus):

```powershell
backend\venv\Scripts\python.exe -m pip install -r backend\requirements-ml.txt
```

See [backend/ml_models/DATASET_GUIDE.md](backend/ml_models/DATASET_GUIDE.md) for leakage-safe dataset loading, family/temporal splitting, calibration, and evaluation instructions.

## Optional Threat Intelligence Enrichment

Threat Intelligence lookups are **opt-in and disabled by default** (`THREAT_INTEL_ENABLED=0` in `backend/.env`). When enabled, lookups are **hash-only by default** (`THREAT_INTEL_ALLOW_UPLOAD=0`, raw files are never uploaded) and cached in SQLite (`threat_intel_cache`) with per-provider rate limiting:

- **VirusTotal API v3**: Set `VIRUSTOTAL_API_KEY` (`x-apikey` header against `/api/v3/files/{sha256}`).
- **MalwareBazaar**: Set `MALWAREBAZAAR_API_KEY` (`Auth-Key` header against `https://mb-api.abuse.ch/api/v1/`).

## Honest Limitations & Scope

- **Static-only analysis**: Uploaded files are never executed on the host. Runtime behavior, network traffic, and process-tree execution edges are not fabricated from static APIs.
- **Prototype ML baseline**: Out of the box (without a trained `supervised_model.pkl` from real labeled PE data), PE scoring uses `valkyrie_iforest.json`, a synthetic-baseline Isolation Forest prototype emitting an **unsupervised anomaly score** rather than a calibrated malware probability.
- **Authenticode presence vs. verification**: PE parsing detects whether `IMAGE_DIRECTORY_ENTRY_SECURITY` is present, but does not perform offline cryptographic certificate-chain validation (`signature_verified: false`).
- **IOC attribution**: Extracted indicators remain classified as `extracted` unless corroborated by static/phishing rules (`flagged_suspicious`) or external Threat Intelligence detections (`confirmed_malicious`).

## Running Tests

```powershell
.\backend\venv\Scripts\python.exe -m pytest -v
```
