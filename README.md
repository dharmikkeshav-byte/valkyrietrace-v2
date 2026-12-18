# ValkyrieTrace

**Static Malware Triage & Threat Hunting Workbench**

ValkyrieTrace performs zero-detonation static analysis, binary entropy profiling, pure-NumPy Isolation Forest anomaly detection, IOC extraction, MITRE ATT&CK mapping, auto-generated YARA & Sigma detection rules, interactive AI analyst chat, SQLite hunt history, and forensic PDF report generation.

## Quick Start

```powershell
cd backend
python -m venv venv
venv\Scripts\python.exe -m pip install -r requirements.txt
copy .env.example .env
venv\Scripts\python.exe run.py
```

Open `http://127.0.0.1:5050` in your browser.
