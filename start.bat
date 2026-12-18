@echo off
cd /d "%~dp0backend"
if not exist venv (
  python -m venv venv
)
if not exist .venv_ready (
  venv\Scripts\python.exe -m pip install --upgrade pip wheel
  venv\Scripts\python.exe -m pip install -r requirements.txt
  type nul > .venv_ready
)
if not exist .env (
  copy .env.example .env
)
venv\Scripts\python.exe run.py
