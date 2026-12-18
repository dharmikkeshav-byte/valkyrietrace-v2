#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/backend"
[ -d venv ] || python3 -m venv venv
source venv/bin/activate
if [ ! -f .venv_ready ]; then
  python -m pip install --upgrade pip wheel
  python -m pip install -r requirements.txt
  touch .venv_ready
fi
[ -f .env ] || cp .env.example .env
python run.py
