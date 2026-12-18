"""Central runtime configuration for ValkyrieTrace."""
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent
load_dotenv(BASE_DIR / ".env")

# --- Paths ---
UPLOAD_DIR     = BASE_DIR / "uploads"
REPORT_DIR     = BASE_DIR / "reports_out"
ML_MODELS_DIR  = BASE_DIR / "ml_models"
MODEL_PATH     = ML_MODELS_DIR / "valkyrie_iforest.json"
SUPERVISED_MODEL_PATH = ML_MODELS_DIR / "supervised_model.pkl"
EVAL_REPORT_PATH = ML_MODELS_DIR / "evaluation_report.json"
ANALYSIS_CACHE = BASE_DIR / "analyses"
_db_env = os.getenv("VALKYRIE_DB_PATH") or os.getenv("DB_PATH")
DB_PATH        = Path(_db_env) if _db_env else (BASE_DIR / "valkyrie.db")
DATABASE_URL   = os.getenv("DATABASE_URL", "").strip()
KEEP_UPLOADS   = bool(int(os.getenv("KEEP_UPLOADS", "0")))
FRONTEND_DIR   = BASE_DIR.parent / "frontend"

for p in (UPLOAD_DIR, REPORT_DIR, ML_MODELS_DIR, ANALYSIS_CACHE):
    p.mkdir(parents=True, exist_ok=True)

# --- Server ---
FLASK_HOST    = os.getenv("FLASK_HOST", "127.0.0.1")
FLASK_PORT    = int(os.getenv("FLASK_PORT", "5050"))
FLASK_DEBUG   = bool(int(os.getenv("FLASK_DEBUG", "0")))
MAX_UPLOAD_MB = int(os.getenv("MAX_UPLOAD_MB", "64"))
ARCHIVE_TRY_SANDBOX_PASSWORDS = bool(int(os.getenv("ARCHIVE_TRY_SANDBOX_PASSWORDS", "0")))

# --- LLM Providers ---
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "").strip().lower()

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "").strip()
ANTHROPIC_MODEL   = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-5")

OPENAI_API_KEY  = os.getenv("OPENAI_API_KEY", "").strip()
OPENAI_MODEL    = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "").strip()

GROQ_API_KEY  = os.getenv("GROQ_API_KEY", "").strip()
GROQ_MODEL    = os.getenv("GROQ_MODEL", "llama-3.3-70b-versatile")
GROQ_BASE_URL = os.getenv("GROQ_BASE_URL", "https://api.groq.com/openai/v1")

OPENROUTER_API_KEY  = os.getenv("OPENROUTER_API_KEY", "").strip()
OPENROUTER_MODEL    = os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.2-3b-instruct:free")
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"

TOGETHER_API_KEY  = os.getenv("TOGETHER_API_KEY", "").strip()
TOGETHER_MODEL    = os.getenv("TOGETHER_MODEL", "meta-llama/Llama-3.3-70B-Instruct-Turbo-Free")
TOGETHER_BASE_URL = "https://api.together.xyz/v1"

OLLAMA_BASE_URL = os.getenv("OLLAMA_BASE_URL", "").strip()
OLLAMA_MODEL    = os.getenv("OLLAMA_MODEL", "llama3.1:8b")
LLM_TIMEOUT_SECONDS = float(os.getenv("LLM_TIMEOUT_SECONDS", "25"))
LLM_MAX_RETRIES     = int(os.getenv("LLM_MAX_RETRIES", "2"))

# --- Threat Intelligence (Opt-In, Hash-Only by Default) ---
THREAT_INTEL_ENABLED         = bool(int(os.getenv("THREAT_INTEL_ENABLED", "0")))
THREAT_INTEL_ALLOW_UPLOAD    = bool(int(os.getenv("THREAT_INTEL_ALLOW_UPLOAD", "0")))
THREAT_INTEL_ENRICH_IOCS     = bool(int(os.getenv("THREAT_INTEL_ENRICH_IOCS", "0")))
THREAT_INTEL_TTL_SECONDS     = int(os.getenv("THREAT_INTEL_TTL_SECONDS", "86400"))
THREAT_INTEL_TIMEOUT_SECONDS = float(os.getenv("THREAT_INTEL_TIMEOUT_SECONDS", "10"))
VIRUSTOTAL_API_KEY           = os.getenv("VIRUSTOTAL_API_KEY", "").strip()
VT_RATE_LIMIT_PER_MIN        = int(os.getenv("VT_RATE_LIMIT_PER_MIN", "4"))
MALWAREBAZAAR_API_KEY        = os.getenv("MALWAREBAZAAR_API_KEY", "").strip()
MB_RATE_LIMIT_PER_MIN        = int(os.getenv("MB_RATE_LIMIT_PER_MIN", "20"))


def llm_provider() -> str:
    """Return the active LLM provider or 'heuristic' if none configured."""
    if LLM_PROVIDER:
        return LLM_PROVIDER
    if ANTHROPIC_API_KEY.startswith("sk-ant"):
        return "anthropic"
    if GROQ_API_KEY.startswith("gsk_"):
        return "groq"
    if OPENROUTER_API_KEY.startswith("sk-or-"):
        return "openrouter"
    if TOGETHER_API_KEY:
        return "together"
    if OPENAI_API_KEY.startswith("sk-"):
        return "openai"
    if OLLAMA_BASE_URL:
        return "ollama"
    return "heuristic"
