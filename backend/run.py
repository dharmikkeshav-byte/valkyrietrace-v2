"""Bootstrapper for ValkyrieTrace: trains PureIsolationForest if missing, then launches Flask."""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import config  # noqa: E402
from app import create_app  # noqa: E402


def main() -> None:
    if not Path(config.MODEL_PATH).exists():
        print("[bootstrap] Training PureIsolationForest model …")
        from ml_models import train_model
        train_model.main()

    app = create_app()
    print(f"[ready] ValkyrieTrace listening on http://{config.FLASK_HOST}:{config.FLASK_PORT}")
    print(f"[ready] LLM provider: {config.llm_provider()}")
    app.run(
        host=config.FLASK_HOST,
        port=config.FLASK_PORT,
        debug=config.FLASK_DEBUG,
        use_reloader=False,
    )


if __name__ == "__main__":
    main()
