"""ValkyrieTrace Flask API — upload, analyze, hunt history, IOC search, YARA/Sigma, chat, PDF."""
from __future__ import annotations

import json
import logging
import re
import time
import uuid
from pathlib import Path

from flask import Flask, jsonify, request, send_file, send_from_directory
from flask_cors import CORS
from werkzeug.utils import secure_filename

import config
import db
from analyzers import (
    anomaly_ml,
    ioc_engine,
    llm_investigator,
    mitre_engine,
    rule_generator,
    spam_detector,
    static_engine,
    threat_intel,
)
from demo_samples import DEMO_SAMPLES
from reports import pdf_report
from utils.file_utils import extract_strings


logger = logging.getLogger("valkyrie.api")
_VALID_AID_RE = re.compile(r"^[A-Za-z0-9_-]{6,64}$")


def _valid_aid(aid: str) -> bool:
    return bool(_VALID_AID_RE.match(aid or ""))


def _strip_internal_fields(static_data: dict) -> None:
    arch = static_data.get("archive")
    if isinstance(arch, dict):
        for child in arch.get("children") or []:
            if isinstance(child, dict):
                child.pop("_static", None)


def _run_pipeline(save_path: Path, analysis_id: str, display_name: str | None = None) -> dict:
    t0 = time.time()
    static_data = static_engine.analyze(save_path)
    if display_name:
        static_data["filename"] = display_name
    extra_strings = static_data.pop("extra_ioc_strings", []) or []
    ioc_detail = ioc_engine.extract_detailed(
        extract_strings(save_path) + extra_strings,
        default_source="extracted_strings",
    )
    iocs = ioc_detail["iocs"]
    ioc_records = ioc_detail["records"]
    static_data["ioc_count"] = sum(len(v) for v in iocs.values())

    ml_data = anomaly_ml.predict(static_data)
    _strip_internal_fields(static_data)
    spam_data = spam_detector.analyze(save_path, static_data, iocs)
    ti_data = threat_intel.enrich(
        static_data.get("hashes") or {},
        iocs=iocs,
        ioc_records=ioc_records,
    )
    ai_data = llm_investigator.investigate(
        static_data, ml_data, iocs, spam=spam_data, threat_intel=ti_data
    )

    mitre_static = mitre_engine.map_static(static_data)
    mitre = mitre_engine.merge(mitre_static, ai_data.get("mitre", []))

    rules = {
        "yara": rule_generator.generate_yara(static_data, iocs, ai_data),
        "sigma": rule_generator.generate_sigma(static_data, iocs, mitre, ai_data),
    }

    elapsed = round(time.time() - t0, 3)
    payload = {
        "analysis_id": analysis_id,
        "elapsed_seconds": elapsed,
        "static": static_data,
        "ml": ml_data,
        "spam": spam_data,
        "threat_intel": ti_data,
        "iocs": iocs,
        "ioc_records": ioc_records,
        "ai": ai_data,
        "mitre": mitre,
        "rules": rules,
        "report_url": f"/api/report/{analysis_id}",
    }

    db.save_payload(payload)
    (Path(config.ANALYSIS_CACHE) / f"{analysis_id}.json").write_text(
        json.dumps(payload, indent=2, default=str), encoding="utf-8"
    )
    pdf_path = pdf_report.generate(payload)
    payload["report_path"] = str(pdf_path)
    return payload


def create_app() -> Flask:
    app = Flask(
        __name__,
        static_folder=str(config.FRONTEND_DIR),
        static_url_path="",
    )
    CORS(app)
    app.config["MAX_CONTENT_LENGTH"] = config.MAX_UPLOAD_MB * 1024 * 1024

    db.init_db()
    if not Path(config.MODEL_PATH).exists():
        from ml_models import train_model
        train_model.main()

    # ----- Frontend pages -----
    @app.get("/")
    def index():
        return send_from_directory(str(config.FRONTEND_DIR), "index.html")

    @app.get("/analysis.html")
    def analysis_page():
        return send_from_directory(str(config.FRONTEND_DIR), "analysis.html")

    @app.get("/history.html")
    def history_page():
        return send_from_directory(str(config.FRONTEND_DIR), "history.html")

    # ----- API -----
    @app.get("/api/health")
    def health():
        return jsonify({
            "status": "ok",
            "app": "ValkyrieTrace",
            "version": "1.0.0",
            "provider": config.llm_provider(),
            "model_loaded": config.MODEL_PATH.exists(),
            "max_upload_mb": config.MAX_UPLOAD_MB,
            "db": {**db.db_info(), "stats": db.stats()},
        })

    @app.get("/api/demos")
    def list_demos():
        return jsonify({
            "demos": [
                {"id": k, "filename": v["filename"], "description": v["description"]}
                for k, v in DEMO_SAMPLES.items()
            ]
        })

    @app.post("/api/analyze-demo/<demo_id>")
    def analyze_demo(demo_id: str):
        demo = DEMO_SAMPLES.get(demo_id)
        if not demo:
            return jsonify({"error": "Unknown demo sample"}), 404
        aid = uuid.uuid4().hex[:12]
        save_path = Path(config.UPLOAD_DIR) / f"{aid}_{demo['filename']}"
        save_path.write_bytes(demo["content"])
        try:
            return jsonify(_run_pipeline(save_path, aid, demo["filename"]))
        except Exception as exc:
            logger.exception("Demo analysis failed for %s", aid)
            return jsonify({"error": f"Analysis failed ({type(exc).__name__})", "analysis_id": aid}), 500
        finally:
            if not config.KEEP_UPLOADS:
                save_path.unlink(missing_ok=True)

    @app.post("/api/analyze")
    def analyze():
        if "file" not in request.files:
            return jsonify({"error": "No 'file' field in multipart payload"}), 400
        f = request.files["file"]
        if not f or not f.filename:
            return jsonify({"error": "Empty filename"}), 400

        aid = uuid.uuid4().hex[:12]
        safe_name = secure_filename(f.filename) or f"sample_{aid}"
        save_path = Path(config.UPLOAD_DIR) / f"{aid}_{safe_name}"
        f.save(save_path)
        try:
            return jsonify(_run_pipeline(save_path, aid, safe_name))
        except Exception as exc:
            logger.exception("File analysis failed for %s", aid)
            return jsonify({"error": f"Analysis failed ({type(exc).__name__})", "analysis_id": aid}), 500
        finally:
            if not config.KEEP_UPLOADS:
                save_path.unlink(missing_ok=True)

    @app.get("/api/analysis/<aid>")
    def get_analysis(aid: str):
        if not _valid_aid(aid):
            return jsonify({"error": "Invalid analysis ID"}), 400
        data = db.get_analysis(aid)
        if data:
            return jsonify(data)
        p = Path(config.ANALYSIS_CACHE) / f"{aid}.json"
        if p.exists():
            return send_file(p, mimetype="application/json")
        return jsonify({"error": "Analysis not found"}), 404

    @app.delete("/api/analysis/<aid>")
    def remove_analysis(aid: str):
        if not _valid_aid(aid):
            return jsonify({"error": "Invalid analysis ID"}), 400
        ok = db.delete_analysis(aid)
        (Path(config.ANALYSIS_CACHE) / f"{aid}.json").unlink(missing_ok=True)
        (Path(config.REPORT_DIR) / f"{aid}.pdf").unlink(missing_ok=True)
        for up in Path(config.UPLOAD_DIR).glob(f"{aid}_*"):
            up.unlink(missing_ok=True)
        return jsonify({"deleted": ok})

    @app.get("/api/report/<aid>")
    def get_report(aid: str):
        if not _valid_aid(aid):
            return jsonify({"error": "Invalid analysis ID"}), 400
        p = Path(config.REPORT_DIR) / f"{aid}.pdf"
        if not p.exists():
            return jsonify({"error": "PDF report not found"}), 404
        return send_file(
            p,
            mimetype="application/pdf",
            as_attachment=False,
            download_name=f"ValkyrieTrace_Report_{aid}.pdf",
        )

    @app.get("/api/history")
    def history():
        verdict = (request.args.get("verdict") or "").strip() or None
        query = (request.args.get("q") or "").strip() or None
        try:
            limit = max(1, min(int(request.args.get("limit", "50")), 500))
        except ValueError:
            return jsonify({"error": "Invalid 'limit' parameter"}), 400
        items = db.list_history(limit=limit, verdict=verdict, query=query)
        return jsonify({
            "items": items,
            "count": len(items),
            "stats": db.stats(),
            "db": db.db_info(),
        })

    @app.get("/api/iocs")
    def iocs_search():
        kind = (request.args.get("kind") or "").strip() or None
        q = (request.args.get("q") or "").strip() or None
        return jsonify({"items": db.search_iocs(kind=kind, query=q)})

    @app.get("/api/chat/<aid>")
    def get_chat(aid: str):
        if not _valid_aid(aid):
            return jsonify({"error": "Invalid analysis ID"}), 400
        if not db.get_analysis(aid):
            return jsonify({"error": "Analysis not found"}), 404
        return jsonify({"analysis_id": aid, "messages": db.list_chat(aid)})

    @app.post("/api/chat/<aid>")
    def post_chat(aid: str):
        if not _valid_aid(aid):
            return jsonify({"error": "Invalid analysis ID"}), 400
        dossier = db.get_analysis(aid)
        if not dossier:
            return jsonify({"error": "Analysis not found"}), 404
        body = request.get_json(silent=True) or {}
        user_msg = (body.get("message") or "").strip()
        if not user_msg:
            return jsonify({"error": "Empty message"}), 400
        if len(user_msg) > 4000:
            return jsonify({"error": "Message too long"}), 400

        history_msgs = [{"role": m["role"], "content": m["content"]} for m in db.list_chat(aid)]
        history_msgs.append({"role": "user", "content": user_msg})
        db.add_chat(aid, "user", user_msg)

        result = llm_investigator.chat(dossier, history_msgs)
        db.add_chat(aid, "assistant", result.get("response", ""), result.get("provider"))
        return jsonify({
            "analysis_id": aid,
            "response": result.get("response", ""),
            "provider": result.get("provider"),
        })

    @app.delete("/api/chat/<aid>")
    def clear_chat(aid: str):
        if not _valid_aid(aid):
            return jsonify({"error": "Invalid analysis ID"}), 400
        return jsonify({"ok": True, "deleted": db.clear_chat(aid)})

    @app.errorhandler(413)
    def too_large(_):
        return jsonify({"error": f"File exceeds {config.MAX_UPLOAD_MB} MB limit"}), 413

    return app


if __name__ == "__main__":
    create_app().run(host=config.FLASK_HOST, port=config.FLASK_PORT, debug=config.FLASK_DEBUG)
