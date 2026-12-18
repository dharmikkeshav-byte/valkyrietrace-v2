"""Thread-safe SQLite persistence layer for ValkyrieTrace (zero native DLL deps)."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import config

SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS analyses (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id       TEXT UNIQUE NOT NULL,
    filename          TEXT NOT NULL,
    filetype          TEXT,
    size_bytes        INTEGER DEFAULT 0,
    md5               TEXT,
    sha1              TEXT,
    sha256            TEXT,
    verdict           TEXT,
    severity          TEXT,
    confidence        REAL DEFAULT 0.0,
    static_risk_score INTEGER DEFAULT 0,
    ml_probability    REAL,
    malware_family    TEXT,
    ai_provider       TEXT,
    elapsed_seconds   REAL DEFAULT 0.0,
    ioc_total         INTEGER DEFAULT 0,
    mitre_count       INTEGER DEFAULT 0,
    created_at        TEXT NOT NULL,
    payload_json      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_analyses_verdict_created
    ON analyses (verdict, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_analyses_sha256
    ON analyses (sha256);

CREATE TABLE IF NOT EXISTS iocs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    value       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_iocs_kind_value ON iocs (kind, value);
CREATE INDEX IF NOT EXISTS ix_iocs_aid ON iocs (analysis_id);

CREATE TABLE IF NOT EXISTS mitre_hits (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id  TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE CASCADE,
    technique_id TEXT NOT NULL,
    name         TEXT,
    tactic       TEXT,
    evidence     TEXT
);

CREATE INDEX IF NOT EXISTS ix_mitre_aid ON mitre_hits (analysis_id);

CREATE TABLE IF NOT EXISTS chat_messages (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    analysis_id TEXT NOT NULL REFERENCES analyses(analysis_id) ON DELETE CASCADE,
    role        TEXT NOT NULL,
    content     TEXT NOT NULL,
    provider    TEXT,
    created_at  TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_chat_aid ON chat_messages (analysis_id, created_at ASC);

CREATE TABLE IF NOT EXISTS threat_intel_cache (
    cache_key     TEXT PRIMARY KEY,
    provider      TEXT NOT NULL,
    ioc_type      TEXT NOT NULL,
    ioc_value     TEXT NOT NULL,
    status        TEXT NOT NULL,
    response_json TEXT NOT NULL,
    fetched_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_ti_expires ON threat_intel_cache (expires_at);

CREATE TABLE IF NOT EXISTS analysis_jobs (
    job_id       TEXT PRIMARY KEY,
    analysis_id  TEXT NOT NULL,
    filename     TEXT,
    status       TEXT NOT NULL,
    stage        TEXT NOT NULL,
    progress_pct INTEGER DEFAULT 0,
    error        TEXT DEFAULT '',
    created_at   TEXT NOT NULL,
    updated_at   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_jobs_status ON analysis_jobs (status, updated_at DESC);
"""


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(str(config.DB_PATH), timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


@contextmanager
def db_session():
    conn = _connect()
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with db_session() as conn:
        conn.executescript(SCHEMA_SQL)


def db_info() -> Dict[str, Any]:
    return {
        "dialect": "sqlite",
        "path": config.DB_PATH.name,
        "connected": config.DB_PATH.exists(),
    }


def _utc_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def save_payload(payload: Dict[str, Any]) -> None:
    static = payload["static"]
    ml = payload.get("ml") or {}
    ai = payload.get("ai") or {}
    iocs = payload.get("iocs") or {}
    mitre = payload.get("mitre") or []
    hashes = static.get("hashes") or {}

    ioc_total = sum(len(v or []) for v in iocs.values())
    mitre_count = len(mitre)
    aid = payload["analysis_id"]
    now = _utc_iso()

    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO analyses (
                analysis_id, filename, filetype, size_bytes,
                md5, sha1, sha256, verdict, severity, confidence,
                static_risk_score, ml_probability, malware_family,
                ai_provider, elapsed_seconds, ioc_total, mitre_count,
                created_at, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(analysis_id) DO UPDATE SET
                filename = excluded.filename,
                filetype = excluded.filetype,
                size_bytes = excluded.size_bytes,
                md5 = excluded.md5,
                sha1 = excluded.sha1,
                sha256 = excluded.sha256,
                verdict = excluded.verdict,
                severity = excluded.severity,
                confidence = excluded.confidence,
                static_risk_score = excluded.static_risk_score,
                ml_probability = excluded.ml_probability,
                malware_family = excluded.malware_family,
                ai_provider = excluded.ai_provider,
                elapsed_seconds = excluded.elapsed_seconds,
                ioc_total = excluded.ioc_total,
                mitre_count = excluded.mitre_count,
                payload_json = excluded.payload_json
            """,
            (
                aid,
                static.get("filename", "sample"),
                static.get("filetype", "unknown"),
                int(static.get("size_bytes", 0)),
                hashes.get("md5"),
                hashes.get("sha1"),
                hashes.get("sha256"),
                ai.get("verdict") or "unknown",
                ai.get("severity") or "unknown",
                float(ai.get("confidence", 0.0) or 0.0),
                int(static.get("static_risk_score", 0) or 0),
                float(ml["malicious_probability"])
                if ml.get("malicious_probability") is not None
                else None,
                (ai.get("malware_family") or "")[:128],
                (ai.get("_provider") or "")[:64],
                float(payload.get("elapsed_seconds", 0.0) or 0.0),
                ioc_total,
                mitre_count,
                now,
                json.dumps(payload, default=str),
            ),
        )
        conn.execute("DELETE FROM iocs WHERE analysis_id = ?", (aid,))
        for kind, items in iocs.items():
            for val in (items or []):
                conn.execute(
                    "INSERT INTO iocs (analysis_id, kind, value) VALUES (?, ?, ?)",
                    (aid, kind, str(val)[:1024]),
                )

        conn.execute("DELETE FROM mitre_hits WHERE analysis_id = ?", (aid,))
        for m in mitre:
            conn.execute(
                """
                INSERT INTO mitre_hits (analysis_id, technique_id, name, tactic, evidence)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    (m.get("id") or "")[:32],
                    (m.get("name") or "")[:256],
                    (m.get("tactic") or "")[:128],
                    m.get("evidence") or "",
                ),
            )


def get_analysis(aid: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute(
            "SELECT payload_json FROM analyses WHERE analysis_id = ?", (aid,)
        ).fetchone()
        if not row:
            return None
        return json.loads(row["payload_json"])


def delete_analysis(aid: str) -> bool:
    with db_session() as conn:
        cur = conn.execute("DELETE FROM analyses WHERE analysis_id = ?", (aid,))
        return cur.rowcount > 0


def list_history(
    limit: int = 50, verdict: Optional[str] = None, query: Optional[str] = None
) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if verdict:
        clauses.append("verdict = ?")
        params.append(verdict)
    if query:
        clauses.append("(filename LIKE ? OR sha256 LIKE ? OR malware_family LIKE ?)")
        like = f"%{query}%"
        params.extend([like, like, like])

    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT analysis_id, filename, filetype, size_bytes, sha256,
               verdict, severity, confidence, static_risk_score, ml_probability,
               malware_family, ai_provider, elapsed_seconds, ioc_total,
               mitre_count, created_at
        FROM analyses
        {where}
        ORDER BY created_at DESC
        LIMIT ?
    """
    params.append(limit)
    with db_session() as conn:
        rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


def stats() -> Dict[str, int]:
    out: Dict[str, int] = {
        "total": 0, "malicious": 0, "suspicious": 0, "phishing": 0, "spam": 0,
        "inconclusive": 0, "clean": 0, "informational": 0, "benign": 0, "unknown": 0,
    }
    with db_session() as conn:
        rows = conn.execute(
            "SELECT verdict, COUNT(*) AS cnt FROM analyses GROUP BY verdict"
        ).fetchall()
        for r in rows:
            key = r["verdict"] or "unknown"
            out[key] = out.get(key, 0) + int(r["cnt"])
            out["total"] += int(r["cnt"])
    return out


def search_iocs(kind: Optional[str] = None, query: Optional[str] = None, limit: int = 200) -> List[Dict[str, Any]]:
    clauses: List[str] = []
    params: List[Any] = []
    if kind:
        clauses.append("i.kind = ?")
        params.append(kind)
    if query:
        clauses.append("i.value LIKE ?")
        params.append(f"%{query}%")
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    sql = f"""
        SELECT i.kind, i.value, i.analysis_id, a.filename, a.verdict, a.created_at
        FROM iocs i
        JOIN analyses a ON a.analysis_id = i.analysis_id
        {where}
        ORDER BY a.created_at DESC
        LIMIT ?
    """
    params.append(limit)
    with db_session() as conn:
        return [dict(r) for r in conn.execute(sql, params).fetchall()]


def list_chat(aid: str) -> List[Dict[str, Any]]:
    with db_session() as conn:
        rows = conn.execute(
            """
            SELECT role, content, provider, created_at
            FROM chat_messages
            WHERE analysis_id = ?
            ORDER BY id ASC
            """,
            (aid,),
        ).fetchall()
        return [dict(r) for r in rows]


def add_chat(aid: str, role: str, content: str, provider: Optional[str] = None) -> None:
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO chat_messages (analysis_id, role, content, provider, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (aid, role, content, (provider or "")[:64], _utc_iso()),
        )


def clear_chat(aid: str) -> int:
    with db_session() as conn:
        cur = conn.execute("DELETE FROM chat_messages WHERE analysis_id = ?", (aid,))
        return int(cur.rowcount or 0)


def get_ti_cache(cache_key: str, now_ts: int) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT status, response_json, fetched_at, expires_at
            FROM threat_intel_cache
            WHERE cache_key = ? AND expires_at > ?
            """,
            (cache_key, int(now_ts)),
        ).fetchone()
        if not row:
            return None
        data = json.loads(row["response_json"])
        data["cached"] = True
        data["fetched_at"] = int(row["fetched_at"])
        return data


def set_ti_cache(
    cache_key: str,
    provider: str,
    ioc_type: str,
    ioc_value: str,
    status: str,
    payload: Dict[str, Any],
    fetched_at: int,
    expires_at: int,
) -> None:
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO threat_intel_cache (
                cache_key, provider, ioc_type, ioc_value, status,
                response_json, fetched_at, expires_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(cache_key) DO UPDATE SET
                status = excluded.status,
                response_json = excluded.response_json,
                fetched_at = excluded.fetched_at,
                expires_at = excluded.expires_at
            """,
            (
                cache_key,
                provider[:32],
                ioc_type[:32],
                ioc_value[:512],
                status[:32],
                json.dumps(payload, default=str),
                int(fetched_at),
                int(expires_at),
            ),
        )


def create_job(job_id: str, analysis_id: str, filename: str = "") -> None:
    now = _utc_iso()
    with db_session() as conn:
        conn.execute(
            """
            INSERT INTO analysis_jobs (
                job_id, analysis_id, filename, status, stage, progress_pct, error, created_at, updated_at
            ) VALUES (?, ?, ?, 'queued', 'queued', 0, '', ?, ?)
            """,
            (job_id, analysis_id, (filename or "")[:256], now, now),
        )


def update_job(
    job_id: str,
    *,
    status: Optional[str] = None,
    stage: Optional[str] = None,
    progress_pct: Optional[int] = None,
    error: Optional[str] = None,
) -> None:
    fields: List[str] = ["updated_at = ?"]
    params: List[Any] = [_utc_iso()]
    if status is not None:
        fields.append("status = ?")
        params.append(status[:32])
    if stage is not None:
        fields.append("stage = ?")
        params.append(stage[:64])
    if progress_pct is not None:
        fields.append("progress_pct = ?")
        params.append(max(0, min(100, int(progress_pct))))
    if error is not None:
        fields.append("error = ?")
        params.append(error[:512])
    params.append(job_id)
    with db_session() as conn:
        conn.execute(f"UPDATE analysis_jobs SET {', '.join(fields)} WHERE job_id = ?", params)


def get_job(job_id: str) -> Optional[Dict[str, Any]]:
    with db_session() as conn:
        row = conn.execute(
            """
            SELECT job_id, analysis_id, filename, status, stage, progress_pct, error, created_at, updated_at
            FROM analysis_jobs
            WHERE job_id = ?
            """,
            (job_id,),
        ).fetchone()
        return dict(row) if row else None
