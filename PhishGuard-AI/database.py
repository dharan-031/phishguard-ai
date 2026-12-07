"""
PhishGuard AI - SQLite Scan History Module
------------------------------------------
Stores, retrieves, summarizes, and clears URL scan records using SQLite
with parameterized queries.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_DB_PATH = BASE_DIR / "data" / "scan_history.db"


def _resolve_db_path(db_path: Path | None) -> Path:
    return DEFAULT_DB_PATH if db_path is None else db_path


def _connect(db_path: Path | None = None) -> sqlite3.Connection:
    resolved = _resolve_db_path(db_path)
    resolved.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(resolved))
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Path | None = None) -> None:
    """Create the scans table if it does not exist yet."""
    with _connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scanned_at TEXT NOT NULL,
                url TEXT NOT NULL,
                defanged_url TEXT NOT NULL,
                detection_method TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                ml_score INTEGER,
                ml_level TEXT,
                ml_method TEXT,
                reasons_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_scan(
    *,
    url: str,
    defanged_url: str,
    detection_method: str,
    risk_score: int,
    risk_level: str,
    reasons: list[dict[str, Any]],
    ml_score: int | None = None,
    ml_level: str | None = None,
    ml_method: str | None = None,
    scanned_at: str | None = None,
    db_path: Path | None = None,
) -> int:
    """Insert a completed scan into SQLite and return its row ID."""
    init_db(db_path)
    timestamp = scanned_at or datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    reasons_payload = json.dumps(reasons, ensure_ascii=False)

    with _connect(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scans (
                scanned_at, url, defanged_url, detection_method,
                risk_score, risk_level, ml_score, ml_level, ml_method, reasons_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp,
                url,
                defanged_url,
                detection_method,
                int(risk_score),
                risk_level,
                int(ml_score) if ml_score is not None else None,
                ml_level,
                ml_method,
                reasons_payload,
            ),
        )
        conn.commit()
        return int(cursor.lastrowid)


def get_scan_history(
    limit: int = 100,
    db_path: Path | None = None,
) -> pd.DataFrame:
    """Return recent scan history ordered newest-first as a Pandas DataFrame."""
    init_db(db_path)
    with _connect(db_path) as conn:
        rows = conn.execute(
            """
            SELECT id, scanned_at, url, defanged_url, detection_method,
                   risk_score, risk_level, ml_score, ml_level, ml_method, reasons_json
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),),
        ).fetchall()

    if not rows:
        return pd.DataFrame(
            columns=[
                "id",
                "scanned_at",
                "url",
                "defanged_url",
                "detection_method",
                "risk_score",
                "risk_level",
                "ml_score",
                "ml_level",
                "ml_method",
                "reasons",
                "reason_count",
            ]
        )

    records: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            parsed_reasons = json.loads(item.pop("reasons_json"))
        except json.JSONDecodeError:
            parsed_reasons = []
        item["reasons"] = parsed_reasons
        item["reason_count"] = len(parsed_reasons)
        records.append(item)

    return pd.DataFrame(records)


def get_scan_by_id(scan_id: int, db_path: Path | None = None) -> dict[str, Any] | None:
    """Fetch a single scan record by ID."""
    init_db(db_path)
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scans WHERE id = ?",
            (int(scan_id),),
        ).fetchone()
    if row is None:
        return None
    item = dict(row)
    try:
        item["reasons"] = json.loads(item.pop("reasons_json"))
    except json.JSONDecodeError:
        item["reasons"] = []
    return item


def get_scan_stats(db_path: Path | None = None) -> dict[str, Any]:
    """Compute summary metrics across all saved scans."""
    init_db(db_path)
    with _connect(db_path) as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(AVG(risk_score), 0) AS avg_score,
                SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END) AS high_count,
                SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END) AS medium_count,
                SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END) AS low_count
            FROM scans
            """
        ).fetchone()

    return {
        "total_scans": int(summary["total_scans"] or 0),
        "avg_score": round(float(summary["avg_score"] or 0.0), 1),
        "high_count": int(summary["high_count"] or 0),
        "medium_count": int(summary["medium_count"] or 0),
        "low_count": int(summary["low_count"] or 0),
    }


def clear_scan_history(db_path: Path | None = None) -> int:
    """Delete all saved scan records and return how many rows were removed."""
    init_db(db_path)
    with _connect(db_path) as conn:
        cursor = conn.execute("DELETE FROM scans")
        conn.commit()
        return int(cursor.rowcount)
