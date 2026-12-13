from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any

from app.schemas import ScanResult

DB_PATH = Path(__file__).resolve().parent.parent / "kavachscan.db"

CREATE_HISTORY_SQL = """
CREATE TABLE IF NOT EXISTS scan_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    category TEXT NOT NULL,
    target TEXT NOT NULL,
    verdict TEXT NOT NULL,
    risk_score INTEGER NOT NULL,
    report_json TEXT NOT NULL
)
"""


def init_db(db_path: Path = DB_PATH) -> None:
    """Initialize local SQLite history table."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=5.0)) as conn:
        with conn:
            conn.execute(CREATE_HISTORY_SQL)


def save_scan(target: str, result: ScanResult, db_path: Path = DB_PATH) -> int:
    """Persist scan result to local SQLite history using parameterized SQL."""
    created_at = datetime.now(timezone.utc).isoformat()
    safe_target = target.strip()[:500] or "unknown"
    report_json = result.model_dump_json()

    with closing(sqlite3.connect(db_path, timeout=5.0)) as conn:
        with conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_history (created_at, category, target, verdict, risk_score, report_json)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    created_at,
                    result.category,
                    safe_target,
                    result.verdict,
                    result.risk_score,
                    report_json,
                ),
            )
            return int(cursor.lastrowid or 0)


def get_history(limit: int = 25, db_path: Path = DB_PATH) -> list[dict[str, Any]]:
    """Fetch recent scan records ordered newest first."""
    safe_limit = max(1, min(100, int(limit)))
    with closing(sqlite3.connect(db_path, timeout=5.0)) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            """
            SELECT id, created_at, category, target, verdict, risk_score, report_json
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (safe_limit,),
        ).fetchall()

    records: list[dict[str, Any]] = []
    for row in rows:
        records.append(
            {
                "id": row["id"],
                "created_at": row["created_at"],
                "category": row["category"],
                "target": row["target"],
                "verdict": row["verdict"],
                "risk_score": row["risk_score"],
                "report": json.loads(row["report_json"]),
            }
        )
    return records


def get_history_item(scan_id: int, db_path: Path = DB_PATH) -> dict[str, Any] | None:
    """Fetch a single scan history record by ID."""
    with closing(sqlite3.connect(db_path, timeout=5.0)) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(
            """
            SELECT id, created_at, category, target, verdict, risk_score, report_json
            FROM scan_history
            WHERE id = ?
            """,
            (int(scan_id),),
        ).fetchone()

    if row is None:
        return None
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "category": row["category"],
        "target": row["target"],
        "verdict": row["verdict"],
        "risk_score": row["risk_score"],
        "report": json.loads(row["report_json"]),
    }
