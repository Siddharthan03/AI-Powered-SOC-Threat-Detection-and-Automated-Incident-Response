import json
import os
import sqlite3
from pathlib import Path

from aegissoc.models import Alert


def _db_path() -> Path:
    return Path(os.getenv("AEGIS_DB_PATH", "data/aegissoc.db"))


def connect() -> sqlite3.Connection:
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id TEXT PRIMARY KEY,
            timestamp TEXT NOT NULL,
            source TEXT NOT NULL,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            level INTEGER NOT NULL,
            attack_techniques TEXT NOT NULL,
            host TEXT,
            user TEXT,
            src_ip TEXT,
            raw TEXT NOT NULL
        )
        """
    )
    return conn


def save_alert(alert: Alert) -> bool:
    """Store an alert. Returns False if an alert with this id already exists."""
    conn = connect()
    try:
        with conn:
            cur = conn.execute(
                "INSERT OR IGNORE INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    alert.id,
                    alert.timestamp.isoformat(),
                    alert.source,
                    alert.rule_id,
                    alert.rule_name,
                    alert.level,
                    json.dumps(alert.attack_techniques),
                    alert.host,
                    alert.user,
                    alert.src_ip,
                    json.dumps(alert.raw, default=str),
                ),
            )
        return cur.rowcount == 1
    finally:
        conn.close()


def _row_to_alert(row: sqlite3.Row) -> Alert:
    return Alert(
        id=row["id"],
        timestamp=row["timestamp"],
        source=row["source"],
        rule_id=row["rule_id"],
        rule_name=row["rule_name"],
        level=row["level"],
        attack_techniques=json.loads(row["attack_techniques"]),
        host=row["host"],
        user=row["user"],
        src_ip=row["src_ip"],
        raw=json.loads(row["raw"]),
    )


def get_alert(alert_id: str) -> Alert | None:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    finally:
        conn.close()
    return _row_to_alert(row) if row else None


def list_alerts(limit: int = 100) -> list[Alert]:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
        ).fetchall()
    finally:
        conn.close()
    return [_row_to_alert(r) for r in rows]