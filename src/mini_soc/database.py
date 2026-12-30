"""SQLite storage for alerts and file-integrity baselines.

SQLite is a good fit for a single-host mini SOC: it needs no server,
the database is one file, and the standard library ships the driver.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .alerts import Alert, Severity

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    severity TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    category TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON alerts (created_at DESC);

CREATE TABLE IF NOT EXISTS monitored_files (
    path TEXT PRIMARY KEY,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    modified_at TEXT NOT NULL,
    last_checked_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'ok'
);
"""


class AlertStore:
    """Small wrapper around the SQLite database used by the whole app."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        if str(db_path) != ":memory:":
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False lets the Flask dashboard and the watchdog
        # observer thread share one store; SQLite serialises the writes.
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    # -- alerts ---------------------------------------------------------

    def add_alert(self, alert: Alert) -> int:
        """Insert one alert and return its row id."""
        cursor = self._conn.execute(
            """
            INSERT INTO alerts
                (created_at, severity, source_ip, category, title, description, evidence)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert.created_at.astimezone(timezone.utc).isoformat(),
                alert.severity.value,
                alert.source_ip,
                alert.category,
                alert.title,
                alert.description,
                json.dumps(alert.evidence),
            ),
        )
        self._conn.commit()
        return int(cursor.lastrowid)

    def recent_alerts(self, limit: int = 50, severity: str | None = None) -> list[dict[str, Any]]:
        """Return the newest alerts first, optionally filtered by severity."""
        if severity:
            rows = self._conn.execute(
                "SELECT * FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT ?",
                (severity, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_alert(row) for row in rows]

    def severity_counts(self) -> dict[str, int]:
        """Count alerts per severity, always including every level."""
        counts: Counter[str] = Counter(
            row["severity"]
            for row in self._conn.execute("SELECT severity FROM alerts").fetchall()
        )
        return {level.value: counts.get(level.value, 0) for level in Severity}

    def total_alerts(self) -> int:
        row = self._conn.execute("SELECT COUNT(*) AS n FROM alerts").fetchone()
        return int(row["n"])

    def clear_alerts(self) -> None:
        """Delete all alerts. Used by demo mode's ``--reset`` flag."""
        self._conn.execute("DELETE FROM alerts")
        self._conn.commit()

    @staticmethod
    def _row_to_alert(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        try:
            data["evidence"] = json.loads(data["evidence"])
        except (TypeError, json.JSONDecodeError):
            data["evidence"] = {}
        return data

    # -- monitored files --------------------------------------------------

    def upsert_monitored_file(
        self,
        path: str,
        sha256: str,
        size_bytes: int,
        modified_at: str,
        status: str = "ok",
    ) -> None:
        """Insert or replace the integrity baseline for one file."""
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            """
            INSERT INTO monitored_files
                (path, sha256, size_bytes, modified_at, last_checked_at, status)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(path) DO UPDATE SET
                sha256 = excluded.sha256,
                size_bytes = excluded.size_bytes,
                modified_at = excluded.modified_at,
                last_checked_at = excluded.last_checked_at,
                status = excluded.status
            """,
            (path, sha256, size_bytes, modified_at, now, status),
        )
        self._conn.commit()

    def update_monitored_status(self, path: str, status: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            "UPDATE monitored_files SET status = ?, last_checked_at = ? WHERE path = ?",
            (status, now, path),
        )
        self._conn.commit()

    def monitored_files(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM monitored_files ORDER BY path"
        ).fetchall()
        return [dict(row) for row in rows]

    def clear_monitored_files(self) -> None:
        self._conn.execute("DELETE FROM monitored_files")
        self._conn.commit()
