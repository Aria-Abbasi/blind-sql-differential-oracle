"""SQLite persistence for scans, raw samples and finished reports.

The control plane is a single process, but scan execution happens in background tasks while
HTTP handlers read the same file. Every call opens a short lived connection with WAL enabled
and a busy timeout, so a reader never blocks a writer for long.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Sequence
from contextlib import closing
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from oracle.errors import NotFound, StoreError

SCHEMA_VERSION = 1

STATUS_QUEUED = "queued"
STATUS_RUNNING = "running"
STATUS_COMPLETED = "completed"
STATUS_FAILED = "failed"

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scans (
        id TEXT PRIMARY KEY,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        status TEXT NOT NULL,
        target_url TEXT NOT NULL,
        mode TEXT NOT NULL,
        request_json TEXT NOT NULL,
        report_json TEXT,
        error TEXT,
        progress_done INTEGER NOT NULL DEFAULT 0,
        progress_total INTEGER NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS scan_samples (
        scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
        probe_id TEXT NOT NULL,
        arm TEXT NOT NULL,
        sample_index INTEGER NOT NULL,
        value_ms REAL NOT NULL,
        PRIMARY KEY (scan_id, probe_id, arm, sample_index)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_scans_created ON scans(created_at DESC)",
    "CREATE INDEX IF NOT EXISTS idx_scans_status ON scans(status)",
    "CREATE INDEX IF NOT EXISTS idx_samples_probe ON scan_samples(scan_id, probe_id)",
)

MAX_LIMIT = 100


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


class ScanStore:
    """Durable store for scan state, samples and reports."""

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)
        if str(path) == ":memory:":
            raise StoreError("in-memory databases are not supported; pass a file path")
        self._lock = threading.RLock()
        self._closed = False
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._initialise()

    @property
    def path(self) -> Path:
        return self._path

    def _connect(self) -> sqlite3.Connection:
        if self._closed:
            raise StoreError("the scan store is closed")
        try:
            connection = sqlite3.connect(self._path, timeout=10.0)
        except sqlite3.Error as exc:
            raise StoreError(f"cannot open the scan database: {exc}") from exc
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialise(self) -> None:
        with self._lock, closing(self._connect()) as connection:
            connection.execute("PRAGMA journal_mode = WAL")
            for statement in _SCHEMA:
                connection.execute(statement)
            connection.execute(
                "INSERT OR IGNORE INTO schema_migrations(version, applied_at) VALUES (?, ?)",
                (SCHEMA_VERSION, utc_now()),
            )
            connection.commit()

    def close(self) -> None:
        """Mark the store closed; connections are per operation so nothing is held open."""
        with self._lock:
            self._closed = True

    def _write(self, sql: str, params: Sequence[Any]) -> int:
        with self._lock, closing(self._connect()) as connection:
            try:
                cursor = connection.execute(sql, tuple(params))
                connection.commit()
                return cursor.rowcount
            except sqlite3.Error as exc:
                raise StoreError(f"database write failed: {exc}") from exc

    def _read(self, sql: str, params: Sequence[Any] = ()) -> list[sqlite3.Row]:
        with self._lock, closing(self._connect()) as connection:
            try:
                return list(connection.execute(sql, tuple(params)))
            except sqlite3.Error as exc:
                raise StoreError(f"database read failed: {exc}") from exc

    def create_scan(
        self,
        scan_id: str,
        target_url: str,
        request: dict[str, Any],
        *,
        mode: str,
        total_payloads: int,
    ) -> dict[str, Any]:
        """Insert a scan in the queued state."""
        if not scan_id:
            raise StoreError("scan_id must not be empty")
        now = utc_now()
        self._write(
            """
            INSERT INTO scans (id, created_at, updated_at, status, target_url, mode,
                               request_json, progress_done, progress_total)
            VALUES (?, ?, ?, ?, ?, ?, ?, 0, ?)
            """,
            (
                scan_id,
                now,
                now,
                STATUS_QUEUED,
                target_url,
                mode,
                json.dumps(request, sort_keys=True),
                int(total_payloads),
            ),
        )
        return self.get_scan(scan_id)

    def mark_running(self, scan_id: str, total_payloads: int | None = None) -> None:
        if total_payloads is None:
            self._write(
                "UPDATE scans SET status = ?, updated_at = ? WHERE id = ?",
                (STATUS_RUNNING, utc_now(), scan_id),
            )
        else:
            self._write(
                "UPDATE scans SET status = ?, updated_at = ?, progress_total = ? WHERE id = ?",
                (STATUS_RUNNING, utc_now(), int(total_payloads), scan_id),
            )

    def set_progress(self, scan_id: str, done: int, total: int) -> None:
        self._write(
            "UPDATE scans SET progress_done = ?, progress_total = ?, updated_at = ? WHERE id = ?",
            (int(done), int(total), utc_now(), scan_id),
        )

    def mark_completed(self, scan_id: str, report_json: str) -> None:
        rows = self._write(
            """
            UPDATE scans SET status = ?, updated_at = ?, report_json = ?, error = NULL,
                             progress_done = progress_total
            WHERE id = ?
            """,
            (STATUS_COMPLETED, utc_now(), report_json, scan_id),
        )
        if rows == 0:
            raise NotFound(f"scan {scan_id} disappeared while it was completing")

    def mark_failed(self, scan_id: str, message: str) -> None:
        self._write(
            "UPDATE scans SET status = ?, updated_at = ?, error = ? WHERE id = ?",
            (STATUS_FAILED, utc_now(), message[:2000], scan_id),
        )

    def add_samples(
        self,
        scan_id: str,
        probe_id: str,
        baseline: Sequence[float],
        probe_samples: Sequence[float],
    ) -> None:
        """Persist the raw timings for both arms of one payload."""
        rows: list[tuple[str, str, str, int, float]] = []
        for index, value in enumerate(baseline):
            rows.append((scan_id, probe_id, "baseline", index, float(value)))
        for index, value in enumerate(probe_samples):
            rows.append((scan_id, probe_id, "probe", index, float(value)))
        if not rows:
            return
        with self._lock, closing(self._connect()) as connection:
            try:
                connection.executemany(
                    """
                    INSERT OR REPLACE INTO scan_samples
                        (scan_id, probe_id, arm, sample_index, value_ms)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    rows,
                )
                connection.commit()
            except sqlite3.Error as exc:
                raise StoreError(f"database write failed: {exc}") from exc

    def get_scan(self, scan_id: str) -> dict[str, Any]:
        rows = self._read("SELECT * FROM scans WHERE id = ?", (scan_id,))
        if not rows:
            raise NotFound(f"scan {scan_id} does not exist")
        return _scan_row(rows[0])

    def find_scan(self, scan_id: str) -> dict[str, Any] | None:
        rows = self._read("SELECT * FROM scans WHERE id = ?", (scan_id,))
        return _scan_row(rows[0]) if rows else None

    def get_report(self, scan_id: str) -> dict[str, Any]:
        rows = self._read("SELECT report_json, status FROM scans WHERE id = ?", (scan_id,))
        if not rows:
            raise NotFound(f"scan {scan_id} does not exist")
        if rows[0]["report_json"] is None:
            raise NotFound(f"scan {scan_id} has no finished report yet")
        try:
            return json.loads(rows[0]["report_json"])
        except json.JSONDecodeError as exc:
            raise StoreError(f"stored report for scan {scan_id} is corrupt") from exc

    def get_samples(self, scan_id: str) -> dict[str, dict[str, list[float]]]:
        """Return raw timings grouped by payload and arm."""
        rows = self._read(
            """
            SELECT probe_id, arm, sample_index, value_ms FROM scan_samples
            WHERE scan_id = ? ORDER BY probe_id, arm, sample_index
            """,
            (scan_id,),
        )
        grouped: dict[str, dict[str, list[float]]] = {}
        for row in rows:
            bucket = grouped.setdefault(row["probe_id"], {"baseline": [], "probe": []})
            bucket[row["arm"]].append(float(row["value_ms"]))
        return grouped

    def list_scans(self, *, limit: int = 20, offset: int = 0) -> tuple[list[dict[str, Any]], int]:
        if not 1 <= limit <= MAX_LIMIT:
            raise StoreError(f"limit must be between 1 and {MAX_LIMIT}")
        if offset < 0:
            raise StoreError("offset must be non negative")
        total_rows = self._read("SELECT COUNT(*) AS total FROM scans")
        total = int(total_rows[0]["total"])
        rows = self._read(
            "SELECT * FROM scans ORDER BY created_at DESC, id DESC LIMIT ? OFFSET ?",
            (int(limit), int(offset)),
        )
        return [_scan_row(row) for row in rows], total

    def delete_scan(self, scan_id: str) -> bool:
        rows = self._write("DELETE FROM scans WHERE id = ?", (scan_id,))
        return rows > 0

    def purge_finished(self, keep: int = 50) -> int:
        """Delete finished scans older than the newest keep entries."""
        if keep < 0:
            raise StoreError("keep must be non negative")
        rows = self._read(
            "SELECT id FROM scans ORDER BY created_at DESC LIMIT -1 OFFSET ?", (int(keep),)
        )
        removed = 0
        for row in rows:
            removed += self._write("DELETE FROM scans WHERE id = ?", (row["id"],))
        return removed


def _scan_row(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
        "status": row["status"],
        "target_url": row["target_url"],
        "mode": row["mode"],
        "request": json.loads(row["request_json"]),
        "error": row["error"],
        "progress_done": int(row["progress_done"]),
        "progress_total": int(row["progress_total"]),
        "has_report": row["report_json"] is not None,
    }
