"""SQLite: scan history, results, quarantine index, local allowlist (spec §5.9)."""
from __future__ import annotations

import datetime as dt
import json
import sqlite3
import threading
from pathlib import Path

from .models import ScanResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, kind TEXT, started_at TEXT, finished_at TEXT,
                   files_scanned INT DEFAULT 0, malicious INT DEFAULT 0, suspicious INT DEFAULT 0,
                   clean INT DEFAULT 0, skipped INT DEFAULT 0, status TEXT DEFAULT 'running');
CREATE TABLE IF NOT EXISTS results(id INTEGER PRIMARY KEY, scan_id INT, path TEXT, sha256 TEXT, size INT,
                     verdict TEXT, caught_by TEXT, ml_score REAL, family TEXT,
                     explain_json TEXT, analyst_json TEXT, created_at TEXT, result_json TEXT);
CREATE INDEX IF NOT EXISTS results_scan ON results(scan_id);
CREATE TABLE IF NOT EXISTS quarantine(id TEXT PRIMARY KEY, original_path TEXT, sha256 TEXT, size INT,
                        threat TEXT, locked_at TEXT, status TEXT);  -- locked|restored|deleted
CREATE TABLE IF NOT EXISTS allowlist(sha256 TEXT PRIMARY KEY, added_at TEXT, path TEXT);
"""


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self.conn.executescript(SCHEMA)

    @property
    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.db_path, timeout=10)
            c.row_factory = sqlite3.Row
            self._local.conn = c
        return c

    def _write(self, sql: str, params=()) -> sqlite3.Cursor:
        with self._write_lock:
            cur = self.conn.execute(sql, params)
            self.conn.commit()
            return cur

    # ---- scans -------------------------------------------------------------------------
    def start_scan(self, kind: str) -> int:
        return self._write("INSERT INTO scans(kind, started_at) VALUES (?, ?)", (kind, now())).lastrowid

    def finish_scan(self, scan_id: int, counts: dict, status: str = "done") -> None:
        self._write(
            "UPDATE scans SET finished_at=?, files_scanned=?, malicious=?, suspicious=?, clean=?, skipped=?, status=? WHERE id=?",
            (now(), counts.get("scanned", 0), counts.get("malicious", 0), counts.get("suspicious", 0),
             counts.get("clean", 0), counts.get("skipped", 0), status, scan_id))

    def add_result(self, scan_id: int, r: ScanResult) -> int:
        return self._write(
            "INSERT INTO results(scan_id, path, sha256, size, verdict, caught_by, ml_score, family, "
            "explain_json, analyst_json, created_at, result_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (scan_id, r.path, r.sha256, r.size, r.verdict.value, " + ".join(r.caught_by), r.ml_score,
             r.family, json.dumps(r.signals) if r.signals else None,
             json.dumps(r.analyst) if r.analyst else None, now(), json.dumps(r.to_dict()))).lastrowid

    def update_result_json(self, result_id: int, field: str, value) -> None:
        assert field in ("explain_json", "analyst_json", "family")
        self._write(f"UPDATE results SET {field}=? WHERE id=?",
                    (json.dumps(value) if field != "family" else value, result_id))

    def get_scan(self, scan_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
        return dict(row) if row else None

    def get_results(self, scan_id: int) -> list[dict]:
        return [dict(r) for r in self.conn.execute("SELECT * FROM results WHERE scan_id=? ORDER BY id", (scan_id,))]

    def get_result(self, result_id: int) -> dict | None:
        row = self.conn.execute("SELECT * FROM results WHERE id=?", (result_id,)).fetchone()
        return dict(row) if row else None

    def last_scan(self) -> dict | None:
        row = self.conn.execute("SELECT * FROM scans WHERE status='done' ORDER BY id DESC LIMIT 1").fetchone()
        return dict(row) if row else None

    def scans_per_day(self, days: int = 7) -> list[dict]:
        """Files scanned per day for the last `days` days, oldest first, zero-filled."""
        today = dt.datetime.now(dt.timezone.utc).date()
        start = today - dt.timedelta(days=days - 1)
        rows = self.conn.execute(
            "SELECT substr(created_at,1,10) d, COUNT(*) n FROM results WHERE created_at >= ? GROUP BY d",
            (start.isoformat(),)).fetchall()
        by_day = {r["d"]: r["n"] for r in rows}
        return [{"date": (start + dt.timedelta(days=i)).isoformat(),
                 "count": by_day.get((start + dt.timedelta(days=i)).isoformat(), 0)} for i in range(days)]

    def verdict_breakdown(self, days: int = 30) -> dict:
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=days)).isoformat()
        rows = self.conn.execute(
            "SELECT verdict, COUNT(*) n FROM results WHERE created_at >= ? GROUP BY verdict", (since,)).fetchall()
        out = {"clean": 0, "suspicious": 0, "malicious": 0, "skipped": 0}
        out.update({r["verdict"]: r["n"] for r in rows})
        # most common caught_by per verdict ("Top layer" column on the dashboard)
        top = self.conn.execute(
            "SELECT verdict, caught_by, COUNT(*) n FROM results WHERE created_at >= ? AND caught_by != '' "
            "GROUP BY verdict, caught_by ORDER BY n DESC", (since,)).fetchall()
        out["top_layer"] = {}
        for r in top:
            out["top_layer"].setdefault(r["verdict"], r["caught_by"])
        out["top_layer"].setdefault("clean", "ML")
        out["quarantined"] = self.conn.execute(
            "SELECT COUNT(*) FROM quarantine WHERE status='locked' AND locked_at >= ?", (since,)).fetchone()[0]
        return out

    def list_scans(self, limit: int = 100) -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM scans WHERE status != 'running' ORDER BY id DESC LIMIT ?", (limit,))]

    # ---- allowlist ---------------------------------------------------------------------
    def allow(self, sha256: str, path: str = "") -> None:
        self._write("INSERT OR REPLACE INTO allowlist(sha256, added_at, path) VALUES (?,?,?)", (sha256, now(), path))

    def is_allowed(self, sha256: str) -> bool:
        return self.conn.execute("SELECT 1 FROM allowlist WHERE sha256=?", (sha256,)).fetchone() is not None

    # ---- quarantine index --------------------------------------------------------------
    def add_quarantine(self, qid: str, original_path: str, sha256: str, size: int, threat: str) -> None:
        self._write("INSERT INTO quarantine(id, original_path, sha256, size, threat, locked_at, status) "
                    "VALUES (?,?,?,?,?,?, 'locked')", (qid, original_path, sha256, size, threat, now()))

    def set_quarantine_status(self, qid: str, status: str) -> None:
        self._write("UPDATE quarantine SET status=? WHERE id=?", (status, qid))

    def get_quarantine(self, qid: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM quarantine WHERE id=?", (qid,)).fetchone()
        return dict(row) if row else None

    def locked_for(self, path: str, sha256: str) -> dict | None:
        row = self.conn.execute("SELECT * FROM quarantine WHERE status='locked' AND original_path=? AND sha256=?",
                                (path, sha256)).fetchone()
        return dict(row) if row else None

    def list_quarantine(self, status: str = "locked") -> list[dict]:
        return [dict(r) for r in self.conn.execute(
            "SELECT * FROM quarantine WHERE status=? ORDER BY locked_at DESC", (status,))]
