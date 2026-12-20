"""Layer 1: SHA-256 of the file, looked up in the known-bad hash DB (spec §5.1)."""
from __future__ import annotations

import hashlib
import sqlite3
import threading
from pathlib import Path

from .models import LayerResult

CHUNK = 1024 * 1024


def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(CHUNK):
            h.update(chunk)
    return h.hexdigest()


HASH_SCHEMA = "CREATE TABLE IF NOT EXISTS bad_hashes(sha256 TEXT PRIMARY KEY, source TEXT, signature TEXT)"


class HashDB:
    """Read-mostly lookup table. One connection per thread (sqlite3 objects aren't shareable)."""

    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        self._count: int | None = None  # counting a million rows takes long enough to notice
        with self._conn() as c:
            c.execute(HASH_SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.db_path)
            self._local.conn = conn
        return conn

    def count(self) -> int:
        if self._count is None:
            self._count = self._conn().execute("SELECT COUNT(*) FROM bad_hashes").fetchone()[0]
        return self._count

    def lookup(self, sha256: str) -> tuple[str, str] | None:
        row = self._conn().execute(
            "SELECT source, signature FROM bad_hashes WHERE sha256 = ?", (sha256.lower(),)
        ).fetchone()
        return (row[0], row[1]) if row else None

    def add_many(self, rows: list[tuple[str, str, str]]) -> None:
        c = self._conn()
        c.executemany("INSERT OR IGNORE INTO bad_hashes(sha256, source, signature) VALUES (?,?,?)", rows)
        c.commit()
        self._count = None

    def check(self, sha256: str) -> LayerResult:
        found = self.lookup(sha256)
        if found:
            source, signature = found
            return LayerResult(layer="hash", hit=True, detail=signature or "Known malware hash",
                               meta={"source": source})
        return LayerResult(layer="hash", detail="No match, new file")
