"""File fingerprinting store to avoid redundant scans.

Uses a lightweight SQLite database to store SHA256, size, and mtime per file path.
"""
from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Optional, Tuple

_DEFAULT_DB = os.path.join(os.getcwd(), "logs", "fingerprints.db")


@dataclass
class FingerprintEntry:
    path: str
    sha256: str
    size: int
    mtime: float
    last_scanned: float


class FingerprintStore:
    """Thread-safe SQLite-backed fingerprint store."""

    def __init__(self, db_path: str = _DEFAULT_DB) -> None:
        self._db_path = db_path
        os.makedirs(os.path.dirname(db_path), exist_ok=True)
        self._lock = threading.RLock()
        self._init_db()

    def _init_db(self) -> None:
        with self._connect() as con:
            con.execute(
                """
                CREATE TABLE IF NOT EXISTS fingerprints (
                    path TEXT PRIMARY KEY,
                    sha256 TEXT NOT NULL,
                    size INTEGER NOT NULL,
                    mtime REAL NOT NULL,
                    last_scanned REAL NOT NULL
                )
                """
            )
            con.execute("PRAGMA journal_mode=WAL;")
            con.execute("PRAGMA synchronous=NORMAL;")

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._db_path, timeout=5, isolation_level=None)

    @staticmethod
    def compute_sha256(file_path: str, chunk_size: int = 1024 * 1024) -> str:
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(chunk_size)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def get(self, file_path: str) -> Optional[FingerprintEntry]:
        with self._lock, self._connect() as con:
            cur = con.execute(
                "SELECT path, sha256, size, mtime, last_scanned FROM fingerprints WHERE path = ?",
                (file_path,),
            )
            row = cur.fetchone()
            if not row:
                return None
            return FingerprintEntry(
                path=row[0], sha256=row[1], size=int(row[2]), mtime=float(row[3]), last_scanned=float(row[4])
            )

    def upsert(self, file_path: str, sha256: str, size: int, mtime: float) -> None:
        now = time.time()
        with self._lock, self._connect() as con:
            con.execute(
                """
                INSERT INTO fingerprints (path, sha256, size, mtime, last_scanned)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    sha256=excluded.sha256,
                    size=excluded.size,
                    mtime=excluded.mtime,
                    last_scanned=excluded.last_scanned
                """,
                (file_path, sha256, size, mtime, now),
            )

    def needs_scan(self, file_path: str) -> Tuple[bool, Optional[FingerprintEntry]]:
        """Return whether a file likely needs scanning, with existing entry if any.

        Uses size and mtime to determine if content changed. If not found, returns True.
        """
        try:
            st = os.stat(file_path)
        except FileNotFoundError:
            return False, None
        entry = self.get(file_path)
        if entry is None:
            return True, None
        if int(st.st_size) != entry.size or float(st.st_mtime) != entry.mtime:
            return True, entry
        return False, entry

    def update_for_file(self, file_path: str) -> Optional[FingerprintEntry]:
        """Compute SHA256 and upsert, return new entry."""
        try:
            st = os.stat(file_path)
        except FileNotFoundError:
            return None
        sha256 = self.compute_sha256(file_path)
        self.upsert(file_path, sha256=sha256, size=int(st.st_size), mtime=float(st.st_mtime))
        return self.get(file_path)

    def forget(self, file_path: str) -> None:
        with self._lock, self._connect() as con:
            con.execute("DELETE FROM fingerprints WHERE path = ?", (file_path,))

    def purge_missing(self) -> int:
        """Remove entries for files that no longer exist. Returns count removed."""
        with self._lock, self._connect() as con:
            cur = con.execute("SELECT path FROM fingerprints")
            rows = cur.fetchall()
        removed = 0
        for (p,) in rows:
            if not os.path.exists(p):
                removed += 1
                self.forget(p)
        return removed
