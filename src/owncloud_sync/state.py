from __future__ import annotations

import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class SyncEntry:
    rel_path: str
    parent_path: str | None
    is_dir: bool
    remote_etag: str
    remote_file_id: str | None
    local_mtime: float
    local_size: int
    last_synced_at: float


class StateDB:
    """Thread-safe SQLite state database storing folder/file ETags and local file metadata."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    SCHEMA_VERSION = 1

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.execute("PRAGMA busy_timeout=5000;")
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_state (
                    rel_path TEXT PRIMARY KEY,
                    parent_path TEXT,
                    is_dir INTEGER NOT NULL,
                    remote_etag TEXT NOT NULL,
                    remote_file_id TEXT,
                    local_mtime REAL NOT NULL DEFAULT 0,
                    local_size INTEGER NOT NULL DEFAULT 0,
                    last_synced_at REAL NOT NULL
                );
                """
            )
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sync_state_parent ON sync_state(parent_path);"
            )
            row = self._conn.execute("PRAGMA user_version;").fetchone()
            current_version = int(row[0]) if row is not None else 0
            if current_version < self.SCHEMA_VERSION:
                self._conn.execute(f"PRAGMA user_version = {self.SCHEMA_VERSION};")

    @staticmethod
    def parent_of(rel_path: str) -> str | None:
        if rel_path == "/":
            return None
        idx = rel_path.rfind("/")
        if idx <= 0:
            return "/"
        return rel_path[:idx]

    def get(self, rel_path: str) -> SyncEntry | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sync_state WHERE rel_path = ?", (rel_path,)
            ).fetchone()
            return self._row_to_entry(row) if row else None

    def get_children(self, parent_path: str) -> dict[str, SyncEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sync_state WHERE parent_path = ?", (parent_path,)
            ).fetchall()
            return {row["rel_path"]: self._row_to_entry(row) for row in rows}

    def upsert(
        self,
        rel_path: str,
        *,
        is_dir: bool,
        remote_etag: str,
        remote_file_id: str | None = None,
        local_mtime: float = 0.0,
        local_size: int = 0,
    ) -> None:
        parent = self.parent_of(rel_path)
        now = time.time()
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO sync_state (
                    rel_path, parent_path, is_dir, remote_etag,
                    remote_file_id, local_mtime, local_size, last_synced_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(rel_path) DO UPDATE SET
                    parent_path = excluded.parent_path,
                    is_dir = excluded.is_dir,
                    remote_etag = excluded.remote_etag,
                    remote_file_id = COALESCE(excluded.remote_file_id, sync_state.remote_file_id),
                    local_mtime = excluded.local_mtime,
                    local_size = excluded.local_size,
                    last_synced_at = excluded.last_synced_at
                """,
                (
                    rel_path,
                    parent,
                    1 if is_dir else 0,
                    remote_etag,
                    remote_file_id,
                    local_mtime,
                    local_size,
                    now,
                ),
            )

    def update_etag(self, rel_path: str, remote_etag: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE sync_state SET remote_etag = ?, last_synced_at = ? WHERE rel_path = ?",
                (remote_etag, time.time(), rel_path),
            )

    def remove_subtree(self, rel_path: str) -> None:
        """Removes rel_path and all its descendants from the state database."""
        with self._lock, self._conn:
            if rel_path == "/":
                self._conn.execute("DELETE FROM sync_state")
            else:
                escaped = (
                    rel_path.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                prefix = escaped + "/%"
                self._conn.execute(
                    "DELETE FROM sync_state WHERE rel_path = ? OR rel_path LIKE ? ESCAPE '\\'",
                    (rel_path, prefix),
                )

    def all_entries(self) -> dict[str, SyncEntry]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM sync_state").fetchall()
            return {row["rel_path"]: self._row_to_entry(row) for row in rows}

    def count_files_in_subtree(self, rel_path: str) -> int:
        """Returns the number of tracked files (is_dir = 0) at or under rel_path."""
        with self._lock:
            if rel_path == "/":
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM sync_state WHERE is_dir = 0"
                ).fetchone()
            else:
                escaped = (
                    rel_path.replace("\\", "\\\\")
                    .replace("%", "\\%")
                    .replace("_", "\\_")
                )
                prefix = escaped + "/%"
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM sync_state WHERE is_dir = 0 AND (rel_path = ? OR rel_path LIKE ? ESCAPE '\\')",
                    (rel_path, prefix),
                ).fetchone()
            return int(row["c"]) if row is not None else 0

    def count_entries(self) -> tuple[int, int]:
        """Returns (num_dirs, num_files) tracked in state DB."""
        with self._lock:
            dirs = self._conn.execute(
                "SELECT COUNT(*) AS c FROM sync_state WHERE is_dir = 1"
            ).fetchone()["c"]
            files = self._conn.execute(
                "SELECT COUNT(*) AS c FROM sync_state WHERE is_dir = 0"
            ).fetchone()["c"]
            return int(dirs), int(files)

    def close(self) -> None:
        with self._lock:
            if not self._closed:
                self._closed = True
                self._conn.close()

    @staticmethod
    def _row_to_entry(row: sqlite3.Row) -> SyncEntry:
        return SyncEntry(
            rel_path=row["rel_path"],
            parent_path=row["parent_path"],
            is_dir=bool(row["is_dir"]),
            remote_etag=row["remote_etag"],
            remote_file_id=row["remote_file_id"],
            local_mtime=float(row["local_mtime"]),
            local_size=int(row["local_size"]),
            last_synced_at=float(row["last_synced_at"]),
        )
