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

    SCHEMA_VERSION = 2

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
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_sync_state_file_id ON sync_state(remote_file_id);"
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

    def get_by_file_id(self, remote_file_id: str) -> list[SyncEntry]:
        """Returns all tracked entries matching a non-empty remote oc:id / file ID."""
        if not remote_file_id:
            return []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sync_state WHERE remote_file_id = ?", (remote_file_id,)
            ).fetchall()
            return [self._row_to_entry(row) for row in rows]

    def check_health(self) -> bool:
        """Verifies the SQLite connection is open and readable."""
        with self._lock:
            if self._closed:
                return False
            try:
                row = self._conn.execute("SELECT 1").fetchone()
                return row is not None and int(row[0]) == 1
            except sqlite3.Error:
                return False

    @staticmethod
    def _subtree_range(rel_path: str) -> tuple[str, str]:
        """Returns exact case-sensitive [lo, hi) bounds matching descendants under rel_path/."""
        return rel_path + "/", rel_path + "0"

    def get_subtree(self, rel_path: str) -> list[SyncEntry]:
        """Returns rel_path and all tracked descendants using exact case-sensitive matching."""
        with self._lock:
            if rel_path == "/":
                rows = self._conn.execute(
                    "SELECT * FROM sync_state ORDER BY rel_path"
                ).fetchall()
            else:
                lo, hi = self._subtree_range(rel_path)
                rows = self._conn.execute(
                    "SELECT * FROM sync_state WHERE rel_path = ? OR (rel_path >= ? AND rel_path < ?) ORDER BY rel_path",
                    (rel_path, lo, hi),
                ).fetchall()
            return [self._row_to_entry(row) for row in rows]

    def rename_subtree(
        self,
        old_rel: str,
        new_rel: str,
        *,
        new_etag: str | None = None,
        new_mtime: float | None = None,
    ) -> int:
        """Atomically relocates old_rel and any descendants to new_rel, preserving metadata."""
        if (
            old_rel == "/"
            or new_rel == "/"
            or old_rel == new_rel
            or new_rel.startswith(old_rel + "/")
            or old_rel.startswith(new_rel + "/")
        ):
            raise ValueError(f"Invalid subtree rename: {old_rel!r} -> {new_rel!r}")
        now = time.time()
        old_lo, old_hi = self._subtree_range(old_rel)
        new_lo, new_hi = self._subtree_range(new_rel)
        with self._lock, self._conn:
            rows = self._conn.execute(
                "SELECT * FROM sync_state WHERE rel_path = ? OR (rel_path >= ? AND rel_path < ?)",
                (old_rel, old_lo, old_hi),
            ).fetchall()
            if not rows:
                return 0
            self._conn.execute(
                "DELETE FROM sync_state WHERE rel_path = ? OR (rel_path >= ? AND rel_path < ?)",
                (old_rel, old_lo, old_hi),
            )
            self._conn.execute(
                "DELETE FROM sync_state WHERE rel_path = ? OR (rel_path >= ? AND rel_path < ?)",
                (new_rel, new_lo, new_hi),
            )
            updated_rows = []
            for row in rows:
                orig_path = row["rel_path"]
                suffix = orig_path[len(old_rel) :]
                dst_path = new_rel + suffix
                dst_parent = self.parent_of(dst_path)
                etag = new_etag if (orig_path == old_rel and new_etag is not None) else row["remote_etag"]
                mtime = new_mtime if (orig_path == old_rel and new_mtime is not None) else float(row["local_mtime"])
                updated_rows.append(
                    (
                        dst_path,
                        dst_parent,
                        int(row["is_dir"]),
                        etag,
                        row["remote_file_id"],
                        mtime,
                        int(row["local_size"]),
                        now,
                    )
                )
            self._conn.executemany(
                """
                INSERT INTO sync_state (
                    rel_path, parent_path, is_dir, remote_etag,
                    remote_file_id, local_mtime, local_size, last_synced_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                updated_rows,
            )
            return len(updated_rows)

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
                lo, hi = self._subtree_range(rel_path)
                self._conn.execute(
                    "DELETE FROM sync_state WHERE rel_path = ? OR (rel_path >= ? AND rel_path < ?)",
                    (rel_path, lo, hi),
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
                lo, hi = self._subtree_range(rel_path)
                row = self._conn.execute(
                    "SELECT COUNT(*) AS c FROM sync_state WHERE is_dir = 0 AND (rel_path = ? OR (rel_path >= ? AND rel_path < ?))",
                    (rel_path, lo, hi),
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
