from __future__ import annotations

import datetime as dt
import hashlib
import logging
import os
import shutil
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path

from .config import SyncConfig
from .state import StateDB, SyncEntry
from .webdav import OwnCloudWebDAVClient, RemoteItem

logger = logging.getLogger(__name__)


@dataclass
class SyncStats:
    root_etag_checks: int = 0
    skipped_unchanged_roots: int = 0
    selective_folder_scans: int = 0
    pruned_unchanged_dirs: int = 0
    files_downloaded: int = 0
    files_uploaded: int = 0
    files_linked_existing: int = 0
    remote_deletes_applied_locally: int = 0
    local_deletes_pushed_remotely: int = 0
    conflicts_resolved: int = 0
    push_events_received: int = 0
    inotify_overflow_recoveries: int = 0
    last_root_etag: str = ""
    last_check_timestamp: float = 0.0
    last_sync_timestamp: float = 0.0


class SyncEngine:
    """Zero-churn bidirectional ownCloud <-> Synology NAS sync engine."""

    def __init__(
        self,
        config: SyncConfig,
        state: StateDB,
        client: OwnCloudWebDAVClient,
    ) -> None:
        self.config = config
        self.state = state
        self.client = client
        self.stats = SyncStats()
        self._sync_lock = threading.RLock()
        self._suppressed_lock = threading.Lock()
        self._suppressed_paths: dict[str, float] = {}
        self._remote_walk_uploaded_parents: set[str] | None = None

        self.config.local_dir.mkdir(parents=True, exist_ok=True)

    def suppress_local_path(self, rel_path: str, duration_sec: float = 5.0) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        with self._suppressed_lock:
            self._suppressed_paths[norm] = time.monotonic() + duration_sec

    def is_local_path_suppressed(self, rel_path: str) -> bool:
        norm = SyncConfig.normalize_rel_path(rel_path)
        now = time.monotonic()
        with self._suppressed_lock:
            expiry = self._suppressed_paths.get(norm)
            if expiry is None:
                return False
            if now > expiry:
                del self._suppressed_paths[norm]
                return False
            return True

    def local_path_for(self, rel_path: str) -> Path:
        norm = SyncConfig.normalize_rel_path(rel_path)
        base = self.config.local_dir.resolve()
        if norm == "/":
            return base
        candidate = base.joinpath(*norm.lstrip("/").split("/")).resolve()
        if not candidate.is_relative_to(base):
            raise ValueError(f"Path {rel_path!r} escapes local sync directory {base}")
        return candidate

    def rel_path_for(self, local_path: Path) -> str | None:
        try:
            rel = local_path.resolve().relative_to(self.config.local_dir.resolve())
        except ValueError:
            return None
        if str(rel) == ".":
            return "/"
        return SyncConfig.normalize_rel_path(rel.as_posix())

    def _ensure_remote_root_seeded(self) -> bool:
        """Ensures root '/' exists in StateDB so upload_only mode can push changes safely."""
        if self.state.get("/") is not None:
            return True
        root_item = self.client.propfind_depth0("/")
        if root_item is None:
            logger.warning("Remote root path %s was not found (404).", self.config.remote_subpath)
            return False
        self.stats.last_root_etag = root_item.etag
        local_root = self.local_path_for("/")
        stat_mtime = local_root.stat().st_mtime if local_root.exists() else 0.0
        self.state.upsert(
            "/",
            is_dir=True,
            remote_etag=root_item.etag,
            remote_file_id=root_item.file_id,
            local_mtime=stat_mtime,
            local_size=0,
        )
        return True

    def sync_from_remote(self, *, force_full_tree: bool = False) -> bool:
        """
        Checks the root folder ETag with a single Depth:0 PROPFIND.
        If unchanged, exits immediately with zero directory traversal.
        Returns True if remote changes were detected and processed.
        """
        with self._sync_lock:
            self.stats.root_etag_checks += 1
            self.stats.last_check_timestamp = time.time()

            if not self.config.allows_remote_to_local:
                if self.state.get("/") is None:
                    self._ensure_remote_root_seeded()
                else:
                    root_item = self.client.propfind_depth0("/")
                    if root_item is None:
                        logger.warning(
                            "Remote root path %s was not found (404).",
                            self.config.remote_subpath,
                        )
                    else:
                        self.stats.last_root_etag = root_item.etag
                logger.debug(
                    "Skipping remote -> local sync because sync_direction=%s.",
                    self.config.sync_direction,
                )
                return False

            root_item = self.client.propfind_depth0("/")
            if root_item is None:
                logger.warning("Remote root path %s was not found (404).", self.config.remote_subpath)
                return False

            self.stats.last_root_etag = root_item.etag
            stored_root = self.state.get("/")

            if (
                not force_full_tree
                and stored_root is not None
                and stored_root.remote_etag == root_item.etag
            ):
                self.stats.skipped_unchanged_roots += 1
                logger.debug(
                    "Root ETag unchanged (%s); 0 subdirectories scanned.", root_item.etag
                )
                return False

            logger.info(
                "Root ETag changed (%s -> %s); performing selective ETag-tree diff...",
                stored_root.remote_etag if stored_root else "<initial>",
                root_item.etag,
            )
            self._remote_walk_uploaded_parents = set()
            try:
                self._sync_remote_directory("/")
                if self._remote_walk_uploaded_parents:
                    self._refresh_ancestor_etags(self._remote_walk_uploaded_parents)
            finally:
                self._remote_walk_uploaded_parents = None
            self.stats.last_sync_timestamp = time.time()
            return True

    def _sync_remote_directory(self, rel_dir: str) -> None:
        """Traverses a single dirty remote directory and only recurses into dirty children."""
        self.stats.selective_folder_scans += 1
        dir_item, remote_children = self.client.propfind_depth1(rel_dir)

        local_dir = self.local_path_for(rel_dir)
        if local_dir.exists() and not local_dir.is_dir():
            self.suppress_local_path(rel_dir)
            try:
                local_dir.unlink()
            except OSError:
                pass
        if not local_dir.exists():
            self.suppress_local_path(rel_dir)
            local_dir.mkdir(parents=True, exist_ok=True)

        stored_children = self.state.get_children(rel_dir)
        seen_remote_paths: set[str] = set()

        for child in remote_children:
            if self.config.is_ignored(child.rel_path):
                continue
            seen_remote_paths.add(child.rel_path)
            stored = stored_children.get(child.rel_path)

            if child.is_dir:
                child_local_dir = self.local_path_for(child.rel_path)
                if (
                    stored is not None
                    and stored.is_dir
                    and stored.remote_etag == child.etag
                    and child_local_dir.is_dir()
                ):
                    self.stats.pruned_unchanged_dirs += 1
                    continue
                self._sync_remote_directory(child.rel_path)
            else:
                self._reconcile_remote_file(child, stored)

        # Handle items that existed in state DB under rel_dir but were deleted on remote
        for stored_path, stored_entry in stored_children.items():
            if stored_path in seen_remote_paths or self.config.is_ignored(stored_path):
                continue
            self._handle_remote_deletion(stored_entry)

        # Record the directory's current ETag once its children are synced
        stat_mtime = local_dir.stat().st_mtime if local_dir.exists() else 0.0
        self.state.upsert(
            rel_dir,
            is_dir=True,
            remote_etag=dir_item.etag,
            remote_file_id=dir_item.file_id,
            local_mtime=stat_mtime,
            local_size=0,
        )

    def _reconcile_remote_file(
        self, remote_item: RemoteItem, stored: SyncEntry | None
    ) -> None:
        local_file = self.local_path_for(remote_item.rel_path)
        if local_file.exists() and local_file.is_dir():
            self.suppress_local_path(remote_item.rel_path)
            shutil.rmtree(local_file, ignore_errors=True)
            self.state.remove_subtree(remote_item.rel_path)
            stored = None
        local_exists = local_file.exists() and local_file.is_file()

        if (
            stored is not None
            and not stored.is_dir
            and stored.remote_etag == remote_item.etag
            and local_exists
        ):
            stat = local_file.stat()
            if not self._is_locally_modified(stat.st_mtime, stat.st_size, stored):
                return
            if not self.config.allows_local_to_remote:
                return
            # Remote did not change, but local file was modified -> upload local!
            self._upload_local_file(remote_item.rel_path, local_file)
            return

        # Remote file is either new or its ETag changed
        if local_exists:
            stat = local_file.stat()
            local_changed = (
                stored is None
                or self._is_locally_modified(stat.st_mtime, stat.st_size, stored)
            )
            # When reconnecting to a non-empty folder (stored is None) or when an ETag changed,
            # check if the local file already has identical content (via oc:checksums or size+mtime).
            if stat.st_size == remote_item.size:
                checksum_match = self._local_file_matches_remote_checksum(
                    local_file, remote_item.checksum
                )
                is_identical = (
                    checksum_match
                    if checksum_match is not None
                    else (stored is None and abs(stat.st_mtime - remote_item.mtime) < 2.0)
                )
                if is_identical:
                    if remote_item.mtime > 0 and abs(stat.st_mtime - remote_item.mtime) >= 2.0:
                        self.suppress_local_path(remote_item.rel_path)
                        try:
                            os.utime(local_file, (remote_item.mtime, remote_item.mtime))
                            stat = local_file.stat()
                        except OSError:
                            pass
                    self.state.upsert(
                        remote_item.rel_path,
                        is_dir=False,
                        remote_etag=remote_item.etag,
                        remote_file_id=remote_item.file_id,
                        local_mtime=stat.st_mtime,
                        local_size=stat.st_size,
                    )
                    self.stats.files_linked_existing += 1
                    logger.info(
                        "Linked existing identical local file without transfer: %s",
                        remote_item.rel_path,
                    )
                    return

            if local_changed:
                self._resolve_conflict(remote_item, local_file)
                return

        # Download remote file to local
        self._download_remote_file(remote_item, local_file)

    @staticmethod
    def parse_remote_checksums(checksum_str: str | None) -> dict[str, str]:
        """Parses ownCloud/oCIS '<oc:checksum>SHA1:hex MD5:hex ADLER32:hex</oc:checksum>' into {algo: hex}."""
        if not checksum_str:
            return {}
        parsed: dict[str, str] = {}
        for token in checksum_str.strip().split():
            if ":" not in token:
                continue
            algo, digest = token.split(":", 1)
            algo_clean = algo.strip().lower()
            digest_clean = digest.strip().lower()
            if algo_clean and digest_clean:
                parsed[algo_clean] = digest_clean
        return parsed

    @classmethod
    def _local_file_matches_remote_checksum(
        cls, local_file: Path, remote_checksum_str: str | None
    ) -> bool | None:
        """
        Compares a local file against ownCloud/oCIS remote checksums (SHA256, SHA1, MD5, ADLER32).
        Returns True if identical, False if content differs, or None if no supported checksum is available.
        """
        checksums = cls.parse_remote_checksums(remote_checksum_str)
        if not checksums:
            return None

        for algo in ("sha256", "sha1", "md5"):
            if algo in checksums:
                expected = checksums[algo]
                hasher = hashlib.new(algo)
                try:
                    with open(local_file, "rb") as f:
                        while chunk := f.read(1024 * 256):
                            hasher.update(chunk)
                except OSError:
                    return None
                return hasher.hexdigest().lower() == expected

        if "adler32" in checksums:
            expected = checksums["adler32"].lstrip("0") or "0"
            adler = 1
            try:
                with open(local_file, "rb") as f:
                    while chunk := f.read(1024 * 256):
                        adler = zlib.adler32(chunk, adler)
            except OSError:
                return None
            actual = f"{adler & 0xFFFFFFFF:08x}".lstrip("0") or "0"
            return actual.lower() == expected

        return None

    def _resolve_conflict(self, remote_item: RemoteItem, local_file: Path) -> None:
        self.stats.conflicts_resolved += 1
        policy = self.config.conflict_policy
        logger.warning(
            "Conflict detected on %s; applying policy '%s'",
            remote_item.rel_path,
            policy,
        )

        if policy == "local_wins":
            if self.config.allows_local_to_remote:
                self._upload_local_file(remote_item.rel_path, local_file)
            else:
                stat = local_file.stat()
                self.state.upsert(
                    remote_item.rel_path,
                    is_dir=False,
                    remote_etag=remote_item.etag,
                    remote_file_id=remote_item.file_id,
                    local_mtime=stat.st_mtime,
                    local_size=stat.st_size,
                )
            return

        if policy == "remote_wins":
            self._download_remote_file(remote_item, local_file)
            return

        # Default: keep_both — preserve local copy under conflict filename and upload it
        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        conflict_name = f"{local_file.stem} (conflict {timestamp}){local_file.suffix}"
        conflict_local = local_file.with_name(conflict_name)
        conflict_rel = self.rel_path_for(conflict_local)

        if conflict_rel:
            self.suppress_local_path(conflict_rel)
        shutil.copy2(local_file, conflict_local)

        # Download authoritative remote version to original path
        self._download_remote_file(remote_item, local_file)

        # Also upload the preserved conflict file so both copies exist on ownCloud and NAS
        if (
            self.config.allows_local_to_remote
            and conflict_rel
            and not self.config.is_ignored(conflict_rel)
        ):
            self._upload_local_file(conflict_rel, conflict_local)

    def _download_remote_file(self, remote_item: RemoteItem, local_file: Path) -> None:
        self.suppress_local_path(remote_item.rel_path)
        etag, local_mtime, local_size = self.client.download_file(
            remote_item.rel_path,
            local_file,
            expected_mtime=remote_item.mtime,
        )
        final_etag = etag or remote_item.etag
        self.state.upsert(
            remote_item.rel_path,
            is_dir=False,
            remote_etag=final_etag,
            remote_file_id=remote_item.file_id,
            local_mtime=local_mtime,
            local_size=local_size,
        )
        self.stats.files_downloaded += 1
        logger.info("Downloaded remote file: %s (%d bytes)", remote_item.rel_path, local_size)

    def _handle_remote_deletion(self, stored: SyncEntry) -> None:
        local_target = self.local_path_for(stored.rel_path)
        if not local_target.exists():
            self.state.remove_subtree(stored.rel_path)
            return

        if not stored.is_dir and local_target.is_file():
            stat = local_target.stat()
            if self._is_locally_modified(stat.st_mtime, stat.st_size, stored):
                if self.config.allows_local_to_remote:
                    logger.info(
                        "File %s was deleted remotely but modified locally; re-uploading local copy.",
                        stored.rel_path,
                    )
                    self._upload_local_file(stored.rel_path, local_target)
                else:
                    self.state.remove_subtree(stored.rel_path)
                    logger.info(
                        "File %s was deleted remotely but modified locally; preserving locally without uploading (sync_direction=%s).",
                        stored.rel_path,
                        self.config.sync_direction,
                    )
                return

        if local_target.is_dir():
            preserved_files: list[tuple[str, Path]] = []
            for root_str, _dirs, files in os.walk(local_target, topdown=False):
                root_path = Path(root_str)
                for fname in files:
                    fpath = root_path / fname
                    frel = self.rel_path_for(fpath)
                    if frel is None or self.config.is_ignored(frel):
                        try:
                            fpath.unlink()
                        except OSError:
                            pass
                        continue
                    try:
                        fstat = fpath.stat()
                    except OSError:
                        continue
                    stored_file = self.state.get(frel)
                    if (
                        stored_file is None
                        or stored_file.is_dir
                        or self._is_locally_modified(fstat.st_mtime, fstat.st_size, stored_file)
                    ):
                        preserved_files.append((frel, fpath))
                    else:
                        self.suppress_local_path(frel)
                        try:
                            fpath.unlink()
                        except OSError:
                            pass
                        self.state.remove_subtree(frel)

                # Remove directory only if no preserved local files remain inside it
                try:
                    if not any(root_path.iterdir()):
                        drel = self.rel_path_for(root_path)
                        if drel:
                            self.suppress_local_path(drel)
                        root_path.rmdir()
                except OSError:
                    pass

            self.state.remove_subtree(stored.rel_path)
            if preserved_files:
                if not self.config.allows_local_to_remote:
                    logger.info(
                        "Directory %s was deleted remotely; preserving %d locally modified/untracked file(s) without uploading (sync_direction=%s).",
                        stored.rel_path,
                        len(preserved_files),
                        self.config.sync_direction,
                    )
                    return
                affected_parents: set[str] = set()
                for frel, fpath in sorted(preserved_files, key=lambda item: item[0]):
                    parent_rel = StateDB.parent_of(frel) or "/"
                    self._ensure_remote_dir_chain(parent_rel, affected_parents)
                    self._upload_local_file(frel, fpath)
                    affected_parents.add(parent_rel)
                if self._remote_walk_uploaded_parents is not None:
                    self._remote_walk_uploaded_parents.update(affected_parents)
                return

            self.stats.remote_deletes_applied_locally += 1
            logger.info("Deleted local directory (removed on remote): %s", stored.rel_path)
            return

        self.suppress_local_path(stored.rel_path)
        try:
            local_target.unlink()
        except OSError:
            pass
        self.state.remove_subtree(stored.rel_path)
        self.stats.remote_deletes_applied_locally += 1
        logger.info("Deleted local path (removed on remote): %s", stored.rel_path)

    def sync_local_paths(self, rel_paths: set[str] | list[str]) -> int:
        """
        Pushes a set of debounced local paths (from inotify) to ownCloud
        and refreshes ancestor folder ETags so no redundant tree crawl occurs.
        """
        with self._sync_lock:
            if not self.config.allows_local_to_remote:
                return 0
            if self.state.get("/") is None:
                if not self.config.allows_remote_to_local:
                    if not self._ensure_remote_root_seeded():
                        return 0
                else:
                    logger.warning(
                        "Skipping local path push because remote root '/' has not been synced yet."
                    )
                    return 0
            normalized = sorted(
                {
                    SyncConfig.normalize_rel_path(p)
                    for p in rel_paths
                    if p and not self.config.is_ignored(p)
                },
                key=lambda p: (p.count("/"), p),
            )
            if not normalized:
                return 0

            affected_parents: set[str] = set()
            actions_taken = 0

            for rel_path in normalized:
                if rel_path == "/" or self.is_local_path_suppressed(rel_path):
                    continue

                local_target = self.local_path_for(rel_path)
                stored = self.state.get(rel_path)

                if local_target.exists():
                    if local_target.is_dir():
                        if stored is None or not stored.is_dir:
                            self._ensure_remote_dir_chain(rel_path, affected_parents)
                            actions_taken += 1
                        # Also scan inside newly created/moved local directory for files
                        actions_taken += self._scan_local_subtree(rel_path, affected_parents)
                    elif local_target.is_file():
                        stat = local_target.stat()
                        if (
                            stored is not None
                            and not stored.is_dir
                            and not self._is_locally_modified(stat.st_mtime, stat.st_size, stored)
                        ):
                            continue
                        parent = StateDB.parent_of(rel_path) or "/"
                        self._ensure_remote_dir_chain(parent, affected_parents)
                        self._upload_local_file(rel_path, local_target)
                        affected_parents.add(parent)
                        actions_taken += 1
                else:
                    # Local path was deleted
                    if stored is not None:
                        self.client.delete(rel_path)
                        self.state.remove_subtree(rel_path)
                        parent = StateDB.parent_of(rel_path) or "/"
                        affected_parents.add(parent)
                        self.stats.local_deletes_pushed_remotely += 1
                        actions_taken += 1
                        logger.info("Deleted remote path (removed locally): %s", rel_path)

            if affected_parents:
                self._refresh_ancestor_etags(affected_parents)
                self.stats.last_sync_timestamp = time.time()

            return actions_taken

    def reconcile_local_untracked(self) -> int:
        """One-time startup check for local files modified or added while the container was stopped."""
        with self._sync_lock:
            if not self.config.allows_local_to_remote:
                return 0
            if self.state.get("/") is None:
                if not self.config.allows_remote_to_local:
                    if not self._ensure_remote_root_seeded():
                        return 0
                else:
                    logger.warning(
                        "Skipping initial local untracked reconciliation because remote root '/' has not been synced yet."
                    )
                    return 0
            affected_parents: set[str] = set()
            actions = self._scan_local_subtree("/", affected_parents)
            # Also check if any tracked path was deleted locally while offline (shallowest first)
            tracked_paths = sorted(
                self.state.all_entries().keys(),
                key=lambda p: (p.count("/"), p),
            )
            for rel_path in tracked_paths:
                if rel_path == "/" or self.config.is_ignored(rel_path):
                    continue
                if self.state.get(rel_path) is None:
                    # Already removed as part of a deleted parent directory subtree
                    continue
                local_target = self.local_path_for(rel_path)
                if not local_target.exists():
                    self.client.delete(rel_path)
                    self.state.remove_subtree(rel_path)
                    affected_parents.add(StateDB.parent_of(rel_path) or "/")
                    self.stats.local_deletes_pushed_remotely += 1
                    actions += 1
                    logger.info("Deleted remote path (removed offline locally): %s", rel_path)

            if affected_parents:
                self._refresh_ancestor_etags(affected_parents)
            return actions

    def _scan_local_subtree(self, base_rel: str, affected_parents: set[str]) -> int:
        actions = 0
        base_local = self.local_path_for(base_rel)
        if not base_local.exists() or not base_local.is_dir():
            return 0

        for root_str, dirs, files in os.walk(base_local):
            root_path = Path(root_str)
            root_rel = self.rel_path_for(root_path)
            if root_rel is None or self.config.is_ignored(root_rel):
                dirs[:] = []
                continue

            # Prune ignored directories in-place so os.walk never enters @eaDir or #recycle
            dirs[:] = [
                d
                for d in dirs
                if not self.config.is_ignored(
                    f"{root_rel.rstrip('/')}/{d}" if root_rel != "/" else f"/{d}"
                )
            ]

            for d in dirs:
                dir_rel = f"{root_rel.rstrip('/')}/{d}" if root_rel != "/" else f"/{d}"
                stored_dir = self.state.get(dir_rel)
                if stored_dir is None:
                    self._ensure_remote_dir_chain(dir_rel, affected_parents)
                    actions += 1

            for fname in files:
                file_rel = f"{root_rel.rstrip('/')}/{fname}" if root_rel != "/" else f"/{fname}"
                if self.config.is_ignored(file_rel):
                    continue
                file_local = root_path / fname
                try:
                    stat = file_local.stat()
                except OSError:
                    continue
                stored_file = self.state.get(file_rel)
                if (
                    stored_file is not None
                    and not stored_file.is_dir
                    and not self._is_locally_modified(stat.st_mtime, stat.st_size, stored_file)
                ):
                    continue
                parent = StateDB.parent_of(file_rel) or "/"
                self._ensure_remote_dir_chain(parent, affected_parents)
                self._upload_local_file(file_rel, file_local)
                affected_parents.add(parent)
                actions += 1

        return actions

    def _ensure_remote_dir_chain(self, rel_dir: str, affected_parents: set[str]) -> None:
        norm = SyncConfig.normalize_rel_path(rel_dir)
        if norm == "/":
            return
        parts = norm.lstrip("/").split("/")
        curr = ""
        for part in parts:
            curr = f"{curr}/{part}"
            stored = self.state.get(curr)
            if stored is None or not stored.is_dir:
                etag = self.client.mkcol(curr)
                local_d = self.local_path_for(curr)
                mtime = local_d.stat().st_mtime if local_d.exists() else 0.0
                self.state.upsert(
                    curr,
                    is_dir=True,
                    remote_etag=etag,
                    local_mtime=mtime,
                    local_size=0,
                )
                parent = StateDB.parent_of(curr) or "/"
                affected_parents.add(parent)

    def _upload_local_file(self, rel_path: str, local_file: Path) -> None:
        stat = local_file.stat()
        etag = self.client.upload_file(rel_path, local_file)
        self.state.upsert(
            rel_path,
            is_dir=False,
            remote_etag=etag,
            local_mtime=stat.st_mtime,
            local_size=stat.st_size,
        )
        if self._remote_walk_uploaded_parents is not None:
            self._remote_walk_uploaded_parents.add(StateDB.parent_of(rel_path) or "/")
        self.stats.files_uploaded += 1
        logger.info("Uploaded local file: %s (%d bytes)", rel_path, stat.st_size)

    def _refresh_ancestor_etags(self, start_dirs: set[str]) -> None:
        """
        Refreshes the stored remote ETags for modified directories and their ancestors up to '/'.
        This ensures our own local uploads do not trigger a remote tree scan on the next root check.
        """
        ancestors: set[str] = {"/"}
        for d in start_dirs:
            curr: str | None = SyncConfig.normalize_rel_path(d)
            while curr is not None:
                ancestors.add(curr)
                curr = StateDB.parent_of(curr)

        # Refresh from deepest directory up to '/'
        for rel_dir in sorted(ancestors, key=lambda p: (-p.count("/"), p)):
            item = self.client.propfind_depth0(rel_dir)
            if item is not None:
                if self.state.get(rel_dir) is not None:
                    self.state.update_etag(rel_dir, item.etag)
                else:
                    local_d = self.local_path_for(rel_dir)
                    mtime = local_d.stat().st_mtime if local_d.exists() else 0.0
                    self.state.upsert(
                        rel_dir,
                        is_dir=True,
                        remote_etag=item.etag,
                        remote_file_id=item.file_id,
                        local_mtime=mtime,
                        local_size=0,
                    )
                if rel_dir == "/":
                    self.stats.last_root_etag = item.etag

    @staticmethod
    def _is_locally_modified(mtime: float, size: int, stored: SyncEntry) -> bool:
        if size != stored.local_size:
            return True
        return abs(mtime - stored.local_mtime) >= 1.0
