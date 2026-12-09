from __future__ import annotations

import contextlib
import datetime as dt
import logging
import os
import re
import shutil
import threading
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import requests

from .config import SyncConfig
from .state import StateDB, SyncEntry
from .webdav import (
    OwnCloudWebDAVClient,
    RemoteItem,
    WebDAVProtocolError,
    parse_remote_checksums,
    verify_file_checksum,
)

logger = logging.getLogger(__name__)

# HTTP 4xx client errors scoped to a single file/path that should be isolated so healthy
# sibling files keep syncing and poison items do not permanently wedge retry queues.
# (401 Unauthorized, 429 Too Many Requests, 412 Precondition Failed, and 5xx are NOT isolated here.)
PERMANENT_FILE_HTTP_ERRORS = frozenset({400, 403, 409, 413, 415, 422, 423})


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
    file_errors: int = 0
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
        self._active_suppressed_counts: dict[str, int] = {}
        self._last_suppression_prune: float = time.monotonic()
        self._remote_walk_uploaded_parents: set[str] | None = None
        self._pending_remote_deletions: list[SyncEntry] | None = None
        self._deferred_dir_upserts: dict[str, tuple[RemoteItem, Path]] | None = None
        self._batch_had_precondition_failure: bool = False

        self.config.local_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _is_isolatable_file_error(exc: Exception) -> bool:
        """Returns True for local filesystem OSErrors or permanent per-file 4xx HTTP errors."""
        if isinstance(exc, requests.RequestException):
            return (
                isinstance(exc, requests.HTTPError)
                and exc.response is not None
                and exc.response.status_code in PERMANENT_FILE_HTTP_ERRORS
            )
        return isinstance(exc, OSError)

    @staticmethod
    def _format_isolated_file_error(exc: Exception) -> str:
        """Formats an isolated per-file error concisely without leaking credentials or full server URLs."""
        if isinstance(exc, requests.HTTPError) and exc.response is not None:
            reason = (exc.response.reason or "").strip()
            return f"HTTP {exc.response.status_code} ({reason})" if reason else f"HTTP {exc.response.status_code}"
        text = re.sub(r"\s+(?:for|with)\s+url:\s+\S+", "", str(exc), flags=re.IGNORECASE)
        text = re.sub(r"https?://[^\s'\")]+", "<redacted-url>", text)
        return f"{type(exc).__name__}: {text.strip()}"

    def _prune_expired_suppressions_locked(self, now: float) -> None:
        if len(self._suppressed_paths) < 64 and (now - self._last_suppression_prune) < 30.0:
            return
        expired = [p for p, exp in self._suppressed_paths.items() if now > exp]
        for p in expired:
            del self._suppressed_paths[p]
        self._last_suppression_prune = now

    def suppress_local_path(self, rel_path: str, duration_sec: float = 5.0) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        now = time.monotonic()
        with self._suppressed_lock:
            self._prune_expired_suppressions_locked(now)
            self._suppressed_paths[norm] = now + duration_sec

    def unsuppress_local_path(self, rel_path: str) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        with self._suppressed_lock:
            self._suppressed_paths.pop(norm, None)

    @contextlib.contextmanager
    def active_local_suppression(
        self, rel_path: str, post_duration_sec: float = 1.5
    ) -> Iterator[None]:
        """
        Keeps rel_path suppressed for the entire duration of an active local write/download
        (even if it takes longer than any fixed TTL), then applies a short post-replace window
        on success or clears suppression immediately on failure.
        """
        norm = SyncConfig.normalize_rel_path(rel_path)
        now = time.monotonic()
        with self._suppressed_lock:
            self._prune_expired_suppressions_locked(now)
            self._active_suppressed_counts[norm] = self._active_suppressed_counts.get(norm, 0) + 1
        succeeded = False
        try:
            yield
            succeeded = True
        finally:
            with self._suppressed_lock:
                remaining = self._active_suppressed_counts.get(norm, 0) - 1
                if remaining <= 0:
                    self._active_suppressed_counts.pop(norm, None)
                else:
                    self._active_suppressed_counts[norm] = remaining
                if succeeded:
                    self._suppressed_paths[norm] = time.monotonic() + post_duration_sec
                else:
                    self._suppressed_paths.pop(norm, None)

    def is_local_path_suppressed(self, rel_path: str) -> bool:
        norm = SyncConfig.normalize_rel_path(rel_path)
        now = time.monotonic()
        with self._suppressed_lock:
            if self._active_suppressed_counts.get(norm, 0) > 0:
                return True
            expiry = self._suppressed_paths.get(norm)
            if expiry is None:
                return False
            if now > expiry:
                del self._suppressed_paths[norm]
                return False
            return True

    def _is_symlink_or_inside_symlink(self, local_path: Path) -> bool:
        """Returns True if local_path itself or any component strictly below local_dir is a symlink."""
        base_resolved = self.config.local_dir.resolve()
        base_abs = Path(os.path.abspath(str(self.config.local_dir)))
        cand_abs = Path(os.path.abspath(str(local_path)))
        if cand_abs == base_resolved or cand_abs == base_abs:
            return False
        if local_path.is_symlink():
            return True

        matched_base: Path | None = None
        if cand_abs.is_relative_to(base_resolved):
            matched_base = base_resolved
        elif cand_abs.is_relative_to(base_abs):
            matched_base = base_abs

        if matched_base is None:
            return False

        rel = cand_abs.relative_to(matched_base)
        curr = matched_base
        for part in rel.parts:
            curr = curr / part
            if curr.is_symlink():
                return True
        return False

    def local_path_for(self, rel_path: str) -> Path:
        norm = SyncConfig.normalize_rel_path(rel_path)
        base = self.config.local_dir.resolve()
        if norm == "/":
            return base
        candidate = base.joinpath(*norm.lstrip("/").split("/"))
        # Perform lexical containment check without dereferencing symlinks inside local_dir
        normalized_candidate = Path(os.path.normpath(str(candidate)))
        if not normalized_candidate.is_relative_to(base):
            raise ValueError(f"Path {rel_path!r} escapes local sync directory {base}")
        return normalized_candidate

    def rel_path_for(self, local_path: Path) -> str | None:
        if self._is_symlink_or_inside_symlink(local_path):
            return None
        base_resolved = self.config.local_dir.resolve()
        base_abs = Path(os.path.abspath(str(self.config.local_dir)))
        cand_abs = Path(os.path.abspath(str(local_path)))

        rel: Path | None = None
        if cand_abs.is_relative_to(base_resolved):
            rel = cand_abs.relative_to(base_resolved)
        elif cand_abs.is_relative_to(base_abs):
            rel = cand_abs.relative_to(base_abs)
        else:
            try:
                rel = local_path.resolve().relative_to(base_resolved)
            except (ValueError, OSError):
                return None
            curr = base_resolved
            for part in rel.parts:
                curr = curr / part
                if curr.is_symlink():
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
                and stored_root.remote_etag
                and root_item.etag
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
            tracked_files_before = self.state.count_entries()[1]
            self._remote_walk_uploaded_parents = set()
            self._pending_remote_deletions = []
            self._deferred_dir_upserts = {}
            self._batch_had_precondition_failure = False
            try:
                _has_deferred, has_walk_errors = self._sync_remote_directory("/")
                failed_deletion_ancestors: set[str] = set()
                if self._pending_remote_deletions:
                    self._check_mass_deletion_guard(
                        self._pending_remote_deletions, tracked_files_before
                    )
                    for entry in self._pending_remote_deletions:
                        try:
                            self._handle_remote_deletion(entry)
                        except Exception as exc:
                            if not self._is_isolatable_file_error(exc):
                                raise
                            self.stats.file_errors += 1
                            has_walk_errors = True
                            logger.warning(
                                "Skipping failed local removal for remotely deleted path %s: %s",
                                entry.rel_path,
                                self._format_isolated_file_error(exc),
                            )
                            anc = StateDB.parent_of(entry.rel_path)
                            while anc is not None:
                                failed_deletion_ancestors.add(anc)
                                anc = StateDB.parent_of(anc)
                    for rel_dir in sorted(
                        self._deferred_dir_upserts.keys(),
                        key=lambda p: (-p.count("/"), p),
                    ):
                        if rel_dir in failed_deletion_ancestors:
                            continue
                        d_item, d_local = self._deferred_dir_upserts[rel_dir]
                        stat_mtime = d_local.stat().st_mtime if d_local.exists() else 0.0
                        self.state.upsert(
                            rel_dir,
                            is_dir=True,
                            remote_etag=d_item.etag,
                            remote_file_id=d_item.file_id,
                            local_mtime=stat_mtime,
                            local_size=0,
                        )
                if (
                    self._remote_walk_uploaded_parents
                    and not self._batch_had_precondition_failure
                    and not has_walk_errors
                ):
                    self._refresh_ancestor_etags(self._remote_walk_uploaded_parents)
            finally:
                self._remote_walk_uploaded_parents = None
                self._pending_remote_deletions = None
                self._deferred_dir_upserts = None
                self._batch_had_precondition_failure = False
            self.stats.last_sync_timestamp = time.time()
            return True

    def _check_mass_deletion_guard(
        self, pending_deletions: list[SyncEntry], tracked_files_before: int
    ) -> None:
        """Aborts remote deletions if a single sync pass attempts to delete too large a fraction of tracked files."""
        ratio_limit = self.config.max_remote_delete_ratio
        min_files = self.config.min_tracked_files_for_delete_guard
        if ratio_limit <= 0 or tracked_files_before < min_files:
            return
        planned_deleted_files = 0
        for entry in pending_deletions:
            if entry.is_dir:
                planned_deleted_files += self.state.count_files_in_subtree(entry.rel_path)
            else:
                planned_deleted_files += 1
        if planned_deleted_files <= 0:
            return
        delete_ratio = planned_deleted_files / tracked_files_before
        if delete_ratio >= ratio_limit:
            logger.error(
                "Mass-deletion circuit breaker tripped: remote sync attempted to delete %d of %d "
                "tracked files (%.1f%% >= %.1f%% threshold). Refusing local deletions to protect data; "
                "adjust SYNC_MAX_REMOTE_DELETE_RATIO if intentional.",
                planned_deleted_files,
                tracked_files_before,
                delete_ratio * 100.0,
                ratio_limit * 100.0,
            )
            raise WebDAVProtocolError(
                f"Mass-deletion circuit breaker tripped ({planned_deleted_files}/{tracked_files_before} tracked files)."
            )

    def _sync_remote_directory(self, rel_dir: str) -> tuple[bool, bool]:
        """Traverses a single dirty remote directory and only recurses into dirty children.

        Returns (has_deferred_deletions, has_child_errors).
        """
        self.stats.selective_folder_scans += 1
        dir_item, remote_children = self.client.propfind_depth1(rel_dir)

        local_dir = self.local_path_for(rel_dir)
        if rel_dir != "/" and self._is_symlink_or_inside_symlink(local_dir):
            logger.warning(
                "Skipping remote directory %s because local path is a symlink.",
                rel_dir,
            )
            return False, False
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
        has_deferred_deletions = False
        has_child_errors = False

        for child in remote_children:
            if self.config.is_ignored(child.rel_path):
                continue
            seen_remote_paths.add(child.rel_path)
            stored = stored_children.get(child.rel_path)

            if child.is_dir:
                child_local_dir = self.local_path_for(child.rel_path)
                if self._is_symlink_or_inside_symlink(child_local_dir):
                    logger.warning(
                        "Skipping remote directory %s because local path is a symlink.",
                        child.rel_path,
                    )
                    continue
                if (
                    stored is not None
                    and stored.is_dir
                    and stored.remote_etag
                    and child.etag
                    and stored.remote_etag == child.etag
                    and child_local_dir.is_dir()
                ):
                    self.stats.pruned_unchanged_dirs += 1
                    continue
                try:
                    child_deferred, child_errors = self._sync_remote_directory(child.rel_path)
                    if child_deferred:
                        has_deferred_deletions = True
                    if child_errors:
                        has_child_errors = True
                except Exception as exc:
                    if not self._is_isolatable_file_error(exc):
                        raise
                    self.stats.file_errors += 1
                    has_child_errors = True
                    logger.warning(
                        "Skipping remote directory %s due to isolated error: %s",
                        child.rel_path,
                        self._format_isolated_file_error(exc),
                    )
            else:
                try:
                    self._reconcile_remote_file(child, stored)
                except Exception as exc:
                    if not self._is_isolatable_file_error(exc):
                        raise
                    self.stats.file_errors += 1
                    has_child_errors = True
                    logger.warning(
                        "Skipping remote file %s due to isolated error: %s",
                        child.rel_path,
                        self._format_isolated_file_error(exc),
                    )

        # Handle items that existed in state DB under rel_dir but were deleted on remote
        for stored_path, stored_entry in stored_children.items():
            if stored_path in seen_remote_paths or self.config.is_ignored(stored_path):
                continue
            if self._pending_remote_deletions is not None:
                self._pending_remote_deletions.append(stored_entry)
                has_deferred_deletions = True
            else:
                try:
                    self._handle_remote_deletion(stored_entry)
                except Exception as exc:
                    if not self._is_isolatable_file_error(exc):
                        raise
                    self.stats.file_errors += 1
                    has_child_errors = True
                    logger.warning(
                        "Skipping failed local removal for remotely deleted path %s: %s",
                        stored_entry.rel_path,
                        self._format_isolated_file_error(exc),
                    )

        # Record the directory's current ETag only when all children succeeded (or defer until circuit breaker passes)
        if not has_child_errors:
            if has_deferred_deletions and self._deferred_dir_upserts is not None:
                self._deferred_dir_upserts[rel_dir] = (dir_item, local_dir)
            else:
                stat_mtime = local_dir.stat().st_mtime if local_dir.exists() else 0.0
                self.state.upsert(
                    rel_dir,
                    is_dir=True,
                    remote_etag=dir_item.etag,
                    remote_file_id=dir_item.file_id,
                    local_mtime=stat_mtime,
                    local_size=0,
                )
        return has_deferred_deletions, has_child_errors

    def _reconcile_remote_file(
        self, remote_item: RemoteItem, stored: SyncEntry | None
    ) -> None:
        local_file = self.local_path_for(remote_item.rel_path)
        if self._is_symlink_or_inside_symlink(local_file):
            logger.warning(
                "Skipping remote file %s because local path is a symlink.",
                remote_item.rel_path,
            )
            return
        if local_file.exists() and local_file.is_dir():
            self.suppress_local_path(remote_item.rel_path)
            shutil.rmtree(local_file, ignore_errors=True)
            self.state.remove_subtree(remote_item.rel_path)
            stored = None
        local_exists = local_file.exists() and local_file.is_file()

        if (
            stored is not None
            and not stored.is_dir
            and stored.remote_etag
            and remote_item.etag
            and stored.remote_etag == remote_item.etag
            and local_exists
        ):
            stat = local_file.stat()
            if not self._is_locally_modified(stat.st_mtime, stat.st_size, stored):
                return
            if not self.config.allows_local_to_remote:
                return
            # Remote did not change, but local file was modified -> upload local!
            self._upload_local_file(
                remote_item.rel_path,
                local_file,
                expected_etag=stored.remote_etag,
            )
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
            size_known = remote_item.size_known or remote_item.size > 0
            size_matches = size_known and stat.st_size == remote_item.size
            if size_matches or (not size_known and remote_item.checksum):
                checksum_match = self._local_file_matches_remote_checksum(
                    local_file, remote_item.checksum
                )
                is_identical = (
                    checksum_match
                    if checksum_match is not None
                    else (
                        size_matches
                        and stored is None
                        and abs(stat.st_mtime - remote_item.mtime) < 2.0
                    )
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
        return parse_remote_checksums(checksum_str)

    @classmethod
    def _local_file_matches_remote_checksum(
        cls, local_file: Path, remote_checksum_str: str | None
    ) -> bool | None:
        """
        Compares a local file against ownCloud/oCIS remote checksums (SHA256, SHA1, MD5, ADLER32).
        Returns True if identical, False if content differs, or None if no supported checksum is available.
        """
        return verify_file_checksum(local_file, remote_checksum_str)

    @staticmethod
    def _next_conflict_path_with_index(
        local_file: Path, timestamp: str, start_index: int = 1
    ) -> tuple[Path, int]:
        idx = max(1, start_index)
        while True:
            suffix_part = "" if idx == 1 else f" {idx}"
            candidate = local_file.with_name(
                f"{local_file.stem} (conflict {timestamp}{suffix_part}){local_file.suffix}"
            )
            if not candidate.exists():
                return candidate, idx
            idx += 1

    @classmethod
    def _next_conflict_path(cls, local_file: Path, timestamp: str, start_index: int = 1) -> Path:
        candidate, _ = cls._next_conflict_path_with_index(
            local_file, timestamp, start_index=start_index
        )
        return candidate

    def _upload_conflict_copy(
        self,
        conflict_rel: str,
        conflict_local: Path,
        orig_local: Path,
        timestamp: str,
        initial_index: int = 1,
    ) -> None:
        curr_rel = conflict_rel
        curr_local = conflict_local
        next_idx = max(2, initial_index + 1)
        for _attempt in range(20):
            try:
                stat = curr_local.stat()
                etag = self.client.upload_file(
                    curr_rel,
                    curr_local,
                    if_none_match="*" if self.config.allows_remote_to_local else None,
                )
                self.state.upsert(
                    curr_rel,
                    is_dir=False,
                    remote_etag=etag,
                    local_mtime=stat.st_mtime,
                    local_size=stat.st_size,
                )
                if self._remote_walk_uploaded_parents is not None:
                    self._remote_walk_uploaded_parents.add(StateDB.parent_of(curr_rel) or "/")
                self.stats.files_uploaded += 1
                logger.info("Uploaded conflict copy: %s (%d bytes)", curr_rel, stat.st_size)
                return
            except requests.HTTPError as exc:
                if (
                    exc.response is None
                    or exc.response.status_code != 412
                    or not self.config.allows_remote_to_local
                ):
                    self.unsuppress_local_path(curr_rel)
                    raise
                # Remote conflict copy with this exact name already exists; disambiguate locally and retry.
                self._batch_had_precondition_failure = True
                self._invalidate_ancestor_dir_etags(curr_rel)
                new_local, picked_idx = self._next_conflict_path_with_index(
                    orig_local, timestamp, start_index=next_idx
                )
                next_idx = picked_idx + 1
                new_rel = self.rel_path_for(new_local)
                if new_rel:
                    self.suppress_local_path(new_rel)
                curr_local.rename(new_local)
                curr_local = new_local
                curr_rel = new_rel or curr_rel
            except Exception:
                self.unsuppress_local_path(curr_rel)
                raise

        # Fallback if 20 remote conflict copies already existed in the exact same second:
        # use a unique random suffix with If-None-Match: * so we never overwrite another client's conflict copy.
        while True:
            token = uuid.uuid4().hex[:8]
            unique_local = orig_local.with_name(
                f"{orig_local.stem} (conflict {timestamp} {token}){orig_local.suffix}"
            )
            if not unique_local.exists():
                break
        unique_rel = self.rel_path_for(unique_local)
        if unique_rel:
            self.suppress_local_path(unique_rel)
        curr_local.rename(unique_local)
        curr_local = unique_local
        curr_rel = unique_rel or curr_rel
        try:
            stat = curr_local.stat()
            etag = self.client.upload_file(
                curr_rel,
                curr_local,
                if_none_match="*" if self.config.allows_remote_to_local else None,
            )
            self.state.upsert(
                curr_rel,
                is_dir=False,
                remote_etag=etag,
                local_mtime=stat.st_mtime,
                local_size=stat.st_size,
            )
            if self._remote_walk_uploaded_parents is not None:
                self._remote_walk_uploaded_parents.add(StateDB.parent_of(curr_rel) or "/")
            self.stats.files_uploaded += 1
            logger.info("Uploaded conflict copy: %s (%d bytes)", curr_rel, stat.st_size)
        except Exception:
            self.unsuppress_local_path(curr_rel)
            raise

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
                self._upload_local_file(remote_item.rel_path, local_file, force_overwrite=True)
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

        # Default: keep_both — preserve local copy under disambiguated conflict filename and upload it
        timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
        conflict_local, conflict_idx = self._next_conflict_path_with_index(local_file, timestamp)
        conflict_rel = self.rel_path_for(conflict_local)

        if conflict_rel:
            self.suppress_local_path(conflict_rel)
        try:
            shutil.copy2(local_file, conflict_local)
            # Download authoritative remote version to original path
            self._download_remote_file(remote_item, local_file)
        except Exception:
            if conflict_rel:
                self.unsuppress_local_path(conflict_rel)
            raise

        # Also upload the preserved conflict file so both copies exist on ownCloud and NAS
        if (
            self.config.allows_local_to_remote
            and conflict_rel
            and not self.config.is_ignored(conflict_rel)
        ):
            self._upload_conflict_copy(
                conflict_rel,
                conflict_local,
                local_file,
                timestamp,
                initial_index=conflict_idx,
            )

    def _download_remote_file(self, remote_item: RemoteItem, local_file: Path) -> None:
        expected_size = (
            remote_item.size if (remote_item.size_known or remote_item.size > 0) else None
        )
        with self.active_local_suppression(remote_item.rel_path):
            etag, local_mtime, local_size = self.client.download_file(
                remote_item.rel_path,
                local_file,
                expected_mtime=remote_item.mtime,
                expected_size=expected_size,
                expected_checksum=remote_item.checksum,
                expected_etag=remote_item.etag or None,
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
        if self._is_symlink_or_inside_symlink(local_target):
            logger.warning(
                "Skipping local removal of %s because local path is a symlink.",
                stored.rel_path,
            )
            self.state.remove_subtree(stored.rel_path)
            return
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
                    self._upload_local_file(stored.rel_path, local_target, is_new_file=True)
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
            failed_error: OSError | None = None
            for root_str, _dirs, files in os.walk(local_target, topdown=False, followlinks=False):
                root_path = Path(root_str)
                for fname in files:
                    fpath = root_path / fname
                    if fpath.is_symlink():
                        continue
                    frel = self.rel_path_for(fpath)
                    if frel is None or self.config.is_ignored(frel):
                        try:
                            fpath.unlink()
                        except OSError:
                            pass
                        continue
                    try:
                        fstat = fpath.stat()
                    except FileNotFoundError:
                        continue
                    except OSError as exc:
                        if failed_error is None:
                            failed_error = exc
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
                        except FileNotFoundError:
                            self.state.remove_subtree(frel)
                        except OSError as exc:
                            self.unsuppress_local_path(frel)
                            if failed_error is None:
                                failed_error = exc
                        else:
                            self.state.remove_subtree(frel)

                # Remove directory only if no preserved/unremovable local files remain inside it
                try:
                    is_empty = not any(root_path.iterdir())
                except FileNotFoundError:
                    is_empty = False
                except OSError as exc:
                    if failed_error is None:
                        failed_error = exc
                    is_empty = False
                if is_empty:
                    drel = self.rel_path_for(root_path)
                    if drel:
                        self.suppress_local_path(drel)
                    try:
                        root_path.rmdir()
                    except FileNotFoundError:
                        if drel and drel != stored.rel_path:
                            self.state.remove_subtree(drel)
                    except OSError as exc:
                        if drel:
                            self.unsuppress_local_path(drel)
                        if failed_error is None:
                            failed_error = exc
                    else:
                        if drel and drel != stored.rel_path:
                            self.state.remove_subtree(drel)

            if failed_error is None:
                self.state.remove_subtree(stored.rel_path)

            if preserved_files:
                if not self.config.allows_local_to_remote:
                    logger.info(
                        "Directory %s was deleted remotely; preserving %d locally modified/untracked file(s) without uploading (sync_direction=%s).",
                        stored.rel_path,
                        len(preserved_files),
                        self.config.sync_direction,
                    )
                    if failed_error is not None:
                        raise failed_error
                    return
                affected_parents: set[str] = set()
                for frel, fpath in sorted(preserved_files, key=lambda item: item[0]):
                    parent_rel = StateDB.parent_of(frel) or "/"
                    self._ensure_remote_dir_chain(parent_rel, affected_parents)
                    self._upload_local_file(frel, fpath, is_new_file=True)
                    affected_parents.add(parent_rel)
                if self._remote_walk_uploaded_parents is not None:
                    self._remote_walk_uploaded_parents.update(affected_parents)
                if failed_error is not None:
                    raise failed_error
                return

            if failed_error is not None:
                raise failed_error

            self.stats.remote_deletes_applied_locally += 1
            logger.info("Deleted local directory (removed on remote): %s", stored.rel_path)
            return

        self.suppress_local_path(stored.rel_path)
        try:
            local_target.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            self.unsuppress_local_path(stored.rel_path)
            raise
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
            self._batch_had_precondition_failure = False
            try:
                for rel_path in normalized:
                    if rel_path == "/" or self.is_local_path_suppressed(rel_path):
                        continue

                    local_target = self.local_path_for(rel_path)
                    if self._is_symlink_or_inside_symlink(local_target):
                        logger.debug("Skipping local symlink path: %s", rel_path)
                        continue
                    stored = self.state.get(rel_path)

                    try:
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
                                uploaded_cleanly = self._upload_local_file(
                                    rel_path,
                                    local_target,
                                    expected_etag=(
                                        stored.remote_etag
                                        if stored is not None and not stored.is_dir and stored.remote_etag
                                        else None
                                    ),
                                    is_new_file=(stored is None),
                                )
                                if uploaded_cleanly:
                                    affected_parents.add(parent)
                                actions_taken += 1
                        else:
                            # Local path was deleted
                            if stored is not None:
                                deleted_cleanly = self._delete_remote_for_local_removal(
                                    rel_path, stored, local_target, reason="removed locally"
                                )
                                if deleted_cleanly:
                                    parent = StateDB.parent_of(rel_path) or "/"
                                    affected_parents.add(parent)
                                actions_taken += 1
                    except Exception as exc:
                        if not self._is_isolatable_file_error(exc):
                            raise
                        self.stats.file_errors += 1
                        logger.warning(
                            "Skipping local path %s due to isolated error: %s",
                            rel_path,
                            self._format_isolated_file_error(exc),
                        )

                if affected_parents and not self._batch_had_precondition_failure:
                    self._refresh_ancestor_etags(affected_parents)
                    self.stats.last_sync_timestamp = time.time()
                elif actions_taken > 0:
                    self.stats.last_sync_timestamp = time.time()
            finally:
                self._batch_had_precondition_failure = False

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
            self._batch_had_precondition_failure = False
            try:
                actions = self._scan_local_subtree("/", affected_parents)
                # Also check if any tracked path was deleted locally while offline (shallowest first)
                tracked_paths = sorted(
                    self.state.all_entries().keys(),
                    key=lambda p: (p.count("/"), p),
                )
                for rel_path in tracked_paths:
                    if rel_path == "/" or self.config.is_ignored(rel_path):
                        continue
                    stored_entry = self.state.get(rel_path)
                    if stored_entry is None:
                        # Already removed as part of a deleted parent directory subtree
                        continue
                    local_target = self.local_path_for(rel_path)
                    if self._is_symlink_or_inside_symlink(local_target):
                        logger.debug("Skipping local symlink path during reconcile: %s", rel_path)
                        continue
                    if not local_target.exists():
                        try:
                            deleted_cleanly = self._delete_remote_for_local_removal(
                                rel_path, stored_entry, local_target, reason="removed offline locally"
                            )
                            if deleted_cleanly:
                                affected_parents.add(StateDB.parent_of(rel_path) or "/")
                            actions += 1
                        except Exception as exc:
                            if not self._is_isolatable_file_error(exc):
                                raise
                            self.stats.file_errors += 1
                            logger.warning(
                                "Skipping offline deletion push for %s due to isolated error: %s",
                                rel_path,
                                self._format_isolated_file_error(exc),
                            )

                if affected_parents and not self._batch_had_precondition_failure:
                    self._refresh_ancestor_etags(affected_parents)
            finally:
                self._batch_had_precondition_failure = False
            return actions

    def _scan_local_subtree(self, base_rel: str, affected_parents: set[str]) -> int:
        actions = 0
        base_local = self.local_path_for(base_rel)
        if (
            self._is_symlink_or_inside_symlink(base_local)
            or not base_local.exists()
            or not base_local.is_dir()
        ):
            return 0

        for root_str, dirs, files in os.walk(base_local, followlinks=False):
            root_path = Path(root_str)
            if self._is_symlink_or_inside_symlink(root_path):
                dirs[:] = []
                continue
            root_rel = self.rel_path_for(root_path)
            if root_rel is None or self.config.is_ignored(root_rel):
                dirs[:] = []
                continue

            # Prune ignored directories and symlinks in-place so os.walk never enters @eaDir, #recycle, or symlinks
            kept_dirs: list[str] = []
            for d in dirs:
                dir_local = root_path / d
                if dir_local.is_symlink():
                    logger.debug("Skipping symlinked directory: %s", dir_local)
                    continue
                dir_rel = f"{root_rel.rstrip('/')}/{d}" if root_rel != "/" else f"/{d}"
                if self.config.is_ignored(dir_rel):
                    continue
                kept_dirs.append(d)
            dirs[:] = kept_dirs

            for d in list(dirs):
                dir_rel = f"{root_rel.rstrip('/')}/{d}" if root_rel != "/" else f"/{d}"
                stored_dir = self.state.get(dir_rel)
                if stored_dir is None or not stored_dir.is_dir:
                    try:
                        self._ensure_remote_dir_chain(dir_rel, affected_parents)
                        actions += 1
                    except Exception as exc:
                        if not self._is_isolatable_file_error(exc):
                            raise
                        self.stats.file_errors += 1
                        logger.warning(
                            "Skipping remote directory creation for %s due to isolated error: %s",
                            dir_rel,
                            self._format_isolated_file_error(exc),
                        )
                        dirs.remove(d)

            for fname in files:
                file_local = root_path / fname
                if file_local.is_symlink():
                    logger.debug("Skipping symlinked file: %s", file_local)
                    continue
                file_rel = f"{root_rel.rstrip('/')}/{fname}" if root_rel != "/" else f"/{fname}"
                if self.config.is_ignored(file_rel):
                    continue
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
                try:
                    self._ensure_remote_dir_chain(parent, affected_parents)
                    uploaded_cleanly = self._upload_local_file(
                        file_rel,
                        file_local,
                        expected_etag=(
                            stored_file.remote_etag
                            if stored_file is not None and not stored_file.is_dir and stored_file.remote_etag
                            else None
                        ),
                        is_new_file=(stored_file is None),
                    )
                    if uploaded_cleanly:
                        affected_parents.add(parent)
                    actions += 1
                except Exception as exc:
                    if not self._is_isolatable_file_error(exc):
                        raise
                    self.stats.file_errors += 1
                    logger.warning(
                        "Skipping local file %s due to isolated error: %s",
                        file_rel,
                        self._format_isolated_file_error(exc),
                    )

        return actions

    def _ensure_remote_dir_chain(
        self, rel_dir: str, affected_parents: set[str], *, force: bool = False
    ) -> None:
        norm = SyncConfig.normalize_rel_path(rel_dir)
        if norm == "/":
            return
        parts = norm.lstrip("/").split("/")
        curr = ""
        for part in parts:
            curr = f"{curr}/{part}"
            stored = self.state.get(curr)
            if force or stored is None or not stored.is_dir:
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

    def _invalidate_ancestor_dir_etags(self, rel_path: str) -> None:
        """Clears cached ancestor directory ETags so the next remote sync checks concurrent siblings."""
        curr = StateDB.parent_of(rel_path)
        while curr is not None:
            if self.state.get(curr) is not None:
                self.state.update_etag(curr, "")
            curr = StateDB.parent_of(curr)

    def _handle_upload_precondition_failed(self, rel_path: str, local_file: Path) -> None:
        """Handles HTTP 412 Precondition Failed during two-way conditional upload."""
        logger.warning(
            "Remote file %s changed concurrently (HTTP 412 Precondition Failed); "
            "fetching current remote state for conflict resolution.",
            rel_path,
        )
        remote_item = self.client.propfind_depth0(rel_path)
        if remote_item is None:
            # Remote was deleted just before our conditional upload; re-upload local copy safely.
            self._upload_local_file(rel_path, local_file, force_overwrite=True)
            return
        if remote_item.is_dir:
            # Remote replaced the file with a directory; preserve local copy under a conflict name.
            self.stats.conflicts_resolved += 1
            timestamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
            conflict_local, conflict_idx = self._next_conflict_path_with_index(local_file, timestamp)
            conflict_rel = self.rel_path_for(conflict_local)
            if conflict_rel:
                self.suppress_local_path(conflict_rel)
            try:
                shutil.copy2(local_file, conflict_local)
                self.suppress_local_path(rel_path)
                try:
                    local_file.unlink()
                except OSError:
                    pass
                self._sync_remote_directory(rel_path)
            except Exception:
                if conflict_rel:
                    self.unsuppress_local_path(conflict_rel)
                raise
            if conflict_rel and not self.config.is_ignored(conflict_rel):
                self._upload_conflict_copy(
                    conflict_rel,
                    conflict_local,
                    local_file,
                    timestamp,
                    initial_index=conflict_idx,
                )
            return

        stat = local_file.stat()
        size_known = remote_item.size_known or remote_item.size > 0
        if (not size_known or stat.st_size == remote_item.size) and remote_item.checksum:
            checksum_match = self._local_file_matches_remote_checksum(
                local_file, remote_item.checksum
            )
            if checksum_match is True:
                self.state.upsert(
                    rel_path,
                    is_dir=False,
                    remote_etag=remote_item.etag,
                    remote_file_id=remote_item.file_id,
                    local_mtime=stat.st_mtime,
                    local_size=stat.st_size,
                )
                self.stats.files_linked_existing += 1
                logger.info(
                    "Linked identical file after HTTP 412 without conflict copy: %s",
                    rel_path,
                )
                return

        self._resolve_conflict(remote_item, local_file)

    def _delete_remote_for_local_removal(
        self,
        rel_path: str,
        stored: SyncEntry,
        local_target: Path,
        *,
        reason: str = "removed locally",
    ) -> bool:
        """
        Deletes a remote path in response to a local deletion.
        In two_way mode, sends If-Match so concurrent remote modifications are restored rather than lost.
        Returns True if the remote deletion succeeded cleanly, False if aborted due to HTTP 412.
        """
        if_match = (
            stored.remote_etag
            if self.config.allows_remote_to_local and stored.remote_etag
            else None
        )
        try:
            if if_match:
                self.client.delete(rel_path, if_match=if_match)
            else:
                self.client.delete(rel_path)
        except requests.HTTPError as exc:
            if (
                not self.config.allows_remote_to_local
                or exc.response is None
                or exc.response.status_code != 412
            ):
                raise
            self._batch_had_precondition_failure = True
            self._invalidate_ancestor_dir_etags(rel_path)
            logger.warning(
                "Remote path %s changed concurrently (HTTP 412 Precondition Failed); "
                "aborting local deletion push and restoring remote state.",
                rel_path,
            )
            remote_item = self.client.propfind_depth0(rel_path)
            if remote_item is None:
                self.state.remove_subtree(rel_path)
                return False
            if remote_item.is_dir:
                self._sync_remote_directory(rel_path)
            else:
                if stored.is_dir:
                    self._download_remote_file(remote_item, local_target)
                    downloaded_entry = self.state.get(rel_path)
                    self.state.remove_subtree(rel_path)
                    if downloaded_entry is not None:
                        self.state.upsert(
                            downloaded_entry.rel_path,
                            is_dir=False,
                            remote_etag=downloaded_entry.remote_etag,
                            remote_file_id=downloaded_entry.remote_file_id,
                            local_mtime=downloaded_entry.local_mtime,
                            local_size=downloaded_entry.local_size,
                        )
                else:
                    self._download_remote_file(remote_item, local_target)
            return False

        self.state.remove_subtree(rel_path)
        self.stats.local_deletes_pushed_remotely += 1
        logger.info("Deleted remote path (%s): %s", reason, rel_path)
        return True

    def _upload_local_file(
        self,
        rel_path: str,
        local_file: Path,
        *,
        expected_etag: str | None = None,
        is_new_file: bool = False,
        force_overwrite: bool = False,
        _retried_409: bool = False,
    ) -> bool:
        """
        Uploads a local file. In two_way mode (unless force_overwrite=True), uses WebDAV
        If-Match / If-None-Match conditional headers to prevent overwriting concurrent remote edits.
        Automatically recovers once from HTTP 409 Conflict by recreating missing remote parent folders.
        Returns True if uploaded cleanly without a 412 conflict, False if a 412 conflict was handled.
        """
        stat = local_file.stat()
        if_match: str | None = None
        if_none_match: str | None = None
        if self.config.allows_remote_to_local and not force_overwrite:
            if expected_etag:
                if_match = expected_etag
            elif is_new_file:
                if_none_match = "*"

        try:
            if if_match or if_none_match:
                etag = self.client.upload_file(
                    rel_path,
                    local_file,
                    if_match=if_match,
                    if_none_match=if_none_match,
                )
            else:
                etag = self.client.upload_file(rel_path, local_file)
        except requests.HTTPError as exc:
            status_code = exc.response.status_code if exc.response is not None else None
            if status_code == 409 and not _retried_409:
                parent = StateDB.parent_of(rel_path)
                if parent and parent != "/":
                    logger.warning(
                        "Remote parent collection missing for %s (HTTP 409 Conflict); "
                        "recreating parent chain and retrying upload once.",
                        rel_path,
                    )
                    # Do not refresh '/' ETag blindly when a remote parent vanished or collided
                    self._batch_had_precondition_failure = True
                    self._invalidate_ancestor_dir_etags(rel_path)
                    recovered_parents: set[str] = set()
                    self._ensure_remote_dir_chain(parent, recovered_parents, force=True)
                    # Re-invalidate ancestors after recreating intermediate dirs so sibling
                    # remote changes under them are still inspected on the next remote sync.
                    self._invalidate_ancestor_dir_etags(rel_path)
                    return self._upload_local_file(
                        rel_path,
                        local_file,
                        expected_etag=None,
                        is_new_file=True,
                        force_overwrite=force_overwrite,
                        _retried_409=True,
                    )
            if (
                not self.config.allows_remote_to_local
                or force_overwrite
                or status_code != 412
            ):
                raise
            self._batch_had_precondition_failure = True
            self._invalidate_ancestor_dir_etags(rel_path)
            self._handle_upload_precondition_failed(rel_path, local_file)
            return False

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
        return True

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
