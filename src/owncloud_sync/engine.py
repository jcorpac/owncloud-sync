from __future__ import annotations

import contextlib
import datetime as dt
import json
import logging
import os
import re
import shutil
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass, field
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

# HTTP status codes that may affect a single broken path on ownCloud/oCIS rather than
# the entire server. Unlike PERMANENT_FILE_HTTP_ERRORS, these remain retryable (never
# silently dropped), but healthy siblings in the same batch/walk still make progress up
# to MAX_CONSECUTIVE_DEFERRED_PATH_ERRORS consecutive failures.
RETRYABLE_SINGLE_PATH_HTTP_ERRORS = frozenset({404, 405, 500})
MAX_CONSECUTIVE_DEFERRED_PATH_ERRORS = 3
MAX_TRACKED_PATH_ERRORS = 100
MAX_RECENT_ERROR_HISTORY = 50


@dataclass
class PathErrorRecord:
    rel_path: str
    operation: str
    direction: str
    error: str
    status_code: int | None
    category: str
    hint: str
    first_seen_at: float
    last_seen_at: float
    count: int = 1
    retryable: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "path": self.rel_path,
            "operation": self.operation,
            "direction": self.direction,
            "status_code": self.status_code,
            "category": self.category,
            "retryable": self.retryable,
            "error": self.error,
            "hint": self.hint,
            "count": self.count,
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }


@dataclass
class PartialLocalBatchFailure:
    failed_paths: set[str]
    failed_moves: list[tuple[str, str]]
    succeeded_paths: set[str]
    had_successes: bool
    aborted_early: bool


@dataclass
class _DeferredBatchTracker:
    first_exc: requests.RequestException | None = None
    failed_paths: set[str] = field(default_factory=set)
    failed_moves: list[tuple[str, str]] = field(default_factory=list)
    consecutive: int = 0
    had_successes: bool = False
    aborted_early: bool = False

    def record_success(self) -> None:
        self.consecutive = 0
        self.had_successes = True

    def record_failure(
        self,
        exc: requests.RequestException,
        *,
        rel_path: str | None = None,
        move: tuple[str, str] | None = None,
    ) -> bool:
        if self.first_exc is None:
            self.first_exc = exc
        already_recorded = False
        if rel_path is not None:
            if rel_path in self.failed_paths:
                already_recorded = True
            else:
                self.failed_paths.add(rel_path)
        if move is not None:
            if move in self.failed_moves:
                already_recorded = True
            else:
                self.failed_moves.append(move)
        if not already_recorded:
            self.consecutive += 1
            if self.consecutive >= MAX_CONSECUTIVE_DEFERRED_PATH_ERRORS:
                self.aborted_early = True
        return self.aborted_early


@dataclass
class SyncStats:
    root_etag_checks: int = 0
    skipped_unchanged_roots: int = 0
    selective_folder_scans: int = 0
    pruned_unchanged_dirs: int = 0
    files_downloaded: int = 0
    files_uploaded: int = 0
    files_linked_existing: int = 0
    files_moved_locally: int = 0
    files_moved_remotely: int = 0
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
        self._suppressed_subtrees: dict[str, float] = {}
        self._active_suppressed_counts: dict[str, int] = {}
        self._last_suppression_prune: float = time.monotonic()
        self._remote_walk_uploaded_parents: set[str] | None = None
        self._pending_remote_deletions: list[SyncEntry] | None = None
        self._deferred_dir_upserts: dict[str, tuple[RemoteItem, Path]] | None = None
        self._remote_moved_old_paths: set[str] | None = None
        self._batch_had_precondition_failure: bool = False
        self._remote_walk_deferred: _DeferredBatchTracker | None = None
        self._last_partial_local_failure: PartialLocalBatchFailure | None = None
        self._path_errors_lock = threading.Lock()
        self._active_path_errors: dict[str, PathErrorRecord] = {}
        self._recent_error_history: deque[dict[str, object]] = deque(maxlen=MAX_RECENT_ERROR_HISTORY)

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
    def _is_retryable_single_path_error(exc: Exception) -> bool:
        """Returns True for retryable HTTP errors (404/405/500) that may be scoped to one path."""
        return (
            isinstance(exc, requests.HTTPError)
            and exc.response is not None
            and exc.response.status_code in RETRYABLE_SINGLE_PATH_HTTP_ERRORS
        )

    def consume_partial_local_failure(self) -> PartialLocalBatchFailure | None:
        """Returns and clears per-path failure details from the most recent sync_local_paths() call."""
        with self._sync_lock:
            partial = self._last_partial_local_failure
            self._last_partial_local_failure = None
            return partial

    @staticmethod
    def _sanitize_error_detail(text: str) -> str:
        """Redacts URLs, credentials, Space IDs, and user WebDAV roots, then truncates cleanly."""
        cleaned = re.sub(r"\s+(?:for|with)\s+url:\s+\S+", "", text, flags=re.IGNORECASE)
        cleaned = re.sub(r"(?:https?|wss?)://[^\s'\")]+", "<redacted-url>", cleaned, flags=re.IGNORECASE)
        cleaned = re.sub(r"/dav/spaces/[^\s'\"/]+", "/dav/spaces/<redacted>", cleaned)
        cleaned = re.sub(r"/remote\.php/dav/files/[^\s'\"/]+", "/remote.php/dav/files/<redacted>", cleaned)
        cleaned = re.sub(r"/remote\.php/dav/uploads/[^\s'\"/]+", "/remote.php/dav/uploads/<redacted>", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if len(cleaned) > 200:
            return cleaned[:197].rstrip() + "..."
        return cleaned

    @classmethod
    def _extract_http_error_detail(cls, response: object) -> str:
        """Extracts sanitized SabreDAV XML, JSON, or plain-text error detail from an HTTP response."""
        raw_body = getattr(response, "text", None)
        if not isinstance(raw_body, str) or not raw_body.strip():
            return ""
        stripped = raw_body.strip()[:8192]
        if stripped.startswith("<"):
            head = stripped[:64].lower()
            if "<!doctype html" in head or "<html" in head:
                return ""
            try:
                root = ET.fromstring(stripped)
            except ET.ParseError:
                return ""
            exc_name = ""
            msg = ""
            for elem in root.iter():
                tag = elem.tag.rsplit("}", 1)[-1].lower()
                text = (elem.text or "").strip()
                if not text:
                    continue
                if tag == "exception" and not exc_name:
                    exc_name = text
                elif tag == "message" and not msg:
                    msg = text
            combined = f"{exc_name}: {msg}" if (exc_name and msg) else (msg or exc_name)
            return cls._sanitize_error_detail(combined) if combined else ""
        if stripped.startswith("{"):
            try:
                data = json.loads(stripped)
            except ValueError:
                return ""
            if isinstance(data, dict):
                err_val = data.get("error")
                if isinstance(err_val, dict):
                    msg = str(err_val.get("message") or err_val.get("code") or "").strip()
                    return cls._sanitize_error_detail(msg) if msg else ""
                if isinstance(err_val, str) and err_val.strip():
                    return cls._sanitize_error_detail(err_val)
                msg_val = data.get("message")
                if isinstance(msg_val, str) and msg_val.strip():
                    return cls._sanitize_error_detail(msg_val)
            return ""
        return cls._sanitize_error_detail(stripped)

    @classmethod
    def _format_isolated_file_error(cls, exc: Exception) -> str:
        """Formats an isolated per-file error concisely without leaking credentials or full server URLs."""
        if isinstance(exc, requests.HTTPError) and exc.response is not None:
            reason = (exc.response.reason or "").strip()
            base = f"HTTP {exc.response.status_code} ({reason})" if reason else f"HTTP {exc.response.status_code}"
            detail = cls._extract_http_error_detail(exc.response)
            return f"{base} - {detail}" if detail else base
        text = cls._sanitize_error_detail(str(exc))
        return f"{type(exc).__name__}: {text}"

    @staticmethod
    def _troubleshooting_hint(exc: Exception) -> str:
        """Returns a concise, actionable troubleshooting hint for common sync failures."""
        if isinstance(exc, requests.HTTPError) and exc.response is not None:
            code = exc.response.status_code
            hints = {
                400: "Server rejected the request as malformed; check filename characters or path encoding.",
                401: "Authentication failed; verify OWNCLOUD_USERNAME and OWNCLOUD_PASSWORD / app token.",
                403: "Permission denied on server; check user/Space permissions or server security rules.",
                404: "Path or parent collection was not found on server; check if it was moved/deleted remotely.",
                405: "WebDAV method not allowed for this path; check if a file/folder type conflict exists.",
                409: "Server conflict (often missing parent folder or type mismatch); will retry parent creation.",
                412: "Remote ETag changed concurrently (conflict); will fetch remote state to resolve.",
                413: "File exceeds server/proxy upload size limit; adjust SYNC_UPLOAD_CHUNK_SIZE_MB or proxy client_max_body_size.",
                415: "Server rejected the media/content type for this file.",
                422: "Server validation failed (e.g., forbidden filename, symlink, or invalid metadata).",
                423: "File is locked on the server (WebDAV lock or open editor session); close remote lock and retry.",
                429: "Rate-limited by server or reverse proxy; backing off automatically.",
                500: "Server-side internal error for this path; check ownCloud/oCIS server logs for storage, permissions, or database errors.",
                502: "Reverse proxy bad gateway; check upstream ownCloud/oCIS server health.",
                503: "Server temporarily unavailable or in maintenance mode; will retry automatically.",
                504: "Gateway timeout; large file or slow server storage timed out.",
                507: "Insufficient storage quota or disk space on the ownCloud/oCIS server.",
            }
            return hints.get(code, f"Server returned HTTP {code}; check ownCloud/oCIS server logs.")
        if isinstance(exc, WebDAVProtocolError):
            return "WebDAV integrity/protocol check failed (size, checksum, or XML mismatch); will retry."
        if isinstance(exc, requests.Timeout):
            return "Request timed out; check network latency or increase OWNCLOUD_TIMEOUT_SEC."
        if isinstance(exc, requests.ConnectionError):
            return "Network connection to ownCloud failed; check DNS, TLS, and server reachability."
        if isinstance(exc, PermissionError):
            return "Local filesystem permission denied or file locked (e.g., by SMB client); check PUID/PGID and file locks."
        if isinstance(exc, OSError):
            return "Local NAS filesystem I/O error; check disk space, mount health, and permissions."
        return "Check container logs for details."

    def _record_path_error(
        self,
        rel_path: str,
        *,
        operation: str,
        direction: str,
        exc: Exception,
        category: str,
    ) -> PathErrorRecord:
        status_code = (
            exc.response.status_code
            if isinstance(exc, requests.HTTPError) and exc.response is not None
            else None
        )
        error_text = self._format_isolated_file_error(exc)
        hint = self._troubleshooting_hint(exc)
        retryable = category != "isolated"
        now = time.time()
        with self._path_errors_lock:
            existing = self._active_path_errors.get(rel_path)
            if existing is not None:
                existing.operation = operation
                existing.direction = direction
                existing.error = error_text
                existing.status_code = status_code
                existing.category = category
                existing.hint = hint
                existing.last_seen_at = now
                existing.count += 1
                existing.retryable = retryable
                record = existing
            else:
                if len(self._active_path_errors) >= MAX_TRACKED_PATH_ERRORS:
                    oldest_key = min(
                        self._active_path_errors,
                        key=lambda k: self._active_path_errors[k].last_seen_at,
                    )
                    del self._active_path_errors[oldest_key]
                record = PathErrorRecord(
                    rel_path=rel_path,
                    operation=operation,
                    direction=direction,
                    error=error_text,
                    status_code=status_code,
                    category=category,
                    hint=hint,
                    first_seen_at=now,
                    last_seen_at=now,
                    count=1,
                    retryable=retryable,
                )
                self._active_path_errors[rel_path] = record
            self._recent_error_history.append(
                {
                    "timestamp": now,
                    "path": rel_path,
                    "operation": operation,
                    "direction": direction,
                    "status_code": status_code,
                    "category": category,
                    "error": error_text,
                    "hint": hint,
                }
            )
        return record

    def _clear_path_error(self, rel_path: str) -> None:
        with self._path_errors_lock:
            self._active_path_errors.pop(rel_path, None)

    def active_error_count(self) -> int:
        with self._path_errors_lock:
            return len(self._active_path_errors)

    def get_active_errors_summary(self, *, limit: int = 20) -> list[dict[str, object]]:
        with self._path_errors_lock:
            records = sorted(
                self._active_path_errors.values(),
                key=lambda r: (-r.last_seen_at, r.rel_path),
            )
            return [r.to_dict() for r in records[:limit]]

    def get_error_report(self, *, max_active: int = 50, max_recent: int = 50) -> dict[str, object]:
        with self._path_errors_lock:
            records = sorted(
                self._active_path_errors.values(),
                key=lambda r: (-r.last_seen_at, r.rel_path),
            )
            active_count = len(self._active_path_errors)
            recent = list(reversed(self._recent_error_history))[:max_recent]
            return {
                "active_error_count": active_count,
                "active_errors": [r.to_dict() for r in records[:max_active]],
                "recent_errors": recent,
            }

    def _prune_expired_suppressions_locked(self, now: float) -> None:
        if (
            len(self._suppressed_paths) < 64
            and len(self._suppressed_subtrees) < 32
            and (now - self._last_suppression_prune) < 30.0
        ):
            return
        expired = [p for p, exp in self._suppressed_paths.items() if now > exp]
        for p in expired:
            del self._suppressed_paths[p]
        expired_subtrees = [p for p, exp in self._suppressed_subtrees.items() if now > exp]
        for p in expired_subtrees:
            del self._suppressed_subtrees[p]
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

    def suppress_local_subtree(self, rel_path: str, duration_sec: float = 5.0) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        now = time.monotonic()
        with self._suppressed_lock:
            self._prune_expired_suppressions_locked(now)
            self._suppressed_subtrees[norm] = now + duration_sec

    def unsuppress_local_subtree(self, rel_path: str) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        with self._suppressed_lock:
            self._suppressed_subtrees.pop(norm, None)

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
            if expiry is not None:
                if now <= expiry:
                    return True
                del self._suppressed_paths[norm]
            if self._suppressed_subtrees:
                expired_subtrees: list[str] = []
                matched = False
                for prefix, sub_expiry in self._suppressed_subtrees.items():
                    if now > sub_expiry:
                        expired_subtrees.append(prefix)
                    elif prefix == "/" or norm == prefix or norm.startswith(prefix + "/"):
                        matched = True
                for prefix in expired_subtrees:
                    del self._suppressed_subtrees[prefix]
                if matched:
                    return True
            return False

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
            self._remote_moved_old_paths = set()
            self._batch_had_precondition_failure = False
            self._remote_walk_deferred = _DeferredBatchTracker()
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
                            if self._is_isolatable_file_error(exc):
                                self.stats.file_errors += 1
                                has_walk_errors = True
                                rec = self._record_path_error(
                                    entry.rel_path,
                                    operation="local_remove",
                                    direction="remote_to_local",
                                    exc=exc,
                                    category="isolated",
                                )
                                logger.warning(
                                    "Skipping failed local removal for remotely deleted path %s: %s (%s)",
                                    entry.rel_path,
                                    rec.error,
                                    rec.hint,
                                )
                                anc = StateDB.parent_of(entry.rel_path)
                                while anc is not None:
                                    failed_deletion_ancestors.add(anc)
                                    anc = StateDB.parent_of(anc)
                            elif (
                                self._is_retryable_single_path_error(exc)
                                and self._remote_walk_deferred is not None
                            ):
                                has_walk_errors = True
                                rec = self._record_path_error(
                                    entry.rel_path,
                                    operation="local_remove",
                                    direction="remote_to_local",
                                    exc=exc,
                                    category="retryable",
                                )
                                logger.warning(
                                    "Remote deletion reconciliation failed on %s (%s); continuing healthy siblings. Hint: %s",
                                    entry.rel_path,
                                    rec.error,
                                    rec.hint,
                                )
                                anc = StateDB.parent_of(entry.rel_path)
                                while anc is not None:
                                    failed_deletion_ancestors.add(anc)
                                    anc = StateDB.parent_of(anc)
                                assert isinstance(exc, requests.RequestException)
                                if self._remote_walk_deferred.record_failure(
                                    exc, rel_path=entry.rel_path
                                ):
                                    raise
                            else:
                                rec = self._record_path_error(
                                    entry.rel_path,
                                    operation="local_remove",
                                    direction="remote_to_local",
                                    exc=exc,
                                    category="transient",
                                )
                                logger.warning(
                                    "Remote deletion reconciliation failed on %s (%s). Hint: %s",
                                    entry.rel_path,
                                    rec.error,
                                    rec.hint,
                                )
                                raise
                        else:
                            if self._remote_walk_deferred is not None:
                                self._remote_walk_deferred.record_success()
                if self._deferred_dir_upserts:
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
                        self._clear_path_error(rel_dir)
                if (
                    self._remote_walk_uploaded_parents
                    and not self._batch_had_precondition_failure
                    and not has_walk_errors
                ):
                    self._refresh_ancestor_etags(self._remote_walk_uploaded_parents)
                if (
                    self._remote_walk_deferred is not None
                    and self._remote_walk_deferred.first_exc is not None
                ):
                    raise self._remote_walk_deferred.first_exc
            finally:
                self._remote_walk_uploaded_parents = None
                self._pending_remote_deletions = None
                self._deferred_dir_upserts = None
                self._remote_moved_old_paths = None
                self._batch_had_precondition_failure = False
                self._remote_walk_deferred = None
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
                if stored is None and child.file_id:
                    moved_dir_etag_matched = self._try_apply_remote_dir_move(child, child_local_dir)
                    if moved_dir_etag_matched:
                        self.stats.pruned_unchanged_dirs += 1
                        continue
                    stored = self.state.get(child.rel_path)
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
                    elif self._remote_walk_deferred is not None:
                        self._remote_walk_deferred.record_success()
                except Exception as exc:
                    if self._is_isolatable_file_error(exc):
                        self.stats.file_errors += 1
                        has_child_errors = True
                        rec = self._record_path_error(
                            child.rel_path,
                            operation="propfind",
                            direction="remote_to_local",
                            exc=exc,
                            category="isolated",
                        )
                        logger.warning(
                            "Skipping remote directory %s due to isolated error: %s (%s)",
                            child.rel_path,
                            rec.error,
                            rec.hint,
                        )
                    elif (
                        self._is_retryable_single_path_error(exc)
                        and self._remote_walk_deferred is not None
                    ):
                        has_child_errors = True
                        rec = self._record_path_error(
                            child.rel_path,
                            operation="propfind",
                            direction="remote_to_local",
                            exc=exc,
                            category="retryable",
                        )
                        logger.warning(
                            "Remote sync failed on directory %s (%s); continuing healthy siblings. Hint: %s",
                            child.rel_path,
                            rec.error,
                            rec.hint,
                        )
                        assert isinstance(exc, requests.RequestException)
                        if self._remote_walk_deferred.record_failure(
                            exc, rel_path=child.rel_path
                        ):
                            raise
                    else:
                        if isinstance(exc, requests.RequestException):
                            rec = self._record_path_error(
                                child.rel_path,
                                operation="propfind",
                                direction="remote_to_local",
                                exc=exc,
                                category="transient",
                            )
                            logger.warning(
                                "Remote sync failed on directory %s (%s). Hint: %s",
                                child.rel_path,
                                rec.error,
                                rec.hint,
                            )
                        raise
            else:
                try:
                    self._reconcile_remote_file(child, stored)
                except Exception as exc:
                    if self._is_isolatable_file_error(exc):
                        self.stats.file_errors += 1
                        has_child_errors = True
                        rec = self._record_path_error(
                            child.rel_path,
                            operation="sync_file",
                            direction="remote_to_local",
                            exc=exc,
                            category="isolated",
                        )
                        logger.warning(
                            "Skipping remote file %s due to isolated error: %s (%s)",
                            child.rel_path,
                            rec.error,
                            rec.hint,
                        )
                    elif (
                        self._is_retryable_single_path_error(exc)
                        and self._remote_walk_deferred is not None
                    ):
                        has_child_errors = True
                        rec = self._record_path_error(
                            child.rel_path,
                            operation="sync_file",
                            direction="remote_to_local",
                            exc=exc,
                            category="retryable",
                        )
                        logger.warning(
                            "Remote sync failed on file %s (%s); continuing healthy siblings. Hint: %s",
                            child.rel_path,
                            rec.error,
                            rec.hint,
                        )
                        assert isinstance(exc, requests.RequestException)
                        if self._remote_walk_deferred.record_failure(
                            exc, rel_path=child.rel_path
                        ):
                            raise
                    else:
                        rec = self._record_path_error(
                            child.rel_path,
                            operation="sync_file",
                            direction="remote_to_local",
                            exc=exc,
                            category="transient",
                        )
                        logger.warning(
                            "Remote sync failed on file %s (%s). Hint: %s",
                            child.rel_path,
                            rec.error,
                            rec.hint,
                        )
                        raise
                else:
                    if self._remote_walk_deferred is not None:
                        self._remote_walk_deferred.record_success()

        # Handle items that existed in state DB under rel_dir but were deleted on remote
        for stored_path, stored_entry in stored_children.items():
            if stored_path in seen_remote_paths or self.config.is_ignored(stored_path):
                continue
            if (
                self._remote_moved_old_paths is not None
                and stored_path in self._remote_moved_old_paths
            ) or self.state.get(stored_path) is None:
                continue
            if self._pending_remote_deletions is not None:
                self._pending_remote_deletions.append(stored_entry)
                has_deferred_deletions = True
            else:
                try:
                    self._handle_remote_deletion(stored_entry)
                except Exception as exc:
                    if self._is_isolatable_file_error(exc):
                        self.stats.file_errors += 1
                        has_child_errors = True
                        rec = self._record_path_error(
                            stored_entry.rel_path,
                            operation="local_remove",
                            direction="remote_to_local",
                            exc=exc,
                            category="isolated",
                        )
                        logger.warning(
                            "Skipping failed local removal for remotely deleted path %s: %s (%s)",
                            stored_entry.rel_path,
                            rec.error,
                            rec.hint,
                        )
                    elif (
                        self._is_retryable_single_path_error(exc)
                        and self._remote_walk_deferred is not None
                    ):
                        has_child_errors = True
                        rec = self._record_path_error(
                            stored_entry.rel_path,
                            operation="local_remove",
                            direction="remote_to_local",
                            exc=exc,
                            category="retryable",
                        )
                        logger.warning(
                            "Remote deletion reconciliation failed on %s (%s); continuing healthy siblings. Hint: %s",
                            stored_entry.rel_path,
                            rec.error,
                            rec.hint,
                        )
                        assert isinstance(exc, requests.RequestException)
                        if self._remote_walk_deferred.record_failure(
                            exc, rel_path=stored_entry.rel_path
                        ):
                            raise
                    else:
                        rec = self._record_path_error(
                            stored_entry.rel_path,
                            operation="local_remove",
                            direction="remote_to_local",
                            exc=exc,
                            category="transient",
                        )
                        logger.warning(
                            "Remote deletion reconciliation failed on %s (%s). Hint: %s",
                            stored_entry.rel_path,
                            rec.error,
                            rec.hint,
                        )
                        raise
                else:
                    if self._remote_walk_deferred is not None:
                        self._remote_walk_deferred.record_success()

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
                self._clear_path_error(rel_dir)
        return has_deferred_deletions, has_child_errors

    @staticmethod
    def _is_same_file(path_a: Path, path_b: Path) -> bool:
        try:
            return os.path.samefile(path_a, path_b)
        except OSError:
            return False

    def _confirm_remote_path_absent_for_move(self, old_rel: str) -> bool:
        """Checks whether old_rel is gone on the remote server (already pending deletion or 404 on Depth:0)."""
        if self._pending_remote_deletions is not None:
            for pending in self._pending_remote_deletions:
                if pending.rel_path == old_rel or old_rel.startswith(pending.rel_path + "/"):
                    return True
        return self.client.propfind_depth0(old_rel) is None

    def _consume_pending_remote_deletion(self, old_rel: str, *, is_dir: bool) -> None:
        if self._remote_moved_old_paths is not None:
            self._remote_moved_old_paths.add(old_rel)
        if self._pending_remote_deletions is not None:
            if is_dir:
                self._pending_remote_deletions[:] = [
                    e
                    for e in self._pending_remote_deletions
                    if e.rel_path != old_rel and not e.rel_path.startswith(old_rel + "/")
                ]
            else:
                self._pending_remote_deletions[:] = [
                    e for e in self._pending_remote_deletions if e.rel_path != old_rel
                ]

    def _try_apply_remote_dir_move(self, remote_dir: RemoteItem, target_local_dir: Path) -> bool:
        """
        Detects a remote directory rename/move via oc:id and renames it locally instead of
        deleting and re-downloading all files inside. Returns True if moved AND ETag matches
        (allowing the caller to prune the entire moved subtree).
        """
        if not remote_dir.file_id or remote_dir.rel_path == "/":
            return False
        candidates = [
            c
            for c in self.state.get_by_file_id(remote_dir.file_id)
            if c.is_dir
            and c.rel_path != remote_dir.rel_path
            and c.rel_path != "/"
            and not remote_dir.rel_path.startswith(c.rel_path + "/")
            and not c.rel_path.startswith(remote_dir.rel_path + "/")
        ]
        if len(candidates) != 1:
            return False
        old_entry = candidates[0]
        old_local_dir = self.local_path_for(old_entry.rel_path)
        if (
            self._is_symlink_or_inside_symlink(old_local_dir)
            or self._is_symlink_or_inside_symlink(target_local_dir)
            or not old_local_dir.is_dir()
        ):
            return False
        if target_local_dir.exists() and not self._is_same_file(old_local_dir, target_local_dir):
            return False
        if not self._confirm_remote_path_absent_for_move(old_entry.rel_path):
            return False

        self.suppress_local_subtree(old_entry.rel_path)
        self.suppress_local_subtree(remote_dir.rel_path)
        try:
            target_local_dir.parent.mkdir(parents=True, exist_ok=True)
            os.rename(old_local_dir, target_local_dir)
        except OSError as exc:
            self.unsuppress_local_subtree(old_entry.rel_path)
            self.unsuppress_local_subtree(remote_dir.rel_path)
            logger.debug(
                "Local rename optimization skipped for directory %s -> %s (%s); falling back.",
                old_entry.rel_path,
                remote_dir.rel_path,
                exc,
            )
            return False

        new_mtime = target_local_dir.stat().st_mtime if target_local_dir.exists() else 0.0
        etag_matched = bool(
            old_entry.remote_etag and remote_dir.etag and old_entry.remote_etag == remote_dir.etag
        )
        self.state.rename_subtree(
            old_entry.rel_path,
            remote_dir.rel_path,
            new_etag=remote_dir.etag if etag_matched else None,
            new_mtime=new_mtime,
        )
        self._consume_pending_remote_deletion(old_entry.rel_path, is_dir=True)
        self._clear_path_error(old_entry.rel_path)
        self._clear_path_error(remote_dir.rel_path)
        self.stats.files_moved_locally += 1
        logger.info(
            "Applied remote directory move locally (0 downloads): %s -> %s",
            old_entry.rel_path,
            remote_dir.rel_path,
        )
        return etag_matched

    def _try_apply_remote_file_move(self, remote_item: RemoteItem, local_target: Path) -> bool:
        """
        Detects a remote file rename/move via oc:id and moves the local file in place
        without re-downloading when content is verified unchanged.
        """
        if not remote_item.file_id or remote_item.is_dir:
            return False
        candidates = [
            c
            for c in self.state.get_by_file_id(remote_item.file_id)
            if not c.is_dir and c.rel_path != remote_item.rel_path
        ]
        if len(candidates) != 1:
            return False
        old_entry = candidates[0]
        old_local = self.local_path_for(old_entry.rel_path)
        if (
            self._is_symlink_or_inside_symlink(old_local)
            or self._is_symlink_or_inside_symlink(local_target)
            or not old_local.exists()
            or not old_local.is_file()
        ):
            return False
        if local_target.exists() and not self._is_same_file(old_local, local_target):
            return False

        try:
            old_stat = old_local.stat()
        except OSError:
            return False
        if self._is_locally_modified(old_stat.st_mtime, old_stat.st_size, old_entry):
            return False

        size_known = remote_item.size_known or remote_item.size > 0
        if size_known and old_stat.st_size != remote_item.size:
            return False

        content_verified = False
        if remote_item.etag and old_entry.remote_etag and remote_item.etag == old_entry.remote_etag:
            content_verified = True
        elif remote_item.checksum:
            content_verified = (
                self._local_file_matches_remote_checksum(old_local, remote_item.checksum) is True
            )
        if not content_verified:
            return False

        if not self._confirm_remote_path_absent_for_move(old_entry.rel_path):
            return False

        self.suppress_local_path(old_entry.rel_path)
        self.suppress_local_path(remote_item.rel_path)
        try:
            local_target.parent.mkdir(parents=True, exist_ok=True)
            os.rename(old_local, local_target)
        except OSError as exc:
            self.unsuppress_local_path(old_entry.rel_path)
            self.unsuppress_local_path(remote_item.rel_path)
            logger.debug(
                "Local rename optimization skipped for file %s -> %s (%s); falling back to download.",
                old_entry.rel_path,
                remote_item.rel_path,
                exc,
            )
            return False

        new_stat = local_target.stat()
        self.state.rename_subtree(
            old_entry.rel_path,
            remote_item.rel_path,
            new_etag=remote_item.etag,
            new_mtime=new_stat.st_mtime,
        )
        self._consume_pending_remote_deletion(old_entry.rel_path, is_dir=False)
        self._clear_path_error(old_entry.rel_path)
        self._clear_path_error(remote_item.rel_path)
        self.stats.files_moved_locally += 1
        logger.info(
            "Applied remote file move locally (0 downloads): %s -> %s",
            old_entry.rel_path,
            remote_item.rel_path,
        )
        return True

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
        if stored is None and remote_item.file_id:
            if self._try_apply_remote_file_move(remote_item, local_file):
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
                self._clear_path_error(remote_item.rel_path)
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
                    self._clear_path_error(remote_item.rel_path)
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
        self._clear_path_error(remote_item.rel_path)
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
            self._clear_path_error(stored.rel_path)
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
            self._clear_path_error(stored.rel_path)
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
        self._clear_path_error(stored.rel_path)
        self.stats.remote_deletes_applied_locally += 1
        logger.info("Deleted local path (removed on remote): %s", stored.rel_path)

    def sync_local_paths(
        self,
        rel_paths: set[str] | list[str],
        *,
        moves: list[tuple[str, str]] | None = None,
    ) -> int:
        """
        Pushes a set of debounced local paths and paired renames/moves (from inotify) to ownCloud
        and refreshes ancestor folder ETags so no redundant tree crawl occurs.
        """
        with self._sync_lock:
            self._last_partial_local_failure = None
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

            normalized_moves: list[tuple[str, str]] = []
            seen_moves: set[tuple[str, str]] = set()
            for raw_src, raw_dst in moves or ():
                if not raw_src or not raw_dst:
                    continue
                src_norm = SyncConfig.normalize_rel_path(raw_src)
                dst_norm = SyncConfig.normalize_rel_path(raw_dst)
                pair = (src_norm, dst_norm)
                if pair not in seen_moves:
                    seen_moves.add(pair)
                    normalized_moves.append(pair)
            normalized_moves.sort(
                key=lambda pair: (pair[0].count("/"), pair[1].count("/"), pair[0], pair[1])
            )

            path_set = {
                SyncConfig.normalize_rel_path(p)
                for p in rel_paths
                if p and not self.config.is_ignored(p)
            }
            if not path_set and not normalized_moves:
                return 0

            affected_parents: set[str] = set()
            actions_taken = 0
            moved_src_paths: set[str] = set()
            moved_dir_dsts: set[str] = set()
            fallback_move_dst_for_src: dict[str, str] = {}
            tracker = _DeferredBatchTracker()
            succeeded_paths: set[str] = set()
            deferred_move_blocked_paths: set[str] = set()
            self._batch_had_precondition_failure = False
            try:
                for move_idx in range(len(normalized_moves)):
                    src_rel, dst_rel = normalized_moves[move_idx]
                    src_ignored = src_rel == "/" or self.config.is_ignored(src_rel)
                    dst_ignored = dst_rel == "/" or self.config.is_ignored(dst_rel)
                    if src_ignored or dst_ignored:
                        if not src_ignored:
                            path_set.add(src_rel)
                        if not dst_ignored:
                            path_set.add(dst_rel)
                        continue
                    if (
                        src_rel == dst_rel
                        or self.is_local_path_suppressed(src_rel)
                        or self.is_local_path_suppressed(dst_rel)
                    ):
                        continue
                    if dst_rel.startswith(src_rel + "/") or src_rel.startswith(dst_rel + "/"):
                        path_set.add(src_rel)
                        path_set.add(dst_rel)
                        continue

                    local_src = self.local_path_for(src_rel)
                    local_dst = self.local_path_for(dst_rel)
                    if self._is_symlink_or_inside_symlink(local_src) or self._is_symlink_or_inside_symlink(local_dst):
                        logger.debug("Skipping local symlink move: %s -> %s", src_rel, dst_rel)
                        continue

                    stored_src = self.state.get(src_rel)
                    stored_dst = self.state.get(dst_rel)
                    src_absent_or_same = (not local_src.exists()) or (
                        local_dst.exists() and self._is_same_file(local_src, local_dst)
                    )
                    if (
                        stored_src is None
                        or stored_dst is not None
                        or not src_absent_or_same
                        or not local_dst.exists()
                        or stored_src.is_dir != local_dst.is_dir()
                    ):
                        path_set.add(src_rel)
                        path_set.add(dst_rel)
                        continue

                    try:
                        dst_parent = StateDB.parent_of(dst_rel) or "/"
                        src_parent = StateDB.parent_of(src_rel) or "/"
                        self._ensure_remote_dir_chain(dst_parent, affected_parents)
                        if_match = (
                            stored_src.remote_etag
                            if self.config.allows_remote_to_local and stored_src.remote_etag
                            else None
                        )
                        try:
                            new_etag = self.client.move(
                                src_rel,
                                dst_rel,
                                overwrite=False,
                                if_match=if_match,
                            )
                        except requests.HTTPError as move_exc:
                            move_code = (
                                move_exc.response.status_code
                                if move_exc.response is not None
                                else None
                            )
                            if move_code == 409 and dst_parent != "/":
                                self._batch_had_precondition_failure = True
                                self._invalidate_ancestor_dir_etags(src_rel)
                                self._invalidate_ancestor_dir_etags(dst_rel)
                                logger.warning(
                                    "WebDAV MOVE %s -> %s returned HTTP 409 (missing remote parent %s); "
                                    "recreating destination parent chain and retrying once.",
                                    src_rel,
                                    dst_rel,
                                    dst_parent,
                                )
                                self._ensure_remote_dir_chain(dst_parent, affected_parents, force=True)
                                self._invalidate_ancestor_dir_etags(dst_rel)
                                new_etag = self.client.move(
                                    src_rel,
                                    dst_rel,
                                    overwrite=False,
                                    if_match=if_match,
                                )
                            else:
                                raise
                        self.state.rename_subtree(
                            src_rel,
                            dst_rel,
                            new_etag=new_etag or None,
                        )
                        affected_parents.add(src_parent)
                        affected_parents.add(dst_parent)
                        moved_src_paths.discard(dst_rel)
                        moved_src_paths.add(src_rel)
                        if stored_src.is_dir:
                            src_prefix = src_rel + "/"
                            path_set = {
                                (dst_rel + p[len(src_rel) :]) if p.startswith(src_prefix) else p
                                for p in path_set
                            }
                            for next_idx in range(move_idx + 1, len(normalized_moves)):
                                m_src, m_dst = normalized_moves[next_idx]
                                if m_src.startswith(src_prefix):
                                    m_src = dst_rel + m_src[len(src_rel) :]
                                if m_dst.startswith(src_prefix):
                                    m_dst = dst_rel + m_dst[len(src_rel) :]
                                normalized_moves[next_idx] = (m_src, m_dst)
                            moved_dir_dsts = {
                                (dst_rel + d[len(src_rel) :]) if d.startswith(src_prefix) else d
                                for d in moved_dir_dsts
                            }
                            moved_dir_dsts.add(dst_rel)
                        path_set.add(dst_rel)
                        tracker.record_success()
                        self._clear_path_error(src_rel)
                        self._clear_path_error(dst_rel)
                        self._clear_path_error(f"{src_rel} -> {dst_rel}")
                        self.stats.files_moved_remotely += 1
                        actions_taken += 1
                        logger.info("Moved remote path via WebDAV MOVE: %s -> %s", src_rel, dst_rel)
                    except requests.HTTPError as exc:
                        code = exc.response.status_code if exc.response is not None else None
                        if code in (404, 405, 409, 412, 501):
                            if code in (404, 409, 412):
                                self._batch_had_precondition_failure = True
                                self._invalidate_ancestor_dir_etags(src_rel)
                                self._invalidate_ancestor_dir_etags(dst_rel)
                            logger.warning(
                                "WebDAV MOVE %s -> %s returned HTTP %s; falling back to upload/delete.",
                                src_rel,
                                dst_rel,
                                code,
                            )
                            path_set.add(src_rel)
                            path_set.add(dst_rel)
                            fallback_move_dst_for_src[src_rel] = dst_rel
                        elif self._is_isolatable_file_error(exc):
                            self.stats.file_errors += 1
                            rec = self._record_path_error(
                                f"{src_rel} -> {dst_rel}",
                                operation="move",
                                direction="local_to_remote",
                                exc=exc,
                                category="isolated",
                            )
                            logger.warning(
                                "Skipping local move %s -> %s due to isolated error: %s (%s)",
                                src_rel,
                                dst_rel,
                                rec.error,
                                rec.hint,
                            )
                        elif self._is_retryable_single_path_error(exc):
                            rec = self._record_path_error(
                                f"{src_rel} -> {dst_rel}",
                                operation="move",
                                direction="local_to_remote",
                                exc=exc,
                                category="retryable",
                            )
                            logger.warning(
                                "Local move %s -> %s failed (%s); will retry without blocking healthy files. Hint: %s",
                                src_rel,
                                dst_rel,
                                rec.error,
                                rec.hint,
                            )
                            deferred_move_blocked_paths.add(src_rel)
                            deferred_move_blocked_paths.add(dst_rel)
                            if tracker.record_failure(exc, move=(src_rel, dst_rel)):
                                break
                        else:
                            rec = self._record_path_error(
                                f"{src_rel} -> {dst_rel}",
                                operation="move",
                                direction="local_to_remote",
                                exc=exc,
                                category="transient",
                            )
                            logger.warning(
                                "Local move %s -> %s failed (%s). Hint: %s",
                                src_rel,
                                dst_rel,
                                rec.error,
                                rec.hint,
                            )
                            raise
                    except Exception as exc:
                        if not self._is_isolatable_file_error(exc):
                            rec = self._record_path_error(
                                f"{src_rel} -> {dst_rel}",
                                operation="move",
                                direction="local_to_remote",
                                exc=exc,
                                category="transient",
                            )
                            logger.warning(
                                "Local move %s -> %s failed (%s). Hint: %s",
                                src_rel,
                                dst_rel,
                                rec.error,
                                rec.hint,
                            )
                            raise
                        self.stats.file_errors += 1
                        rec = self._record_path_error(
                            f"{src_rel} -> {dst_rel}",
                            operation="move",
                            direction="local_to_remote",
                            exc=exc,
                            category="isolated",
                        )
                        logger.warning(
                            "Skipping local move %s -> %s due to isolated error: %s (%s)",
                            src_rel,
                            dst_rel,
                            rec.error,
                            rec.hint,
                        )

                # Reconcile tracked descendants inside moved directories that were deleted locally
                # before/alongside the directory rename so no stale zombies remain on remote.
                for moved_dst in moved_dir_dsts:
                    for entry in self.state.get_subtree(moved_dst):
                        if (
                            entry.rel_path == moved_dst
                            or self.config.is_ignored(entry.rel_path)
                            or self.is_local_path_suppressed(entry.rel_path)
                        ):
                            continue
                        entry_local = self.local_path_for(entry.rel_path)
                        if (
                            not self._is_symlink_or_inside_symlink(entry_local)
                            and not entry_local.exists()
                        ):
                            path_set.add(entry.rel_path)

                normalized = (
                    []
                    if tracker.aborted_early
                    else sorted(
                        (
                            p
                            for p in path_set
                            if p not in moved_src_paths and p not in deferred_move_blocked_paths
                        ),
                        key=lambda p: (0 if self.local_path_for(p).exists() else 1, p.count("/"), p),
                    )
                )
                failed_paths: set[str] = set()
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
                                    tracker.record_success()
                                # Also scan inside newly created/moved local directory for files
                                errors_before = self.stats.file_errors
                                deferred_before = len(tracker.failed_paths)
                                actions_before_scan = actions_taken
                                actions_taken += self._scan_local_subtree(
                                    rel_path,
                                    affected_parents,
                                    deferred_tracker=tracker,
                                )
                                if len(tracker.failed_paths) > deferred_before:
                                    failed_paths.add(rel_path)
                                elif self.stats.file_errors == errors_before:
                                    succeeded_paths.add(rel_path)
                                    if actions_taken > actions_before_scan:
                                        tracker.record_success()
                                else:
                                    failed_paths.add(rel_path)
                                if tracker.aborted_early:
                                    break
                            elif local_target.is_file():
                                stat = local_target.stat()
                                if (
                                    stored is not None
                                    and not stored.is_dir
                                    and not self._is_locally_modified(stat.st_mtime, stat.st_size, stored)
                                ):
                                    succeeded_paths.add(rel_path)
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
                                succeeded_paths.add(rel_path)
                                tracker.record_success()
                                actions_taken += 1
                        else:
                            # Local path was deleted
                            failed_dst = next(
                                (
                                    f_dst
                                    for f_src, f_dst in fallback_move_dst_for_src.items()
                                    if f_dst in failed_paths
                                    and (rel_path == f_src or rel_path.startswith(f_src + "/"))
                                ),
                                None,
                            )
                            if failed_dst is not None:
                                logger.warning(
                                    "Preserving remote source %s because fallback upload/create of %s failed.",
                                    rel_path,
                                    failed_dst,
                                )
                                continue
                            if stored is not None:
                                deleted_cleanly = self._delete_remote_for_local_removal(
                                    rel_path, stored, local_target, reason="removed locally"
                                )
                                if deleted_cleanly:
                                    parent = StateDB.parent_of(rel_path) or "/"
                                    affected_parents.add(parent)
                                if rel_path in fallback_move_dst_for_src:
                                    self._clear_path_error(
                                        f"{rel_path} -> {fallback_move_dst_for_src[rel_path]}"
                                    )
                                succeeded_paths.add(rel_path)
                                tracker.record_success()
                                actions_taken += 1
                            else:
                                self._clear_path_error(rel_path)
                                if rel_path in fallback_move_dst_for_src:
                                    self._clear_path_error(
                                        f"{rel_path} -> {fallback_move_dst_for_src[rel_path]}"
                                    )
                    except Exception as exc:
                        if local_target.exists():
                            op_name = "mkcol" if local_target.is_dir() else "upload"
                        else:
                            op_name = "delete"
                        if self._is_isolatable_file_error(exc):
                            failed_paths.add(rel_path)
                            self.stats.file_errors += 1
                            rec = self._record_path_error(
                                rel_path,
                                operation=op_name,
                                direction="local_to_remote",
                                exc=exc,
                                category="isolated",
                            )
                            logger.warning(
                                "Skipping local path %s due to isolated error: %s (%s)",
                                rel_path,
                                rec.error,
                                rec.hint,
                            )
                        elif self._is_retryable_single_path_error(exc):
                            failed_paths.add(rel_path)
                            rec = self._record_path_error(
                                rel_path,
                                operation=op_name,
                                direction="local_to_remote",
                                exc=exc,
                                category="retryable",
                            )
                            logger.warning(
                                "Local sync failed on %s (%s); will retry without blocking healthy files. Hint: %s",
                                rel_path,
                                rec.error,
                                rec.hint,
                            )
                            assert isinstance(exc, requests.RequestException)
                            if tracker.record_failure(exc, rel_path=rel_path):
                                break
                        else:
                            rec = self._record_path_error(
                                rel_path,
                                operation=op_name,
                                direction="local_to_remote",
                                exc=exc,
                                category="transient",
                            )
                            logger.warning(
                                "Local sync failed on %s (%s). Hint: %s",
                                rel_path,
                                rec.error,
                                rec.hint,
                            )
                            raise

                if (
                    affected_parents
                    and not self._batch_had_precondition_failure
                    and not tracker.aborted_early
                ):
                    if tracker.first_exc is not None:
                        try:
                            self._refresh_ancestor_etags(affected_parents)
                        except requests.RequestException:
                            pass
                    else:
                        self._refresh_ancestor_etags(affected_parents)
                if actions_taken > 0:
                    self.stats.last_sync_timestamp = time.time()
                if tracker.first_exc is not None:
                    self._last_partial_local_failure = PartialLocalBatchFailure(
                        failed_paths=set(tracker.failed_paths),
                        failed_moves=list(tracker.failed_moves),
                        succeeded_paths=set(succeeded_paths),
                        had_successes=tracker.had_successes,
                        aborted_early=tracker.aborted_early,
                    )
                    raise tracker.first_exc
            finally:
                self._batch_had_precondition_failure = False

            return actions_taken

    def reconcile_local_untracked(self, *, skip_paths: set[str] | None = None) -> int:
        """One-time startup check for local files modified or added while the container was stopped."""
        with self._sync_lock:
            self._last_partial_local_failure = None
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
            tracker = _DeferredBatchTracker()
            succeeded_paths: set[str] = set()
            skip_set = skip_paths or set()
            self._batch_had_precondition_failure = False
            try:
                actions = self._scan_local_subtree(
                    "/",
                    affected_parents,
                    deferred_tracker=tracker,
                    skip_paths=skip_set,
                )
                # Also check if any tracked path was deleted locally while offline (shallowest first)
                tracked_paths = (
                    []
                    if tracker.aborted_early
                    else sorted(
                        self.state.all_entries().keys(),
                        key=lambda p: (p.count("/"), p),
                    )
                )
                for rel_path in tracked_paths:
                    if rel_path == "/" or rel_path in skip_set or self.config.is_ignored(rel_path):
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
                            succeeded_paths.add(rel_path)
                            tracker.record_success()
                            actions += 1
                        except Exception as exc:
                            if self._is_isolatable_file_error(exc):
                                self.stats.file_errors += 1
                                rec = self._record_path_error(
                                    rel_path,
                                    operation="delete",
                                    direction="local_to_remote",
                                    exc=exc,
                                    category="isolated",
                                )
                                logger.warning(
                                    "Skipping offline deletion push for %s due to isolated error: %s (%s)",
                                    rel_path,
                                    rec.error,
                                    rec.hint,
                                )
                            elif self._is_retryable_single_path_error(exc):
                                rec = self._record_path_error(
                                    rel_path,
                                    operation="delete",
                                    direction="local_to_remote",
                                    exc=exc,
                                    category="retryable",
                                )
                                logger.warning(
                                    "Offline deletion push failed on %s (%s); will retry without blocking healthy files. Hint: %s",
                                    rel_path,
                                    rec.error,
                                    rec.hint,
                                )
                                assert isinstance(exc, requests.RequestException)
                                if tracker.record_failure(exc, rel_path=rel_path):
                                    break
                            else:
                                rec = self._record_path_error(
                                    rel_path,
                                    operation="delete",
                                    direction="local_to_remote",
                                    exc=exc,
                                    category="transient",
                                )
                                logger.warning(
                                    "Offline deletion push failed on %s (%s). Hint: %s",
                                    rel_path,
                                    rec.error,
                                    rec.hint,
                                )
                                raise

                if (
                    affected_parents
                    and not self._batch_had_precondition_failure
                    and not tracker.aborted_early
                ):
                    if tracker.first_exc is not None:
                        try:
                            self._refresh_ancestor_etags(affected_parents)
                        except requests.RequestException:
                            pass
                    else:
                        self._refresh_ancestor_etags(affected_parents)
                if tracker.first_exc is not None:
                    self._last_partial_local_failure = PartialLocalBatchFailure(
                        failed_paths=set(tracker.failed_paths),
                        failed_moves=list(tracker.failed_moves),
                        succeeded_paths=set(succeeded_paths),
                        had_successes=tracker.had_successes,
                        aborted_early=tracker.aborted_early,
                    )
                    raise tracker.first_exc
            finally:
                self._batch_had_precondition_failure = False
            return actions

    def _scan_local_subtree(
        self,
        base_rel: str,
        affected_parents: set[str],
        *,
        deferred_tracker: _DeferredBatchTracker | None = None,
        skip_paths: set[str] | None = None,
    ) -> int:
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
                if (
                    (skip_paths and dir_rel in skip_paths)
                    or (deferred_tracker is not None and dir_rel in deferred_tracker.failed_paths)
                ):
                    dirs.remove(d)
                    continue
                stored_dir = self.state.get(dir_rel)
                if stored_dir is None or not stored_dir.is_dir:
                    try:
                        self._ensure_remote_dir_chain(dir_rel, affected_parents)
                        if deferred_tracker is not None:
                            deferred_tracker.record_success()
                        actions += 1
                    except Exception as exc:
                        if self._is_isolatable_file_error(exc):
                            self.stats.file_errors += 1
                            rec = self._record_path_error(
                                dir_rel,
                                operation="mkcol",
                                direction="local_to_remote",
                                exc=exc,
                                category="isolated",
                            )
                            logger.warning(
                                "Skipping remote directory creation for %s due to isolated error: %s (%s)",
                                dir_rel,
                                rec.error,
                                rec.hint,
                            )
                            dirs.remove(d)
                        elif (
                            deferred_tracker is not None
                            and self._is_retryable_single_path_error(exc)
                        ):
                            rec = self._record_path_error(
                                dir_rel,
                                operation="mkcol",
                                direction="local_to_remote",
                                exc=exc,
                                category="retryable",
                            )
                            logger.warning(
                                "Local sync failed on %s (%s); will retry without blocking healthy files. Hint: %s",
                                dir_rel,
                                rec.error,
                                rec.hint,
                            )
                            dirs.remove(d)
                            assert isinstance(exc, requests.RequestException)
                            if deferred_tracker.record_failure(exc, rel_path=dir_rel):
                                return actions
                        else:
                            rec = self._record_path_error(
                                dir_rel,
                                operation="mkcol",
                                direction="local_to_remote",
                                exc=exc,
                                category="transient",
                            )
                            logger.warning(
                                "Remote directory creation failed on %s (%s). Hint: %s",
                                dir_rel,
                                rec.error,
                                rec.hint,
                            )
                            raise

            for fname in files:
                file_local = root_path / fname
                if file_local.is_symlink():
                    logger.debug("Skipping symlinked file: %s", file_local)
                    continue
                file_rel = f"{root_rel.rstrip('/')}/{fname}" if root_rel != "/" else f"/{fname}"
                if (
                    self.config.is_ignored(file_rel)
                    or (skip_paths and file_rel in skip_paths)
                    or (deferred_tracker is not None and file_rel in deferred_tracker.failed_paths)
                ):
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
                    if deferred_tracker is not None:
                        deferred_tracker.record_success()
                    actions += 1
                except Exception as exc:
                    if self._is_isolatable_file_error(exc):
                        self.stats.file_errors += 1
                        rec = self._record_path_error(
                            file_rel,
                            operation="upload",
                            direction="local_to_remote",
                            exc=exc,
                            category="isolated",
                        )
                        logger.warning(
                            "Skipping local file %s due to isolated error: %s (%s)",
                            file_rel,
                            rec.error,
                            rec.hint,
                        )
                    elif (
                        deferred_tracker is not None
                        and self._is_retryable_single_path_error(exc)
                    ):
                        rec = self._record_path_error(
                            file_rel,
                            operation="upload",
                            direction="local_to_remote",
                            exc=exc,
                            category="retryable",
                        )
                        logger.warning(
                            "Local sync failed on %s (%s); will retry without blocking healthy files. Hint: %s",
                            file_rel,
                            rec.error,
                            rec.hint,
                        )
                        assert isinstance(exc, requests.RequestException)
                        if deferred_tracker.record_failure(exc, rel_path=file_rel):
                            return actions
                    else:
                        rec = self._record_path_error(
                            file_rel,
                            operation="upload",
                            direction="local_to_remote",
                            exc=exc,
                            category="transient",
                        )
                        logger.warning(
                            "Local upload failed on %s (%s). Hint: %s",
                            file_rel,
                            rec.error,
                            rec.hint,
                        )
                        raise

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
                try:
                    etag = self.client.mkcol(curr)
                except requests.HTTPError as exc:
                    code = exc.response.status_code if exc.response is not None else None
                    curr_parent = StateDB.parent_of(curr)
                    if code == 409 and not force and curr_parent and curr_parent != "/":
                        self._batch_had_precondition_failure = True
                        self._invalidate_ancestor_dir_etags(curr)
                        self._ensure_remote_dir_chain(curr_parent, affected_parents, force=True)
                        self._invalidate_ancestor_dir_etags(curr)
                        etag = self.client.mkcol(curr)
                    else:
                        raise
                local_d = self.local_path_for(curr)
                mtime = local_d.stat().st_mtime if local_d.exists() else 0.0
                self.state.upsert(
                    curr,
                    is_dir=True,
                    remote_etag=etag,
                    local_mtime=mtime,
                    local_size=0,
                )
                self._clear_path_error(curr)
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
        self._clear_path_error(rel_path)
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
        self._clear_path_error(rel_path)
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
