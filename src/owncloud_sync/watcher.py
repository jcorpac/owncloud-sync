from __future__ import annotations

import email.utils
import errno
import importlib
import logging
import math
import os
import re
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

import requests

try:
    from watchdog.events import (
        DirCreatedEvent,
        DirDeletedEvent,
        DirMovedEvent,
        FileClosedEvent,
        FileCreatedEvent,
        FileDeletedEvent,
        FileModifiedEvent,
        FileMovedEvent,
        FileSystemEvent,
        FileSystemEventHandler,
    )
    from watchdog.observers import Observer

    try:
        from watchdog.events import EventsLostEvent
    except ImportError:  # pragma: no cover
        EventsLostEvent = None  # type: ignore[assignment,misc]

    WATCHED_EVENT_TYPES: list[type[FileSystemEvent]] | None = [
        FileCreatedEvent,
        FileModifiedEvent,
        FileClosedEvent,
        FileDeletedEvent,
        FileMovedEvent,
        DirCreatedEvent,
        DirDeletedEvent,
        DirMovedEvent,
    ]
    if EventsLostEvent is not None:
        WATCHED_EVENT_TYPES.append(EventsLostEvent)
except ImportError:  # pragma: no cover
    FileSystemEvent = object  # type: ignore[assignment,misc]
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment,misc]
    WATCHED_EVENT_TYPES = None

from .engine import SyncEngine

logger = logging.getLogger(__name__)


class _DebounceHandler(FileSystemEventHandler):
    def __init__(self, watcher: LocalSyncWatcher) -> None:
        super().__init__()
        self._watcher = watcher

    def on_any_event(self, event: FileSystemEvent) -> None:
        event_type = getattr(event, "event_type", None)
        if event_type in ("opened", "closed_no_write"):
            return
        if event_type == "events_lost":
            self._watcher.record_overflow()
            return
        src = getattr(event, "src_path", None)
        dest = getattr(event, "dest_path", None)
        if event_type == "moved" and src and dest:
            self._watcher.record_fs_move(Path(os_fsdecode(src)), Path(os_fsdecode(dest)))
            return
        if src:
            self._watcher.record_fs_path(Path(os_fsdecode(src)))
        if dest:
            self._watcher.record_fs_path(Path(os_fsdecode(dest)))


class _InotifyOverflowLogHandler(logging.Handler):
    """Detects watchdog 'Inotify queue overflowed' warnings and triggers a full local reconciliation."""

    def __init__(self, watcher: LocalSyncWatcher) -> None:
        super().__init__(level=logging.WARNING)
        self._watcher = watcher

    def emit(self, record: logging.LogRecord) -> None:
        try:
            msg = record.getMessage()
        except Exception:
            return
        if "Inotify queue overflowed" in msg:
            self._watcher.record_overflow()


def os_fsdecode(val: str | bytes) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


class _FilteredOsProxy:
    """Module proxy for watchdog's `os` that prunes ignored/symlinked dirs in os.walk()."""

    def __init__(self, target_os: object) -> None:
        self._target_os = target_os

    def walk(self, top, *args, **kwargs):
        if LocalSyncWatcher._should_skip_inotify_watch(top):
            return
        for root, dirnames, filenames in self._target_os.walk(top, *args, **kwargs):  # type: ignore[attr-defined]
            kept: list = []
            for dirname in dirnames:
                full_path = os.path.join(root, dirname)
                if os.path.islink(full_path) or LocalSyncWatcher._should_skip_inotify_watch(full_path):
                    continue
                kept.append(dirname)
            dirnames[:] = kept
            yield root, dirnames, filenames

    def __getattr__(self, name: str):
        return getattr(self._target_os, name)


_ACTIVE_WATCHERS_LOCK = threading.Lock()
_ACTIVE_WATCHERS: list[LocalSyncWatcher] = []
_ACTIVE_ENGINE_REF: list[SyncEngine] = []
_LAST_INOTIFY_LIMIT_WARN: float = float("-inf")
_IN_Q_OVERFLOW_MASK = 0x00004000


class LocalSyncWatcher:
    """Watches the Synology local sync folder via inotify and pushes debounced changes."""

    def __init__(
        self,
        engine: SyncEngine,
        debounce_sec: float = 2.0,
        on_error: Callable[[Exception], None] | None = None,
        error_formatter: Callable[[Exception], str] | None = None,
        retry_initial_backoff_sec: float | None = None,
        retry_max_backoff_sec: float = 300.0,
        periodic_reconcile_interval_sec: float = 0.0,
    ) -> None:
        self.engine = engine
        self.debounce_sec = debounce_sec
        self.on_error = on_error
        self.error_formatter = error_formatter
        self._retry_initial_backoff_sec = (
            retry_initial_backoff_sec
            if retry_initial_backoff_sec is not None
            else max(debounce_sec * 2.0, 0.05)
        )
        self._retry_max_backoff_sec = max(
            retry_max_backoff_sec,
            self._retry_initial_backoff_sec,
        )
        self._periodic_reconcile_interval_sec = max(0.0, float(periodic_reconcile_interval_sec))

        self._lock = threading.Lock()
        self._pending: dict[str, float] = {}
        self._pending_moves: dict[str, tuple[str, float]] = {}
        self._overflow_last_seen: float | None = None
        self._last_periodic_reconcile: float = time.monotonic()
        self._consecutive_failures: int = 0
        self._retry_not_before: float = 0.0
        self._remote_error_active: bool = False
        self._path_retry_state: dict[str, tuple[int, float]] = {}
        self._last_logged_error: str | None = None
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._observer: Observer | None = None
        self._worker_thread: threading.Thread | None = None
        self._overflow_handler = _InotifyOverflowLogHandler(self)

    @staticmethod
    def _should_skip_inotify_watch(path: bytes | str) -> bool:
        """Returns True if path should be excluded from Linux kernel inotify watches."""
        with _ACTIVE_WATCHERS_LOCK:
            engines = [w.engine for w in _ACTIVE_WATCHERS]
            if not engines and _ACTIVE_ENGINE_REF:
                engines = list(_ACTIVE_ENGINE_REF)
        if not engines:
            return False
        decoded = Path(os_fsdecode(path))
        for engine in reversed(engines):
            if engine._is_symlink_or_inside_symlink(decoded):
                return True
            rel = engine.rel_path_for(decoded)
            if rel is not None:
                if rel != "/" and engine.config.is_ignored(rel):
                    return True
                return False
        return False

    @staticmethod
    def _warn_inotify_watch_limit(exc: OSError) -> None:
        global _LAST_INOTIFY_LIMIT_WARN
        now = time.monotonic()
        with _ACTIVE_WATCHERS_LOCK:
            if now - _LAST_INOTIFY_LIMIT_WARN < 60.0:
                return
            _LAST_INOTIFY_LIMIT_WARN = now
        logger.warning(
            "Linux inotify watch limit reached (%s). Some subdirectories may not receive real-time "
            "events; increase fs.inotify.max_user_watches (e.g., sysctl -w fs.inotify.max_user_watches=524288) "
            "or configure SYNC_LOCAL_RECONCILE_INTERVAL_SEC.",
            exc.strerror or errno.errorcode.get(exc.errno or 0, str(exc)),
        )

    def _install_inotify_ignore_pruner(self) -> None:
        """
        On Linux, patches watchdog's inotify backend (6.x `Inotify` or 7.x `InotifyFD` +
        `InotifyWatchGroup`) so:
        1. Both startup scans and runtime mkdir events skip ignored directories (@eaDir, #recycle,
           @tmp, .space) and symlinks instead of consuming kernel watches.
        2. Kernel watch-limit exhaustion (ENOSPC / EMFILE) emits an actionable WARNING.
        3. Watchdog IN_Q_OVERFLOW events still trigger local reconciliation.
        """
        with _ACTIVE_WATCHERS_LOCK:
            if self not in _ACTIVE_WATCHERS:
                _ACTIVE_WATCHERS.append(self)
            if self.engine in _ACTIVE_ENGINE_REF:
                _ACTIVE_ENGINE_REF.remove(self.engine)
            _ACTIVE_ENGINE_REF.append(self.engine)
        try:
            inotify_c = importlib.import_module("watchdog.observers.inotify_c")
        except Exception:
            return

        def _wrap_parse_event_buffer(orig_parse):
            def _wrapped_parse_event_buffer(event_buffer: bytes):
                overflow_seen = False
                for wd, mask, cookie, name in orig_parse(event_buffer):
                    if (mask & _IN_Q_OVERFLOW_MASK) and not overflow_seen:
                        overflow_seen = True
                        logger.warning(
                            "Linux inotify event queue overflowed (IN_Q_OVERFLOW); scheduling local reconciliation."
                        )
                        with _ACTIVE_WATCHERS_LOCK:
                            active = list(_ACTIVE_WATCHERS)
                        for watcher_inst in active:
                            watcher_inst.record_overflow()
                    yield wd, mask, cookie, name

            return staticmethod(_wrapped_parse_event_buffer)

        Inotify = getattr(inotify_c, "Inotify", None)
        if Inotify is not None and not getattr(Inotify, "_owncloud_sync_patched", False):
            orig_add_watch = Inotify._add_watch

            if hasattr(inotify_c, "os") and not isinstance(inotify_c.os, _FilteredOsProxy):
                inotify_c.os = _FilteredOsProxy(inotify_c.os)  # type: ignore[assignment]

            def _filtered_add_watch(inotify_self: object, path: bytes, mask: int) -> int:
                if LocalSyncWatcher._should_skip_inotify_watch(path):
                    raise OSError(errno.EACCES, "Ignored path skipped by owncloud-sync", path)
                try:
                    return orig_add_watch(inotify_self, path, mask)
                except OSError as exc:
                    if exc.errno in (errno.ENOSPC, errno.EMFILE):
                        LocalSyncWatcher._warn_inotify_watch_limit(exc)
                    raise

            def _filtered_add_dir_watch(
                inotify_self: object, path: bytes, mask: int, *, recursive: bool
            ) -> None:
                if not os.path.isdir(path):
                    raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
                inotify_self._add_watch(path, mask)  # type: ignore[attr-defined]
                if recursive:
                    limit_hit = False
                    for root, dirnames, _ in os.walk(path):
                        if limit_hit:
                            dirnames[:] = []
                            break
                        kept_dirs: list[bytes] = []
                        for dirname in dirnames:
                            full_path = os.path.join(root, dirname)
                            if os.path.islink(full_path) or LocalSyncWatcher._should_skip_inotify_watch(full_path):
                                continue
                            kept_dirs.append(dirname)
                            try:
                                inotify_self._add_watch(full_path, mask)  # type: ignore[attr-defined]
                            except OSError as exc:
                                if exc.errno in (errno.ENOSPC, errno.EMFILE):
                                    limit_hit = True
                                    break
                                continue
                        dirnames[:] = [] if limit_hit else kept_dirs

            Inotify._add_watch = _filtered_add_watch  # type: ignore[method-assign]
            Inotify._add_dir_watch = _filtered_add_dir_watch  # type: ignore[method-assign]

            if hasattr(Inotify, "_parse_event_buffer"):
                Inotify._parse_event_buffer = _wrap_parse_event_buffer(Inotify._parse_event_buffer)  # type: ignore[method-assign]

            Inotify._owncloud_sync_patched = True  # type: ignore[attr-defined]

        InotifyFD = getattr(inotify_c, "InotifyFD", None)
        if InotifyFD is None:
            return

        if not getattr(InotifyFD, "_owncloud_sync_patched", False):
            if hasattr(InotifyFD, "add_callback"):
                orig_add_callback = InotifyFD.add_callback

                def _filtered_fd_add_callback(
                    fd_self: object, path: bytes, mask: int, callback: object, id_: object
                ) -> int:
                    if LocalSyncWatcher._should_skip_inotify_watch(path):
                        raise OSError(errno.EACCES, "Ignored path skipped by owncloud-sync", path)
                    try:
                        return orig_add_callback(fd_self, path, mask, callback, id_)
                    except OSError as exc:
                        if exc.errno in (errno.ENOSPC, errno.EMFILE):
                            LocalSyncWatcher._warn_inotify_watch_limit(exc)
                        raise

                InotifyFD.add_callback = _filtered_fd_add_callback  # type: ignore[method-assign]

            if hasattr(InotifyFD, "_parse_event_buffer"):
                InotifyFD._parse_event_buffer = _wrap_parse_event_buffer(  # type: ignore[method-assign]
                    InotifyFD._parse_event_buffer
                )

            InotifyFD._owncloud_sync_patched = True  # type: ignore[attr-defined]

        try:
            inotify_mod = importlib.import_module("watchdog.observers.inotify")
        except Exception:
            return

        InotifyWatchGroup = getattr(inotify_mod, "InotifyWatchGroup", None)
        if InotifyWatchGroup is not None and not getattr(InotifyWatchGroup, "_owncloud_sync_patched", False):
            if hasattr(inotify_mod, "os") and not isinstance(inotify_mod.os, _FilteredOsProxy):
                inotify_mod.os = _FilteredOsProxy(inotify_mod.os)  # type: ignore[assignment]

            if hasattr(InotifyWatchGroup, "_add_callback"):
                orig_group_add_callback = InotifyWatchGroup._add_callback

                def _filtered_group_add_callback(group_self: object, path: bytes) -> None:
                    if LocalSyncWatcher._should_skip_inotify_watch(path):
                        return
                    orig_group_add_callback(group_self, path)

                InotifyWatchGroup._add_callback = _filtered_group_add_callback  # type: ignore[method-assign]

            if hasattr(InotifyWatchGroup, "_add_all_callbacks"):

                def _filtered_group_add_all_callbacks(group_self: object, path: bytes) -> None:
                    if LocalSyncWatcher._should_skip_inotify_watch(path):
                        return
                    is_dir = os.path.isdir(path)
                    group_self._add_callback(path)  # type: ignore[attr-defined]
                    if is_dir and getattr(group_self, "is_recursive", False):
                        follow_symlink = bool(getattr(group_self, "follow_symlink", False))
                        limit_hit = False
                        for root, dirnames, _ in os.walk(path, followlinks=follow_symlink):
                            if limit_hit:
                                dirnames[:] = []
                                break
                            kept_dirs: list[bytes] = []
                            for dirname in dirnames:
                                full_path = os.path.join(root, dirname)
                                if (not follow_symlink and os.path.islink(full_path)) or (
                                    LocalSyncWatcher._should_skip_inotify_watch(full_path)
                                ):
                                    continue
                                kept_dirs.append(dirname)
                                try:
                                    group_self._add_callback(full_path)  # type: ignore[attr-defined]
                                except OSError as exc:
                                    if exc.errno in (errno.ENOSPC, errno.EMFILE):
                                        limit_hit = True
                                        break
                                    continue
                            dirnames[:] = [] if limit_hit else kept_dirs

                InotifyWatchGroup._add_all_callbacks = _filtered_group_add_all_callbacks  # type: ignore[method-assign]

            if hasattr(InotifyWatchGroup, "_recursive_simulate"):
                orig_recursive_simulate = InotifyWatchGroup._recursive_simulate

                def _filtered_recursive_simulate(group_self: object, src_path: bytes):
                    if LocalSyncWatcher._should_skip_inotify_watch(src_path):
                        return []
                    return orig_recursive_simulate(group_self, src_path)

                InotifyWatchGroup._recursive_simulate = _filtered_recursive_simulate  # type: ignore[method-assign]

            InotifyWatchGroup._owncloud_sync_patched = True  # type: ignore[attr-defined]

    def record_fs_path(self, local_path: Path) -> None:
        if not self.engine.config.allows_local_to_remote:
            return
        rel_path = self.engine.rel_path_for(local_path)
        if not rel_path or rel_path == "/":
            return
        if self.engine.config.is_ignored(rel_path):
            return
        if self.engine.is_local_path_suppressed(rel_path):
            return

        now = time.monotonic()
        with self._lock:
            self._pending[rel_path] = now
            if rel_path in self._pending_moves:
                src_rel, _ = self._pending_moves[rel_path]
                self._pending_moves[rel_path] = (src_rel, now)
        self._wake_event.set()

    def record_fs_move(self, src_local: Path, dest_local: Path) -> None:
        """Records a paired filesystem rename/move so SyncEngine can issue WebDAV MOVE."""
        if not self.engine.config.allows_local_to_remote:
            return
        src_rel = self.engine.rel_path_for(src_local)
        dst_rel = self.engine.rel_path_for(dest_local)

        src_valid = bool(
            src_rel
            and src_rel != "/"
            and not self.engine.config.is_ignored(src_rel)
            and not self.engine.is_local_path_suppressed(src_rel)
        )
        dst_valid = bool(
            dst_rel
            and dst_rel != "/"
            and not self.engine.config.is_ignored(dst_rel)
            and not self.engine.is_local_path_suppressed(dst_rel)
        )
        if not src_valid and not dst_valid:
            return
        if not src_valid:
            self.record_fs_path(dest_local)
            return
        if not dst_valid:
            self.record_fs_path(src_local)
            return
        assert src_rel is not None and dst_rel is not None
        if src_rel == dst_rel:
            self.record_fs_path(dest_local)
            return

        now = time.monotonic()
        with self._lock:
            prev_move = self._pending_moves.pop(src_rel, None)
            effective_src = prev_move[0] if prev_move is not None else src_rel
            if effective_src == dst_rel:
                # Chained move returned to its original path (A -> B -> A)
                self._pending[dst_rel] = now
                self._pending.pop(src_rel, None)
            else:
                existing_target = self._pending_moves.get(dst_rel)
                if existing_target is not None and existing_target[0] != effective_src:
                    self._pending[existing_target[0]] = now
                self._pending_moves[dst_rel] = (effective_src, now)
                self._pending.pop(src_rel, None)
        self._wake_event.set()

    def record_overflow(self) -> None:
        """Marks that the kernel inotify queue overflowed so a full local tree scan runs after debounce."""
        if not self.engine.config.allows_local_to_remote:
            return
        with self._lock:
            self._overflow_last_seen = time.monotonic()
        self._wake_event.set()

    def start(self) -> None:
        self._stop_event.clear()
        self._install_inotify_ignore_pruner()
        logging.getLogger("watchdog.observers").addHandler(self._overflow_handler)

        self._observer = Observer()
        handler = _DebounceHandler(self)
        try:
            self._observer.schedule(
                handler,
                str(self.engine.config.local_dir),
                recursive=True,
                event_filter=WATCHED_EVENT_TYPES,
            )
        except TypeError:
            self._observer.schedule(
                handler,
                str(self.engine.config.local_dir),
                recursive=True,
            )
        self._observer.start()

        self._worker_thread = threading.Thread(
            target=self._debounce_loop,
            name="local-inotify-debouncer",
            daemon=True,
        )
        self._worker_thread.start()
        logger.info(
            "Started local inotify watcher on %s (debounce=%.1fs)",
            self.engine.config.local_dir,
            self.debounce_sec,
        )

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        logging.getLogger("watchdog.observers").removeHandler(self._overflow_handler)
        with _ACTIVE_WATCHERS_LOCK:
            if self in _ACTIVE_WATCHERS:
                _ACTIVE_WATCHERS.remove(self)
            if self.engine in _ACTIVE_ENGINE_REF:
                _ACTIVE_ENGINE_REF.remove(self.engine)
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=5)
            self._worker_thread = None

    @property
    def is_alive(self) -> bool:
        """Returns True if the filesystem observer, its emitters/inotify buffer, and debounce worker are alive."""
        if (
            self._stop_event.is_set()
            or self._observer is None
            or not self._observer.is_alive()
            or self._worker_thread is None
            or not self._worker_thread.is_alive()
        ):
            return False
        emitters = getattr(self._observer, "_emitters", None)
        if isinstance(emitters, (set, frozenset, list, tuple)):
            for emitter in list(emitters):
                is_emitter_alive = getattr(emitter, "is_alive", None)
                if callable(is_emitter_alive) and not is_emitter_alive():
                    return False
                inotify_buf = getattr(emitter, "_inotify", None)
                if inotify_buf is not None:
                    is_buf_alive = getattr(inotify_buf, "is_alive", None)
                    if callable(is_buf_alive) and not is_buf_alive():
                        return False
                    buf_fd = getattr(inotify_buf, "_inotify_fd", None)
                    is_buf_fd_alive = getattr(buf_fd, "is_alive", None) if buf_fd is not None else None
                    if callable(is_buf_fd_alive) and not is_buf_fd_alive():
                        return False
                emitter_fd = getattr(emitter, "_inotify_fd", None)
                is_emitter_fd_alive = getattr(emitter_fd, "is_alive", None) if emitter_fd is not None else None
                if callable(is_emitter_fd_alive) and not is_emitter_fd_alive():
                    return False
        return True

    @staticmethod
    def _sanitize_request_error(exc: Exception) -> str:
        """Strips 'for/with url: ...' suffixes and redacts full URLs from request error strings."""
        text = re.sub(r"\s+(?:for|with)\s+url:\s+\S+", "", str(exc), flags=re.IGNORECASE)
        text = re.sub(r"(?:https?|wss?)://[^\s'\")]+", "<redacted-url>", text, flags=re.IGNORECASE)
        return text.strip()

    def _format_request_error(self, exc: requests.RequestException) -> str:
        """Formats a network/HTTP request error using the configured formatter or sanitized text."""
        if self.error_formatter is not None:
            return self.error_formatter(exc)
        return self._sanitize_request_error(exc)

    @staticmethod
    def _parse_retry_after(exc: requests.RequestException) -> float | None:
        """Parses HTTP Retry-After header (seconds or HTTP-date) from an HTTPError response."""
        if not isinstance(exc, requests.HTTPError) or exc.response is None:
            return None
        raw = exc.response.headers.get("Retry-After")
        if not raw:
            return None
        stripped = raw.strip()
        try:
            seconds = float(stripped)
        except ValueError:
            try:
                dt = email.utils.parsedate_to_datetime(stripped)
            except (TypeError, ValueError):
                return None
            if dt is None:
                return None
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return max(0.0, (dt - datetime.now(timezone.utc)).total_seconds())
        if not math.isfinite(seconds):
            return None
        return max(0.0, seconds)

    def _compute_backoff_delay(self, attempt: int, exc: requests.RequestException) -> float:
        if self._retry_initial_backoff_sec <= 0:
            exp_delay = 0.0
        else:
            try:
                exp_delay = min(
                    self._retry_initial_backoff_sec * (2 ** min(attempt - 1, 1023)),
                    self._retry_max_backoff_sec,
                )
            except OverflowError:
                exp_delay = self._retry_max_backoff_sec
        retry_after = self._parse_retry_after(exc)
        return (
            min(max(exp_delay, retry_after), self._retry_max_backoff_sec)
            if retry_after is not None
            else exp_delay
        )

    def _record_retry_failure(self, exc: requests.RequestException) -> tuple[float, bool, int]:
        """Advances exponential backoff state after a failed request and returns (delay, is_first_error, attempt)."""
        with self._lock:
            self._consecutive_failures += 1
            attempt = self._consecutive_failures
            delay = self._compute_backoff_delay(attempt, exc)
            self._retry_not_before = time.monotonic() + delay
            is_first_error = not self._remote_error_active
            self._remote_error_active = True
        return delay, is_first_error, attempt

    def _log_retry_failure(
        self,
        exc: requests.RequestException,
        first_warning_prefix: str,
        debug_prefix: str,
    ) -> None:
        """Records retry backoff for a failed request and logs WARNING on first error or changed error, else DEBUG."""
        delay, is_first_error, attempt = self._record_retry_failure(exc)
        err_msg = self._format_request_error(exc)
        with self._lock:
            changed_error = err_msg != self._last_logged_error
            if is_first_error or changed_error:
                self._last_logged_error = err_msg
        if is_first_error or changed_error:
            logger.warning(
                "%s: %s (next attempt in %.1fs; suppressing repeated warnings until recovery)",
                first_warning_prefix,
                err_msg,
                delay,
            )
        else:
            logger.debug(
                "%s (attempt %d, next attempt in %.1fs): %s",
                debug_prefix,
                attempt,
                delay,
                err_msg,
            )

    def _record_per_path_retry_failure(
        self,
        exc: requests.RequestException,
        *,
        failed_paths: set[str],
        failed_moves: list[tuple[str, str]],
        succeeded_paths: set[str],
        succeeded_moves: list[tuple[str, str]],
        had_successes: bool,
    ) -> None:
        """Applies exponential backoff only to failing paths so healthy edits continue immediately."""
        now = time.monotonic()
        retry_ts = now - self.debounce_sec
        err_msg = self._format_request_error(exc)
        max_delay = 0.0
        with self._lock:
            for p in succeeded_paths:
                self._path_retry_state.pop(p, None)
            for m_src, m_dst in succeeded_moves:
                self._path_retry_state.pop(m_src, None)
                self._path_retry_state.pop(m_dst, None)

            for rel_path in failed_paths:
                prev_attempt, _ = self._path_retry_state.get(rel_path, (0, 0.0))
                attempt = prev_attempt + 1
                delay = self._compute_backoff_delay(attempt, exc)
                max_delay = max(max_delay, delay)
                self._path_retry_state[rel_path] = (attempt, now + delay)
                self._pending.setdefault(rel_path, retry_ts)

            for src_rel, dst_rel in failed_moves:
                prev_attempt, _ = self._path_retry_state.get(dst_rel, (0, 0.0))
                attempt = prev_attempt + 1
                delay = self._compute_backoff_delay(attempt, exc)
                max_delay = max(max_delay, delay)
                self._path_retry_state[dst_rel] = (attempt, now + delay)
                self._pending_moves.setdefault(dst_rel, (src_rel, retry_ts))

            active_keys = set(self._pending.keys()) | set(self._pending_moves.keys())
            for k in list(self._path_retry_state.keys()):
                if k not in active_keys:
                    del self._path_retry_state[k]

            if had_successes:
                self._consecutive_failures = 0
                self._retry_not_before = 0.0

            should_warn = err_msg != self._last_logged_error
            if should_warn:
                self._last_logged_error = err_msg

        if should_warn:
            logger.warning(
                "Error pushing %d local path(s) to ownCloud (retrying failed paths in %.1fs; healthy paths unaffected): %s",
                len(failed_paths) + len(failed_moves),
                max_delay,
                err_msg,
            )
        else:
            logger.debug(
                "Still unable to push %d deferred local path(s) (next attempt in %.1fs): %s",
                len(failed_paths) + len(failed_moves),
                max_delay,
                err_msg,
            )

    def _record_retry_success(self) -> None:
        """Resets backoff state after a successful push/reconcile and logs recovery if previously failing."""
        with self._lock:
            was_in_error = self._remote_error_active
            self._consecutive_failures = 0
            self._retry_not_before = 0.0
            self._remote_error_active = False
            self._last_logged_error = None
        if was_in_error:
            logger.info("Local change push recovered; ownCloud server is reachable again.")

    def notify_remote_disconnected(self) -> None:
        """Signals that the coordinator detected a remote outage so pending pushes hold off briefly."""
        with self._lock:
            if self._consecutive_failures == 0:
                self._consecutive_failures = 1
            self._retry_not_before = max(
                self._retry_not_before,
                time.monotonic() + self._retry_initial_backoff_sec,
            )

    def notify_remote_reconnected(self) -> None:
        """Clears retry backoff and wakes the watcher when the coordinator reconnects to ownCloud."""
        with self._lock:
            self._consecutive_failures = 0
            self._retry_not_before = 0.0
            self._path_retry_state.clear()
            has_pending = bool(self._pending or self._pending_moves or self._overflow_last_seen is not None)
            if not has_pending:
                self._remote_error_active = False
                self._last_logged_error = None
        if has_pending:
            self._wake_event.set()

    def has_pending_events(self) -> bool:
        """Returns True if there are buffered local filesystem events or an overflow pending flush."""
        with self._lock:
            return bool(self._pending or self._pending_moves or self._overflow_last_seen is not None)

    def pending_event_count(self) -> int:
        """Returns the number of pending debounced paths/moves (plus 1 if an overflow reconcile is queued)."""
        with self._lock:
            return len(self._pending) + len(self._pending_moves) + (
                1 if self._overflow_last_seen is not None else 0
            )

    def get_pending_retry_details(self, *, limit: int = 50) -> list[dict[str, object]]:
        """Returns per-path retry backoff state for pending paths and moves."""
        now = time.monotonic()
        details: list[dict[str, object]] = []
        with self._lock:
            for key, (attempts, not_before) in self._path_retry_state.items():
                if key in self._pending_moves:
                    src_rel, _ = self._pending_moves[key]
                    details.append(
                        {
                            "path": f"{src_rel} -> {key}",
                            "is_move": True,
                            "attempts": attempts,
                            "retry_in_sec": round(max(0.0, not_before - now), 1),
                        }
                    )
                elif key in self._pending:
                    details.append(
                        {
                            "path": key,
                            "is_move": False,
                            "attempts": attempts,
                            "retry_in_sec": round(max(0.0, not_before - now), 1),
                        }
                    )
        details.sort(key=lambda item: (float(item["retry_in_sec"]), str(item["path"])))
        return details[:limit]

    def flush_now(self) -> int:
        """Immediately flushes all pending local filesystem events (useful for testing/shutdown)."""
        if not self.engine.config.allows_local_to_remote:
            return 0
        with self._lock:
            ready = set(self._pending.keys())
            self._pending.clear()
            moves = [(src, dst) for dst, (src, _ts) in self._pending_moves.items()]
            self._pending_moves.clear()
            self._path_retry_state.clear()
            overflow = self._overflow_last_seen is not None
            self._overflow_last_seen = None
        actions = 0
        if ready or moves:
            if moves:
                actions += self.engine.sync_local_paths(ready, moves=moves)
            else:
                actions += self.engine.sync_local_paths(ready)
        if overflow:
            logger.info("Reconciling local folder after inotify queue overflow...")
            actions += self.engine.reconcile_local_untracked()
            self.engine.stats.inotify_overflow_recoveries += 1
        return actions

    def _debounce_loop(self) -> None:
        while not self._stop_event.is_set():
            now_wait = time.monotonic()
            with self._lock:
                remaining = self._retry_not_before - now_wait
                path_waits = [
                    nb - now_wait
                    for p, (_att, nb) in self._path_retry_state.items()
                    if (p in self._pending or p in self._pending_moves) and nb > now_wait
                ]
                debounce_waits: list[float] = []
                if remaining <= 0.0:
                    for p, last_seen in self._pending.items():
                        ps = self._path_retry_state.get(p)
                        if ps is None or now_wait >= ps[1]:
                            debounce_waits.append(max(0.01, (last_seen + self.debounce_sec) - now_wait))
                    for d, (s, last_seen) in self._pending_moves.items():
                        ds = self._path_retry_state.get(d)
                        ss = self._path_retry_state.get(s)
                        if (ds is None or now_wait >= ds[1]) and (ss is None or now_wait >= ss[1]):
                            debounce_waits.append(max(0.01, (last_seen + self.debounce_sec) - now_wait))
            wait_timeout = max(0.05, remaining) if 0.0 < remaining < 0.5 else 0.5
            for pw in path_waits:
                if 0.0 < pw < wait_timeout:
                    wait_timeout = max(0.05, pw)
            for dw in debounce_waits:
                if dw < wait_timeout:
                    wait_timeout = max(0.01, dw)
            if 0.0 < self._periodic_reconcile_interval_sec < wait_timeout:
                wait_timeout = max(0.05, self._periodic_reconcile_interval_sec)
            self._wake_event.wait(timeout=wait_timeout)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break

            now = time.monotonic()
            ready_paths: set[str] = set()
            ready_moves: list[tuple[str, str]] = []
            run_overflow_reconcile = False
            run_periodic_reconcile = False
            with self._lock:
                if now < self._retry_not_before:
                    continue
                for rel_path, last_seen in list(self._pending.items()):
                    path_state = self._path_retry_state.get(rel_path)
                    if path_state is not None and now < path_state[1]:
                        continue
                    if now - last_seen >= self.debounce_sec:
                        ready_paths.add(rel_path)
                        del self._pending[rel_path]
                for dst_rel, (src_rel, last_seen) in list(self._pending_moves.items()):
                    dst_state = self._path_retry_state.get(dst_rel)
                    src_state = self._path_retry_state.get(src_rel)
                    if (dst_state is not None and now < dst_state[1]) or (
                        src_state is not None and now < src_state[1]
                    ):
                        continue
                    if now - last_seen >= self.debounce_sec:
                        ready_moves.append((src_rel, dst_rel))
                        del self._pending_moves[dst_rel]
                if (
                    self._overflow_last_seen is not None
                    and now - self._overflow_last_seen >= self.debounce_sec
                ):
                    run_overflow_reconcile = True
                    self._overflow_last_seen = None
                has_active_pending = any(
                    (p not in self._path_retry_state or now >= self._path_retry_state[p][1])
                    for p in self._pending
                ) or any(
                    (
                        (d not in self._path_retry_state or now >= self._path_retry_state[d][1])
                        and (s not in self._path_retry_state or now >= self._path_retry_state[s][1])
                    )
                    for d, (s, _ts) in self._pending_moves.items()
                )
                if (
                    self._periodic_reconcile_interval_sec > 0
                    and not run_overflow_reconcile
                    and not ready_paths
                    and not ready_moves
                    and not has_active_pending
                    and self._overflow_last_seen is None
                    and now - self._last_periodic_reconcile >= self._periodic_reconcile_interval_sec
                ):
                    run_periodic_reconcile = True

            if ready_paths or ready_moves:
                try:
                    if ready_moves:
                        self.engine.sync_local_paths(ready_paths, moves=ready_moves)
                    else:
                        self.engine.sync_local_paths(ready_paths)
                    with self._lock:
                        for rel_path in ready_paths:
                            self._path_retry_state.pop(rel_path, None)
                        for src_rel, dst_rel in ready_moves:
                            self._path_retry_state.pop(src_rel, None)
                            self._path_retry_state.pop(dst_rel, None)
                    self._record_retry_success()
                except requests.RequestException as exc:
                    consume_fn = getattr(self.engine, "consume_partial_local_failure", None)
                    partial = consume_fn() if callable(consume_fn) else None
                    if (
                        partial is not None
                        and not partial.aborted_early
                        and (partial.failed_paths or partial.failed_moves)
                    ):
                        failed_move_set = set(partial.failed_moves)
                        for m_src, m_dst in ready_moves:
                            if (m_src, m_dst) not in failed_move_set and (
                                m_src in partial.failed_paths
                                or m_dst in partial.failed_paths
                                or any(
                                    fp.startswith(m_dst + "/") or m_dst.startswith(fp + "/")
                                    for fp in partial.failed_paths
                                )
                            ):
                                failed_move_set.add((m_src, m_dst))
                        failed_moves_list = [m for m in ready_moves if m in failed_move_set]
                        for m in partial.failed_moves:
                            if m not in failed_move_set:
                                failed_moves_list.append(m)
                        move_covered_paths = {p for pair in failed_moves_list for p in pair}
                        effective_failed_paths = partial.failed_paths - move_covered_paths
                        succeeded_moves = [m for m in ready_moves if m not in failed_move_set]
                        self._record_per_path_retry_failure(
                            exc,
                            failed_paths=effective_failed_paths,
                            failed_moves=failed_moves_list,
                            succeeded_paths=partial.succeeded_paths,
                            succeeded_moves=succeeded_moves,
                            had_successes=partial.had_successes,
                        )
                    else:
                        self._log_retry_failure(
                            exc,
                            first_warning_prefix="Error pushing local changes to ownCloud (will retry)",
                            debug_prefix="Still unable to push local changes to ownCloud",
                        )
                        retry_ts = time.monotonic() - self.debounce_sec
                        succeeded_paths = partial.succeeded_paths if partial is not None else set()
                        with self._lock:
                            for rel_path in ready_paths:
                                if rel_path in succeeded_paths:
                                    self._path_retry_state.pop(rel_path, None)
                                else:
                                    self._pending.setdefault(rel_path, retry_ts)
                            for src_rel, dst_rel in ready_moves:
                                self._pending_moves.setdefault(dst_rel, (src_rel, retry_ts))
                    if self.on_error:
                        self.on_error(exc)
                except Exception as exc:
                    logger.exception("Error pushing local changes to ownCloud: %s", exc)
                    if self.on_error:
                        self.on_error(exc)

            if run_overflow_reconcile:
                with self._lock:
                    in_backoff = time.monotonic() < self._retry_not_before
                    if in_backoff and self._overflow_last_seen is None:
                        self._overflow_last_seen = time.monotonic() - self.debounce_sec
                if not in_backoff:
                    try:
                        logger.info(
                            "Reconciling local folder after inotify queue overflow to ensure no events were lost..."
                        )
                        self.engine.reconcile_local_untracked()
                        self.engine.stats.inotify_overflow_recoveries += 1
                        self._last_periodic_reconcile = time.monotonic()
                        self._record_retry_success()
                    except requests.RequestException as exc:
                        self._log_retry_failure(
                            exc,
                            first_warning_prefix="Error during inotify overflow reconciliation (will retry)",
                            debug_prefix="Still unable to reconcile after inotify overflow",
                        )
                        with self._lock:
                            if self._overflow_last_seen is None:
                                self._overflow_last_seen = time.monotonic() - self.debounce_sec
                        if self.on_error:
                            self.on_error(exc)
                    except Exception as exc:
                        logger.exception("Error during inotify overflow reconciliation: %s", exc)
                        if self.on_error:
                            self.on_error(exc)
            elif run_periodic_reconcile:
                now_p = time.monotonic()
                with self._lock:
                    in_backoff = now_p < self._retry_not_before
                    backed_off_paths = {
                        p
                        for p, (_att, nb) in self._path_retry_state.items()
                        if now_p < nb
                    }
                    has_unsettled = (
                        any(
                            (p not in self._path_retry_state or now_p >= self._path_retry_state[p][1])
                            for p in self._pending
                        )
                        or any(
                            (
                                (d not in self._path_retry_state or now_p >= self._path_retry_state[d][1])
                                and (s not in self._path_retry_state or now_p >= self._path_retry_state[s][1])
                            )
                            for d, (s, _ts) in self._pending_moves.items()
                        )
                        or self._overflow_last_seen is not None
                    )
                if not in_backoff and not has_unsettled and self.engine.config.allows_local_to_remote:
                    try:
                        logger.debug("Running periodic local reconciliation scan...")
                        if backed_off_paths:
                            self.engine.reconcile_local_untracked(skip_paths=backed_off_paths)
                        else:
                            self.engine.reconcile_local_untracked()
                        self._last_periodic_reconcile = time.monotonic()
                        self._record_retry_success()
                    except requests.RequestException as exc:
                        consume_fn = getattr(self.engine, "consume_partial_local_failure", None)
                        partial = consume_fn() if callable(consume_fn) else None
                        if (
                            partial is not None
                            and not partial.aborted_early
                            and (partial.failed_paths or partial.failed_moves)
                        ):
                            self._last_periodic_reconcile = time.monotonic()
                            self._record_per_path_retry_failure(
                                exc,
                                failed_paths=partial.failed_paths,
                                failed_moves=partial.failed_moves,
                                succeeded_paths=partial.succeeded_paths,
                                succeeded_moves=[],
                                had_successes=partial.had_successes,
                            )
                        else:
                            self._log_retry_failure(
                                exc,
                                first_warning_prefix="Error during periodic local reconciliation (will retry)",
                                debug_prefix="Still unable to run periodic local reconciliation",
                            )
                        if self.on_error:
                            self.on_error(exc)
                    except Exception as exc:
                        self._last_periodic_reconcile = time.monotonic()
                        logger.exception("Error during periodic local reconciliation: %s", exc)
                        if self.on_error:
                            self.on_error(exc)
