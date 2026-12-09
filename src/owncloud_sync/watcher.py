from __future__ import annotations

import email.utils
import errno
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
        if event.event_type in ("opened", "closed_no_write"):
            return
        src = getattr(event, "src_path", None)
        if src:
            self._watcher.record_fs_path(Path(os_fsdecode(src)))
        dest = getattr(event, "dest_path", None)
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


_ACTIVE_ENGINE_REF: list[SyncEngine] = []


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

        self._lock = threading.Lock()
        self._pending: dict[str, float] = {}
        self._overflow_last_seen: float | None = None
        self._consecutive_failures: int = 0
        self._retry_not_before: float = 0.0
        self._remote_error_active: bool = False
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._observer: Observer | None = None
        self._worker_thread: threading.Thread | None = None
        self._overflow_handler = _InotifyOverflowLogHandler(self)

    def _install_inotify_ignore_pruner(self) -> None:
        """
        On Linux, patches watchdog's Inotify._add_dir_watch so os.walk prunes
        Synology ignored directories (@eaDir, #recycle, @tmp, .space) instead of
        registering thousands of kernel inotify watches on thumbnail subfolders.
        """
        _ACTIVE_ENGINE_REF.clear()
        _ACTIVE_ENGINE_REF.append(self.engine)
        try:
            from watchdog.observers.inotify_c import Inotify
        except Exception:
            return

        if getattr(Inotify, "_owncloud_sync_patched", False):
            return

        def _filtered_add_dir_watch(inotify_self: Inotify, path: bytes, mask: int, *, recursive: bool) -> None:
            if not os.path.isdir(path):
                raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
            inotify_self._add_watch(path, mask)
            if recursive:
                active_engine = _ACTIVE_ENGINE_REF[-1] if _ACTIVE_ENGINE_REF else None
                for root, dirnames, _ in os.walk(path):
                    kept_dirs: list[bytes] = []
                    for dirname in dirnames:
                        full_path = os.path.join(root, dirname)
                        if os.path.islink(full_path):
                            continue
                        if active_engine is not None:
                            rel = active_engine.rel_path_for(Path(os_fsdecode(full_path)))
                            if rel and active_engine.config.is_ignored(rel):
                                continue
                        kept_dirs.append(dirname)
                        try:
                            inotify_self._add_watch(full_path, mask)
                        except OSError:
                            continue
                    dirnames[:] = kept_dirs

        Inotify._add_dir_watch = _filtered_add_dir_watch  # type: ignore[method-assign]
        Inotify._owncloud_sync_patched = True  # type: ignore[attr-defined]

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

        with self._lock:
            self._pending[rel_path] = time.monotonic()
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
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=5)
            self._worker_thread = None

    @staticmethod
    def _sanitize_request_error(exc: Exception) -> str:
        """Strips 'for/with url: ...' suffixes and redacts full URLs from request error strings."""
        text = re.sub(r"\s+(?:for|with)\s+url:\s+\S+", "", str(exc), flags=re.IGNORECASE)
        text = re.sub(r"https?://[^\s'\")]+", "<redacted-url>", text)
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

    def _record_retry_failure(self, exc: requests.RequestException) -> tuple[float, bool, int]:
        """Advances exponential backoff state after a failed request and returns (delay, is_first_error, attempt)."""
        with self._lock:
            self._consecutive_failures += 1
            attempt = self._consecutive_failures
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
            delay = (
                min(max(exp_delay, retry_after), self._retry_max_backoff_sec)
                if retry_after is not None
                else exp_delay
            )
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
        """Records retry backoff for a failed request and logs once at WARNING, then DEBUG until recovery."""
        delay, is_first_error, attempt = self._record_retry_failure(exc)
        err_msg = self._format_request_error(exc)
        if is_first_error:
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

    def _record_retry_success(self) -> None:
        """Resets backoff state after a successful push/reconcile and logs recovery if previously failing."""
        with self._lock:
            was_in_error = self._remote_error_active
            self._consecutive_failures = 0
            self._retry_not_before = 0.0
            self._remote_error_active = False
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
            has_pending = bool(self._pending or self._overflow_last_seen is not None)
            if not has_pending:
                self._remote_error_active = False
        if has_pending:
            self._wake_event.set()

    def has_pending_events(self) -> bool:
        """Returns True if there are buffered local filesystem events or an overflow pending flush."""
        with self._lock:
            return bool(self._pending or self._overflow_last_seen is not None)

    def flush_now(self) -> int:
        """Immediately flushes all pending local filesystem events (useful for testing/shutdown)."""
        if not self.engine.config.allows_local_to_remote:
            return 0
        with self._lock:
            ready = set(self._pending.keys())
            self._pending.clear()
            overflow = self._overflow_last_seen is not None
            self._overflow_last_seen = None
        actions = 0
        if ready:
            actions += self.engine.sync_local_paths(ready)
        if overflow:
            logger.info("Reconciling local folder after inotify queue overflow...")
            actions += self.engine.reconcile_local_untracked()
            self.engine.stats.inotify_overflow_recoveries += 1
        return actions

    def _debounce_loop(self) -> None:
        while not self._stop_event.is_set():
            with self._lock:
                remaining = self._retry_not_before - time.monotonic()
            wait_timeout = max(0.05, remaining) if 0.0 < remaining < 0.5 else 0.5
            self._wake_event.wait(timeout=wait_timeout)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break

            now = time.monotonic()
            ready_paths: set[str] = set()
            run_overflow_reconcile = False
            with self._lock:
                if now < self._retry_not_before:
                    continue
                for rel_path, last_seen in list(self._pending.items()):
                    if now - last_seen >= self.debounce_sec:
                        ready_paths.add(rel_path)
                        del self._pending[rel_path]
                if (
                    self._overflow_last_seen is not None
                    and now - self._overflow_last_seen >= self.debounce_sec
                ):
                    run_overflow_reconcile = True
                    self._overflow_last_seen = None

            if ready_paths:
                try:
                    self.engine.sync_local_paths(ready_paths)
                    self._record_retry_success()
                except requests.RequestException as exc:
                    self._log_retry_failure(
                        exc,
                        first_warning_prefix="Error pushing local changes to ownCloud (will retry)",
                        debug_prefix="Still unable to push local changes to ownCloud",
                    )
                    retry_ts = time.monotonic() - self.debounce_sec
                    with self._lock:
                        for rel_path in ready_paths:
                            self._pending.setdefault(rel_path, retry_ts)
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
