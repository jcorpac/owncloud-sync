from __future__ import annotations

import logging
import threading
import time
from pathlib import Path
from typing import Callable

try:
    from watchdog.events import FileSystemEvent, FileSystemEventHandler
    from watchdog.observers import Observer
except ImportError:  # pragma: no cover
    FileSystemEvent = object  # type: ignore[assignment,misc]
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment,misc]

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


def os_fsdecode(val: str | bytes) -> str:
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


class LocalSyncWatcher:
    """Watches the Synology local sync folder via inotify and pushes debounced changes."""

    def __init__(
        self,
        engine: SyncEngine,
        debounce_sec: float = 2.0,
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        self.engine = engine
        self.debounce_sec = debounce_sec
        self.on_error = on_error

        self._lock = threading.Lock()
        self._pending: dict[str, float] = {}
        self._wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._observer: Observer | None = None
        self._worker_thread: threading.Thread | None = None

    def record_fs_path(self, local_path: Path) -> None:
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

    def start(self) -> None:
        self._stop_event.clear()
        self._observer = Observer()
        handler = _DebounceHandler(self)
        self._observer.schedule(handler, str(self.engine.config.local_dir), recursive=True)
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
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
        if self._worker_thread is not None:
            self._worker_thread.join(timeout=5)
            self._worker_thread = None

    def flush_now(self) -> int:
        """Immediately flushes all pending local filesystem events (useful for testing/shutdown)."""
        with self._lock:
            ready = set(self._pending.keys())
            self._pending.clear()
        if not ready:
            return 0
        return self.engine.sync_local_paths(ready)

    def _debounce_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=0.5)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break

            now = time.monotonic()
            ready_paths: set[str] = set()
            with self._lock:
                for rel_path, last_seen in list(self._pending.items()):
                    if now - last_seen >= self.debounce_sec:
                        ready_paths.add(rel_path)
                        del self._pending[rel_path]

            if ready_paths:
                try:
                    self.engine.sync_local_paths(ready_paths)
                except Exception as exc:
                    logger.exception("Error pushing local changes to ownCloud: %s", exc)
                    if self.on_error:
                        self.on_error(exc)
