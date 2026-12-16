from __future__ import annotations

import logging
import os
import queue
import re
import signal
import sys
import threading
import time
from http import HTTPStatus
from urllib.parse import urlparse

import requests

from .config import VALID_LOG_LEVELS, SyncConfig
from .engine import SyncEngine
from .push_listener import ServerPushListener, WebhookAndHealthServer
from .state import StateDB
from .watcher import LocalSyncWatcher
from .webdav import OwnCloudWebDAVClient, ServerCapabilities

logger = logging.getLogger(__name__)


class _SignalSafeEvent:
    """Lock-free signal-safe event primitive whose set()/is_set() never acquire a blocking lock."""

    def __init__(self) -> None:
        self._flag = False
        self._queue: queue.SimpleQueue[None] = queue.SimpleQueue()

    def set(self) -> None:
        was_set = self._flag
        self._flag = True
        if not was_set or self._queue.empty():
            self._queue.put_nowait(None)

    def is_set(self) -> bool:
        return self._flag

    def clear(self) -> None:
        self._flag = False
        while not self._flag:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break

    def wait(self, timeout: float | None = None) -> bool:
        if self._flag:
            return True
        if timeout is not None and timeout <= 0:
            return self._flag
        deadline = None if timeout is None else time.monotonic() + timeout
        while not self._flag:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return self._flag
            try:
                self._queue.get(timeout=remaining)
            except queue.Empty:
                return self._flag
        if self._flag and self._queue.empty():
            self._queue.put_nowait(None)
        return True


class SyncDaemon:
    """Coordinates push notifications, local inotify events, and Root ETag checks."""

    def __init__(self, config: SyncConfig) -> None:
        self.config = config
        self.state = StateDB(config.state_db_path)
        self.client = OwnCloudWebDAVClient(config)
        self.engine = SyncEngine(config, self.state, self.client)
        self.watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=config.local_debounce_sec,
            error_formatter=self._format_network_error,
            periodic_reconcile_interval_sec=config.local_reconcile_interval_sec,
        )
        self._remote_wake_event = _SignalSafeEvent()
        self._stop_event = _SignalSafeEvent()
        self._push_listener: ServerPushListener | None = None
        self._http_server: WebhookAndHealthServer | None = None
        self._remote_connected: bool = True
        self._last_error: str | None = None
        self._watcher_started: bool = False
        self._initial_local_reconcile_done: bool = False
        self._capabilities: ServerCapabilities = ServerCapabilities()
        self._discovery_completed: bool = False
        self._remote_consecutive_failures: int = 0
        self._remote_max_backoff_sec: float = max(300.0, config.root_check_interval_sec)
        self._next_remote_wait_sec: float = config.root_check_interval_sec
        self._running_thread: threading.Thread | None = None
        self._cleanup_lock = threading.RLock()
        self._cleaned_up: bool = False

    def trigger_remote_check(self, source: str = "push") -> None:
        self.engine.stats.push_events_received += 1
        logger.debug("Remote sync check triggered via %s", source)
        self._remote_wake_event.set()

    @staticmethod
    def _extract_safe_host(url: str) -> str:
        """Extracts hostname[:port] from a URL while stripping any embedded user:password@ credentials."""
        try:
            parsed = urlparse(url)
            if parsed.hostname:
                host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
                try:
                    port = parsed.port
                except ValueError:
                    port = None
                return f"{host}:{port}" if port else host
        except ValueError:
            pass
        without_scheme = re.sub(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", "", url)
        authority = re.split(r"[/?#]", without_scheme, maxsplit=1)[0]
        return authority.rsplit("@", 1)[-1] or "<redacted-url>"

    @staticmethod
    def _sanitize_error_text(text: str) -> str:
        """Strips 'for/with url: ...' suffixes and redacts full URL paths/credentials from error strings."""
        cleaned = re.sub(r"\s+(?:for|with)\s+url:\s+\S+", "", text, flags=re.IGNORECASE)
        cleaned = re.sub(
            r"(?:https?|wss?)://[^\s'\")]+",
            lambda m: SyncDaemon._extract_safe_host(m.group(0)),
            cleaned,
            flags=re.IGNORECASE,
        )
        cleaned = re.sub(r"/dav/spaces/[^\s'\"/]+", "/dav/spaces/<redacted>", cleaned)
        cleaned = re.sub(r"/remote\.php/dav/files/[^\s'\"/]+", "/remote.php/dav/files/<redacted>", cleaned)
        cleaned = re.sub(r"/remote\.php/dav/uploads/[^\s'\"/]+", "/remote.php/dav/uploads/<redacted>", cleaned)
        return cleaned.strip()

    @staticmethod
    def _format_http_error(host: str, exc: requests.HTTPError) -> str:
        """Formats an HTTP status error cleanly without leaking full URLs or stack traces."""
        status_code: int | None = None
        reason = ""
        if exc.response is not None:
            status_code = exc.response.status_code
            reason = (exc.response.reason or "").strip()
        if status_code is None:
            msg = str(exc)
            match = re.search(
                r"\b([1-5]\d{2})\s+(?:Server|Client)\s+Error:\s*([^:\n]+?)(?:(?::[^\n]*?)?\s+for\s+url:|$)",
                msg,
            )
            if match:
                status_code = int(match.group(1))
                if match.group(2):
                    reason = match.group(2).strip()
            else:
                sanitized_msg = SyncDaemon._sanitize_error_text(msg)
                fallback_match = re.search(
                    r"\bHTTP(?:/1\.[01]|/2(?:\.0)?)?[/\s]+([1-5]\d{2})\b",
                    sanitized_msg,
                    flags=re.IGNORECASE,
                ) or re.search(
                    r"(?<!port=)(?<!port:\s)(?<!port\s)(?<![.\d])([45]\d{2})(?!\d)",
                    sanitized_msg,
                )
                if fallback_match:
                    status_code = int(fallback_match.group(1))
        if status_code is not None and not reason:
            try:
                reason = HTTPStatus(status_code).phrase
            except ValueError:
                reason = ""
        if status_code is not None:
            detail = f"HTTP {status_code} ({reason})" if reason else f"HTTP {status_code}"
            if status_code in (401, 403):
                return (
                    f"Server returned {detail} for '{host}' "
                    "(authentication/authorization failed). Will retry automatically."
                )
            return f"Server returned {detail} for '{host}'. Will retry automatically."
        sanitized = SyncDaemon._sanitize_error_text(str(exc))
        return f"HTTP error communicating with '{host}': {sanitized}. Will retry automatically."

    def _format_network_error(self, exc: Exception) -> str:
        """Returns a concise, human-readable description of network, HTTP, and DNS errors."""
        msg = str(exc)
        host = self._extract_safe_host(self.config.owncloud_url)
        if isinstance(exc, requests.HTTPError):
            return self._format_http_error(host, exc)
        if "NameResolutionError" in msg or "Temporary failure in name resolution" in msg or "gaierror" in msg:
            return f"DNS lookup failed for '{host}' (temporary name resolution failure). Will retry automatically."
        if (
            isinstance(exc, requests.Timeout)
            or "ConnectTimeout" in msg
            or "Connection timed out" in msg
            or "Read timed out" in msg
            or "ReadTimeout" in msg
        ):
            return f"Connection timed out reaching '{host}'. Will retry automatically."
        if "ConnectionRefusedError" in msg or "Connection refused" in msg:
            return f"Connection refused by '{host}'. Will retry automatically."
        if "SSLError" in msg or "CERTIFICATE_VERIFY_FAILED" in msg:
            return f"TLS/SSL handshake failed connecting to '{host}': {self._sanitize_error_text(msg)}"
        return f"Network error connecting to '{host}': {self._sanitize_error_text(msg)}"

    def _record_remote_failure_backoff(self, exc: requests.RequestException) -> float:
        """Advances coordinator exponential backoff (honoring HTTP Retry-After) and returns the next wait."""
        self._remote_consecutive_failures += 1
        base = self.config.root_check_interval_sec
        try:
            exp_delay = min(
                base * (2 ** min(self._remote_consecutive_failures - 1, 1023)),
                self._remote_max_backoff_sec,
            )
        except OverflowError:
            exp_delay = self._remote_max_backoff_sec
        retry_after = LocalSyncWatcher._parse_retry_after(exc)
        if retry_after is not None:
            delay = min(max(exp_delay, retry_after), self._remote_max_backoff_sec)
        else:
            delay = exp_delay
        self._next_remote_wait_sec = delay
        return delay

    def _reset_remote_backoff(self) -> None:
        self._remote_consecutive_failures = 0
        self._next_remote_wait_sec = self.config.root_check_interval_sec
        self._last_error = None

    def get_health_status(self) -> tuple[bool, dict[str, object]]:
        """Reports daemon liveness, StateDB readability, and watcher health for GET /health."""
        db_ok = self.state.check_health()
        running_thread = self._running_thread
        coordinator_alive = bool(
            running_thread is not None
            and running_thread.is_alive()
            and not self._stop_event.is_set()
        )
        watcher_required = self.config.allows_local_to_remote and self._watcher_started
        watcher_alive = self.watcher.is_alive if self.config.allows_local_to_remote else None
        healthy = db_ok and coordinator_alive and (not watcher_required or bool(watcher_alive))
        details: dict[str, object] = {
            "db_ok": db_ok,
            "coordinator_alive": coordinator_alive,
            "remote_connected": self._remote_connected,
        }
        if self.config.allows_local_to_remote:
            details["watcher_alive"] = bool(watcher_alive)
        return healthy, details

    def get_runtime_stats(self) -> dict[str, object]:
        """Returns sanitized live runtime telemetry merged into GET /stats."""
        return {
            "remote_connected": self._remote_connected,
            "last_error": self._last_error,
            "watcher_alive": self.watcher.is_alive if self.config.allows_local_to_remote else False,
            "push_listener_active": bool(
                self._push_listener is not None and self._push_listener.is_active
            ),
            "pending_local_events": self.watcher.pending_event_count(),
            "deferred_retry_paths": (
                self.watcher.get_pending_retry_details(limit=20)
                if self.config.allows_local_to_remote
                else []
            ),
        }

    def get_error_diagnostics(self) -> dict[str, object]:
        """Returns sanitized per-path error diagnostics and retry queues for GET /errors."""
        report = self.engine.get_error_report()
        report["remote_connected"] = self._remote_connected
        report["last_error"] = self._last_error
        report["deferred_local_retries"] = (
            self.watcher.get_pending_retry_details(limit=50)
            if self.config.allows_local_to_remote
            else []
        )
        return report

    def _start_or_restart_push_listener(self, caps: ServerCapabilities) -> None:
        if not self.config.allows_remote_to_local or self._stop_event.is_set():
            return
        if self._push_listener is not None:
            try:
                self._push_listener.stop()
            except Exception as exc:
                logger.warning("Error stopping previous server push listener: %s", exc)
        self._push_listener = ServerPushListener(
            self.config,
            caps,
            on_push_event=lambda _: self.trigger_remote_check("server_push"),
        )
        self._push_listener.start()

    def run(self) -> None:
        # Publish _running_thread BEFORE checking _stop_event (paired with stop()'s
        # _stop_event.set() before reading _running_thread) to prevent a startup TOCTOU race.
        self._running_thread = threading.current_thread()
        try:
            if self._stop_event.is_set():
                return
            logger.info("Starting ownCloud Zero-Churn Sync Daemon...")
            logger.info("Local sync directory : %s", self.config.local_dir)
            logger.info("Remote ownCloud path : %s", self.config.remote_subpath)
            logger.info("State DB             : %s", self.config.state_db_path)
            logger.info("Sync direction       : %s", self.config.sync_direction)

            # Start health/webhook HTTP server immediately so Docker HEALTHCHECK and /stats
            # work while initial endpoint discovery and initial folder sync are running.
            self._http_server = WebhookAndHealthServer(
                self.config,
                self.engine,
                on_trigger=self.trigger_remote_check,
                health_provider=self.get_health_status,
                stats_provider=self.get_runtime_stats,
                errors_provider=self.get_error_diagnostics,
            )
            self._http_server.start()

            if self._stop_event.is_set():
                return

            try:
                caps = self.client.discover_endpoints()
            except requests.RequestException as exc:
                caps = ServerCapabilities(discovery_succeeded=False)
                self._remote_connected = False
                self._last_error = self._format_network_error(exc)
                self.watcher.notify_remote_disconnected()
                self._record_remote_failure_backoff(exc)
                logger.warning(
                    "Initial endpoint discovery deferred due to remote error (will retry on reconnect): %s",
                    self._last_error,
                )
            self._capabilities = caps
            self._discovery_completed = caps.discovery_succeeded
            if caps.discovery_succeeded:
                logger.info(
                    "Connected to %s %s",
                    caps.server_product,
                    caps.version_string or "(version hidden)",
                )
            else:
                self._remote_connected = False
                if self._last_error is None:
                    self._last_error = "Initial endpoint discovery incomplete (server unreachable)."
                self.watcher.notify_remote_disconnected()
                if self._remote_consecutive_failures == 0:
                    self._remote_consecutive_failures = 1

            # Initial reconciliation:
            # 1. Pull remote state via ETag tree diff
            # 2. Push any local files added/modified while offline (when allowed by sync_direction)
            if not self._stop_event.is_set() and self._discovery_completed:
                try:
                    self.engine.sync_from_remote()
                    if self.config.allows_local_to_remote and not self._stop_event.is_set():
                        self.engine.reconcile_local_untracked()
                    self._initial_local_reconcile_done = True
                    self._reset_remote_backoff()
                except requests.RequestException as exc:
                    self._remote_connected = False
                    self._last_error = self._format_network_error(exc)
                    self.watcher.notify_remote_disconnected()
                    delay = self._record_remote_failure_backoff(exc)
                    logger.warning(
                        "Initial sync deferred due to remote error (next attempt in %.1fs): %s",
                        delay,
                        self._last_error,
                    )
                except Exception as exc:
                    self._last_error = f"{type(exc).__name__}: {self._sanitize_error_text(str(exc))}"
                    logger.exception("Initial sync encountered an error (will retry in loop): %s", exc)

            # Start local inotify watcher when local -> remote pushes are enabled
            if not self._stop_event.is_set():
                if self.config.allows_local_to_remote:
                    self.watcher.start()
                    self._watcher_started = True
                else:
                    logger.info(
                        "Local inotify watcher disabled (sync_direction=%s).",
                        self.config.sync_direction,
                    )

                # Start remote server push listener when remote -> local sync is enabled
                if self.config.allows_remote_to_local:
                    if self._discovery_completed or self.config.push_endpoint_override:
                        self._start_or_restart_push_listener(self._capabilities)
                    else:
                        logger.info(
                            "Deferring remote server push listener startup until endpoint discovery succeeds."
                        )
                else:
                    logger.info(
                        "Remote server push listener disabled (sync_direction=%s).",
                        self.config.sync_direction,
                    )

            # Main coordinator loop: sleeps until woken by a push/webhook event or root_check_interval_sec
            # (with exponential backoff and Retry-After handling during outages).
            # Each check sends ONLY ONE Depth:0 PROPFIND on '/' unless the root ETag changed!
            while not self._stop_event.is_set():
                self._remote_wake_event.wait(timeout=self._next_remote_wait_sec)
                self._remote_wake_event.clear()
                if self._stop_event.is_set():
                    break
                try:
                    if not self._discovery_completed and not self._stop_event.is_set():
                        new_caps = self.client.discover_endpoints()
                        if not new_caps.discovery_succeeded:
                            raise requests.ConnectionError(
                                "Remote server still unreachable during endpoint discovery."
                            )
                        self._capabilities = new_caps
                        self._discovery_completed = True
                        logger.info(
                            "Endpoint discovery succeeded after reconnect: %s %s",
                            new_caps.server_product,
                            new_caps.version_string or "(version hidden)",
                        )
                        if (
                            self.config.allows_remote_to_local
                            and self.config.enable_server_push
                            and (new_caps.websocket_push_url or new_caps.sse_push_url)
                        ):
                            self._start_or_restart_push_listener(new_caps)

                    self.engine.sync_from_remote()
                    if not self._initial_local_reconcile_done and not self._stop_event.is_set():
                        if self.config.allows_local_to_remote:
                            self.engine.reconcile_local_untracked()
                        self._initial_local_reconcile_done = True
                    self._reset_remote_backoff()
                    if not self._remote_connected:
                        self._remote_connected = True
                        self.watcher.notify_remote_reconnected()
                        logger.info("Reconnected successfully to ownCloud server.")
                except requests.RequestException as exc:
                    delay = self._record_remote_failure_backoff(exc)
                    self._last_error = self._format_network_error(exc)
                    if self._remote_connected:
                        self._remote_connected = False
                        self.watcher.notify_remote_disconnected()
                        logger.warning(
                            "Remote connection lost during Root ETag check (next attempt in %.1fs): %s",
                            delay,
                            self._last_error,
                        )
                    else:
                        logger.debug(
                            "Still unable to reach remote server (next attempt in %.1fs): %s",
                            delay,
                            self._last_error,
                        )
                except Exception as exc:
                    self._last_error = f"{type(exc).__name__}: {self._sanitize_error_text(str(exc))}"
                    logger.exception("Error during remote Root ETag check: %s", exc)
        finally:
            try:
                self._cleanup_resources()
            finally:
                self._running_thread = None

    def request_stop(self) -> None:
        """Signal-safe shutdown trigger: only sets wakeup events without acquiring locks or doing I/O."""
        self._stop_event.set()
        self._remote_wake_event.set()

    def _cleanup_resources(self) -> None:
        """Idempotently stops background threads, flushes pending local changes, and closes HTTP client and StateDB."""
        with self._cleanup_lock:
            if self._cleaned_up:
                return
            self._cleaned_up = True

            logger.info("Shutting down sync daemon gracefully...")
            if self._push_listener:
                try:
                    self._push_listener.stop()
                except Exception as exc:
                    logger.warning("Error stopping server push listener during shutdown: %s", exc)
            if self._http_server:
                try:
                    self._http_server.stop()
                except Exception as exc:
                    logger.warning("Error stopping health/webhook HTTP server during shutdown: %s", exc)
            # Stop the observer and worker thread FIRST so no concurrent flush/event-drop race occurs.
            try:
                self.watcher.stop()
            except Exception as exc:
                logger.warning("Error stopping local watcher during shutdown: %s", exc)
            if (
                self.config.allows_local_to_remote
                and self._remote_connected
                and self.watcher.has_pending_events()
            ):
                try:
                    self.watcher.flush_now()
                except requests.RequestException as exc:
                    logger.warning(
                        "Unable to flush pending local changes during shutdown: %s",
                        self._format_network_error(exc),
                    )
                except Exception as exc:
                    logger.warning("Unable to flush pending local changes during shutdown: %s", exc)
            try:
                self.client.close()
            except Exception as exc:
                logger.warning("Error closing WebDAV HTTP client during shutdown: %s", exc)
            try:
                self.state.close()
            except Exception as exc:
                logger.warning("Error closing StateDB during shutdown: %s", exc)
            logger.info("Sync daemon stopped.")

    def stop(self) -> None:
        """Signals the daemon to stop and cleans up resources immediately if run() is not currently active."""
        self.request_stop()
        running_thread = self._running_thread
        if running_thread is None or not running_thread.is_alive():
            self._cleanup_resources()


def main() -> None:
    raw_initial_level = os.environ.get("LOG_LEVEL", "INFO").strip().upper() or "INFO"
    logging.basicConfig(
        level=VALID_LOG_LEVELS.get(raw_initial_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        config = SyncConfig.from_env()
    except ValueError as exc:
        logger.error("Configuration error: %s", exc)
        sys.exit(2)

    logging.getLogger().setLevel(VALID_LOG_LEVELS[config.log_level])

    daemon = SyncDaemon(config)

    def _handle_signal(_signum: int, _frame: object) -> None:
        # Must remain async-signal-safe: never log, acquire locks, join threads, or close SQLite here.
        daemon.request_stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    daemon.run()


if __name__ == "__main__":
    main()
