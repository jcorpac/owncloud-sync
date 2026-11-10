from __future__ import annotations

import logging
import os
import signal
import sys
import threading
from urllib.parse import urlparse

import requests

from .config import SyncConfig
from .engine import SyncEngine
from .push_listener import ServerPushListener, WebhookAndHealthServer
from .state import StateDB
from .watcher import LocalSyncWatcher
from .webdav import OwnCloudWebDAVClient

logger = logging.getLogger(__name__)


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
        )
        self._remote_wake_event = threading.Event()
        self._stop_event = threading.Event()
        self._push_listener: ServerPushListener | None = None
        self._http_server: WebhookAndHealthServer | None = None
        self._remote_connected: bool = True

    def trigger_remote_check(self, source: str = "push") -> None:
        self.engine.stats.push_events_received += 1
        logger.debug("Remote sync check triggered via %s", source)
        self._remote_wake_event.set()

    def _format_network_error(self, exc: Exception) -> str:
        """Returns a concise, human-readable description of network/DNS errors."""
        msg = str(exc)
        host = urlparse(self.config.owncloud_url).netloc or self.config.owncloud_url
        if "NameResolutionError" in msg or "Temporary failure in name resolution" in msg or "gaierror" in msg:
            return f"DNS lookup failed for '{host}' (temporary name resolution failure). Will retry automatically."
        if "ConnectTimeout" in msg or "Connection timed out" in msg:
            return f"Connection timed out reaching '{host}'. Will retry automatically."
        if "ConnectionRefusedError" in msg or "Connection refused" in msg:
            return f"Connection refused by '{host}'. Will retry automatically."
        if "SSLError" in msg or "CERTIFICATE_VERIFY_FAILED" in msg:
            return f"TLS/SSL handshake failed connecting to '{host}': {exc}"
        return f"Network error connecting to '{host}': {exc}"

    def run(self) -> None:
        logger.info("Starting ownCloud Zero-Churn Sync Daemon...")
        logger.info("Local sync directory : %s", self.config.local_dir)
        logger.info("Remote ownCloud path : %s", self.config.remote_subpath)
        logger.info("State DB             : %s", self.config.state_db_path)

        # Start health/webhook HTTP server immediately so Docker HEALTHCHECK and /stats
        # work while initial endpoint discovery and initial folder sync are running.
        self._http_server = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=self.trigger_remote_check,
        )
        self._http_server.start()

        caps = self.client.discover_endpoints()
        logger.info(
            "Connected to %s %s",
            caps.server_product,
            caps.version_string or "(version hidden)",
        )

        # Initial reconciliation:
        # 1. Pull remote state via ETag tree diff
        # 2. Push any local files added/modified while offline
        try:
            self.engine.sync_from_remote()
            self.engine.reconcile_local_untracked()
        except Exception as exc:
            logger.exception("Initial sync encountered an error (will retry in loop): %s", exc)

        # Start local inotify watcher
        self.watcher.start()

        # Start remote server push listener (if supported by server)
        self._push_listener = ServerPushListener(
            self.config,
            caps,
            on_push_event=lambda _: self.trigger_remote_check("server_push"),
        )
        self._push_listener.start()

        # Main coordinator loop: sleeps until woken by a push/webhook event or root_check_interval_sec.
        # Each check sends ONLY ONE Depth:0 PROPFIND on '/' unless the root ETag changed!
        while not self._stop_event.is_set():
            self._remote_wake_event.wait(timeout=self.config.root_check_interval_sec)
            self._remote_wake_event.clear()
            if self._stop_event.is_set():
                break
            try:
                self.engine.sync_from_remote()
                if not self._remote_connected:
                    self._remote_connected = True
                    logger.info("Reconnected successfully to ownCloud server.")
            except (requests.ConnectionError, requests.Timeout) as exc:
                if self._remote_connected:
                    self._remote_connected = False
                    logger.warning(
                        "Remote connection lost during Root ETag check: %s",
                        self._format_network_error(exc),
                    )
                else:
                    logger.debug(
                        "Still unable to reach remote server: %s",
                        self._format_network_error(exc),
                    )
            except Exception as exc:
                logger.exception("Error during remote Root ETag check: %s", exc)

    def stop(self) -> None:
        if self._stop_event.is_set():
            return
        logger.info("Shutting down sync daemon gracefully...")
        self._stop_event.set()
        self._remote_wake_event.set()
        if self._push_listener:
            self._push_listener.stop()
        if self._http_server:
            self._http_server.stop()
        self.watcher.stop()
        self.state.close()
        logger.info("Sync daemon stopped.")


def main() -> None:
    log_level = os.environ.get("LOG_LEVEL", "INFO").upper()
    logging.basicConfig(
        level=getattr(logging, log_level, logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    try:
        config = SyncConfig.from_env()
    except ValueError as exc:
        logger.error("Configuration error: %s", exc)
        sys.exit(2)

    daemon = SyncDaemon(config)

    def _handle_signal(signum: int, _frame: object) -> None:
        logger.info("Received signal %d", signum)
        daemon.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    daemon.run()


if __name__ == "__main__":
    main()
