from __future__ import annotations

import hmac
import json
import logging
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

import requests

try:
    import websocket
except ImportError:  # pragma: no cover
    websocket = None  # type: ignore[assignment]

from .config import SyncConfig
from .engine import SyncEngine
from .webdav import ServerCapabilities

logger = logging.getLogger(__name__)


class ServerPushListener:
    """
    Subscribes to ownCloud/Nextcloud notify_push WebSocket or SSE streams when available,
    waking the sync coordinator immediately on remote file changes.
    """

    def __init__(
        self,
        config: SyncConfig,
        capabilities: ServerCapabilities,
        on_push_event: Callable[[str], None],
    ) -> None:
        self.config = config
        self.capabilities = capabilities
        self.on_push_event = on_push_event
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    @property
    def is_configured(self) -> bool:
        return bool(
            self.config.enable_server_push
            and (self.capabilities.websocket_push_url or self.capabilities.sse_push_url)
        )

    def start(self) -> None:
        if not self.is_configured:
            logger.info(
                "Remote server does not advertise a notify_push/SSE endpoint; "
                "relying on single-request Root ETag checks (Depth:0) + local inotify."
            )
            return

        self._stop_event.clear()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="remote-push-listener",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None

    def _run_loop(self) -> None:
        backoff = 2.0
        while not self._stop_event.is_set():
            try:
                if self.capabilities.websocket_push_url:
                    self._listen_websocket(self.capabilities.websocket_push_url)
                elif self.capabilities.sse_push_url:
                    self._listen_sse(self.capabilities.sse_push_url)
                backoff = 2.0
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                logger.warning(
                    "Push stream disconnected (%s); reconnecting in %.1fs...",
                    exc,
                    backoff,
                )
                self._stop_event.wait(timeout=backoff)
                backoff = min(backoff * 2.0, 60.0)

    def _listen_websocket(self, ws_url: str) -> None:
        logger.info("Connecting to server push WebSocket: %s", ws_url)
        sslopt = {} if self.config.verify_tls else {"cert_reqs": ssl.CERT_NONE}
        ws = websocket.create_connection(ws_url, timeout=90, sslopt=sslopt)
        try:
            # Standard notify_push authentication handshake: send username then password
            ws.send(self.config.username)
            ws.send(self.config.password)
            while not self._stop_event.is_set():
                msg = ws.recv()
                if not msg:
                    break
                text = msg.decode("utf-8", errors="replace") if isinstance(msg, bytes) else str(msg)
                text = text.strip()
                if text == "authenticated":
                    logger.info("Authenticated with remote push WebSocket server.")
                elif text in ("err: Invalid credentials", "err: Unauthorized"):
                    logger.error("Server push WebSocket rejected credentials: %s", text)
                    self._stop_event.set()
                    break
                elif "notify_file" in text or "file" in text.lower():
                    logger.info("Received real-time push event from server: %s", text)
                    self.on_push_event(text)
        finally:
            try:
                ws.close()
            except Exception:
                pass

    def _listen_sse(self, sse_url: str) -> None:
        logger.info("Connecting to server push SSE endpoint: %s", sse_url)
        with requests.get(
            sse_url,
            auth=(self.config.username, self.config.password),
            headers={"Accept": "text/event-stream"},
            stream=True,
            verify=self.config.verify_tls,
            timeout=(15, 90),
        ) as resp:
            resp.raise_for_status()
            for raw_line in resp.iter_lines(decode_unicode=True):
                if self._stop_event.is_set():
                    break
                if not raw_line:
                    continue
                line = raw_line if isinstance(raw_line, str) else raw_line.decode("utf-8", errors="replace")
                if line.startswith("data:"):
                    data = line[5:].strip()
                    logger.info("Received real-time SSE push event: %s", data[:120])
                    self.on_push_event(data)


class WebhookAndHealthServer:
    """
    Lightweight HTTP server exposing:
      - GET  /health       -> Docker healthcheck endpoint
      - GET  /stats        -> Churn reduction & sync telemetry JSON
      - POST /notify       -> Immediate webhook trigger for remote sync check
      - POST /trigger-sync -> Alias for /notify
    """

    def __init__(
        self,
        config: SyncConfig,
        engine: SyncEngine,
        on_trigger: Callable[[str], None],
    ) -> None:
        self.config = config
        self.engine = engine
        self.on_trigger = on_trigger
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/health":
                    self._send_json(200, {"status": "ok", "time": time.time()})
                    return
                if self.path == "/stats":
                    dirs, files = parent.engine.state.count_entries()
                    st = parent.engine.stats
                    payload = {
                        "status": "ok",
                        "sync_direction": parent.config.sync_direction,
                        "tracked_directories": dirs,
                        "tracked_files": files,
                        "root_etag_checks_depth0": st.root_etag_checks,
                        "skipped_unchanged_roots": st.skipped_unchanged_roots,
                        "selective_folder_scans_depth1": st.selective_folder_scans,
                        "pruned_unchanged_dirs": st.pruned_unchanged_dirs,
                        "files_downloaded": st.files_downloaded,
                        "files_uploaded": st.files_uploaded,
                        "files_linked_existing": st.files_linked_existing,
                        "remote_deletes_applied_locally": st.remote_deletes_applied_locally,
                        "local_deletes_pushed_remotely": st.local_deletes_pushed_remotely,
                        "conflicts_resolved": st.conflicts_resolved,
                        "file_errors": st.file_errors,
                        "push_events_received": st.push_events_received,
                        "inotify_overflow_recoveries": st.inotify_overflow_recoveries,
                        "last_root_etag": st.last_root_etag,
                        "last_check_timestamp": st.last_check_timestamp,
                        "last_sync_timestamp": st.last_sync_timestamp,
                    }
                    self._send_json(200, payload)
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                if self.path not in ("/notify", "/trigger-sync"):
                    self._send_json(404, {"error": "Not found"})
                    return

                expected_secret = parent.config.webhook_secret
                if expected_secret:
                    provided = self.headers.get("X-Webhook-Secret", "").strip()
                    if not provided:
                        auth_hdr = self.headers.get("Authorization", "").strip()
                        if auth_hdr[:7].lower() == "bearer ":
                            provided = auth_hdr[7:].strip()
                    if not provided or not hmac.compare_digest(provided, expected_secret):
                        self._send_json(401, {"error": "Unauthorized"})
                        return

                parent.on_trigger("webhook")
                self._send_json(202, {"status": "triggered"})

            def _send_json(self, status: int, data: dict) -> None:
                body = json.dumps(data, indent=2).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args) -> None:
                # Silence noisy healthcheck access logs
                pass

        self._server = ThreadingHTTPServer(
            (self.config.webhook_host, self.config.webhook_port),
            Handler,
        )
        self._thread = threading.Thread(
            target=self._server.serve_forever,
            name="webhook-health-server",
            daemon=True,
        )
        self._thread.start()
        logger.info(
            "Started health/webhook HTTP server on http://%s:%d (/health, /stats, /notify)",
            self.config.webhook_host,
            self.config.webhook_port,
        )

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
