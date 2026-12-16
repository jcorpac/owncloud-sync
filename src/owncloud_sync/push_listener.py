from __future__ import annotations

import hmac
import json
import logging
import os
import re
import socket
import ssl
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable
from urllib.parse import urlparse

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
        self._conn_lock = threading.Lock()
        self._active_ws: object | None = None
        self._active_sse_resp: requests.Response | None = None
        self._connected: bool = False

    @staticmethod
    def _sanitize_url_for_log(url: str) -> str:
        """Strips embedded userinfo and query parameters from a push URL before logging."""
        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.hostname:
                return "<url>"
            host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
            port = parsed.port
            if port is not None:
                return f"{parsed.scheme}://{host}:{port}{parsed.path}"
            return f"{parsed.scheme}://{host}{parsed.path}"
        except Exception:
            return "<url>"

    @staticmethod
    def _sanitize_error(exc: Exception) -> str:
        """Removes embedded credentials/URLs from exception strings before logging."""
        text = re.sub(r"\s+(?:for|with)\s+url:\s+\S+", "", str(exc), flags=re.IGNORECASE)
        text = re.sub(r"(?:https?|wss?)://[^\s'\")]+", "<redacted-url>", text, flags=re.IGNORECASE)
        cleaned = text.strip()
        return cleaned or type(exc).__name__

    @property
    def is_configured(self) -> bool:
        return bool(
            self.config.enable_server_push
            and (self.capabilities.websocket_push_url or self.capabilities.sse_push_url)
        )

    @property
    def is_active(self) -> bool:
        return bool(
            self._thread is not None
            and self._thread.is_alive()
            and not self._stop_event.is_set()
        )

    @property
    def is_connected(self) -> bool:
        with self._conn_lock:
            return self._connected and self.is_active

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

    @staticmethod
    def _abort_sse_response(resp: object) -> None:
        """Aborts an in-flight streaming requests.Response without deadlocking on BufferedReader."""
        sock = None
        raw = getattr(resp, "raw", None)
        if raw is not None:
            fp = getattr(raw, "_fp", None)
            inner_fp = getattr(fp, "fp", None) if fp is not None else None
            sock_io = getattr(inner_fp, "raw", None) if inner_fp is not None else None
            sock = getattr(sock_io, "_sock", None)
            if sock is None:
                sock = getattr(inner_fp, "_sock", None)
            if sock is None:
                conn = getattr(raw, "_connection", None)
                sock = getattr(conn, "sock", None) if conn is not None else None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            if os.name == "nt" and hasattr(sock, "_real_close"):
                try:
                    sock._real_close()
                except OSError:
                    pass
            else:
                try:
                    sock.close()
                except OSError:
                    pass
            return
        try:
            close_fn = getattr(resp, "close", None)
            if callable(close_fn):
                close_fn()
        except Exception:
            pass

    def stop(self) -> None:
        self._stop_event.set()
        with self._conn_lock:
            ws = self._active_ws
            resp = self._active_sse_resp
            self._active_ws = None
            self._active_sse_resp = None
            self._connected = False
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        if resp is not None:
            self._abort_sse_response(resp)
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        if resp is not None:
            try:
                resp.close()
            except Exception:
                pass

    def _run_loop(self) -> None:
        backoff = 2.0
        while not self._stop_event.is_set():
            started_at = time.monotonic()
            try:
                if self.capabilities.websocket_push_url:
                    self._listen_websocket(self.capabilities.websocket_push_url)
                elif self.capabilities.sse_push_url:
                    self._listen_sse(self.capabilities.sse_push_url)
                if self._stop_event.is_set():
                    break
                if time.monotonic() - started_at >= 10.0:
                    backoff = 2.0
                logger.info(
                    "Push stream closed cleanly by server; reconnecting in %.1fs...",
                    backoff,
                )
                self._stop_event.wait(timeout=backoff)
                backoff = min(backoff * 2.0, 60.0)
            except requests.ReadTimeout:
                if self._stop_event.is_set():
                    break
                logger.debug("SSE push stream read timeout (idle); reconnecting...")
                backoff = 2.0
            except Exception as exc:
                if self._stop_event.is_set():
                    break
                if time.monotonic() - started_at >= 10.0:
                    backoff = 2.0
                logger.warning(
                    "Push stream disconnected (%s); reconnecting in %.1fs...",
                    self._sanitize_error(exc),
                    backoff,
                )
                self._stop_event.wait(timeout=backoff)
                backoff = min(backoff * 2.0, 60.0)

    def _listen_websocket(self, ws_url: str) -> None:
        if websocket is None:
            logger.warning(
                "websocket-client package is not installed; disabling WebSocket server push listener."
            )
            self._stop_event.set()
            return
        logger.info("Connecting to server push WebSocket: %s", self._sanitize_url_for_log(ws_url))
        sslopt = {} if self.config.verify_tls else {"cert_reqs": ssl.CERT_NONE}
        ws = websocket.create_connection(ws_url, timeout=90, sslopt=sslopt)
        with self._conn_lock:
            self._active_ws = ws
        if self._stop_event.is_set():
            try:
                ws.close()
            except Exception:
                pass
            with self._conn_lock:
                if self._active_ws is ws:
                    self._active_ws = None
            return
        timeout_exc = getattr(websocket, "WebSocketTimeoutException", TimeoutError)
        try:
            # Standard notify_push authentication handshake: send username then password
            ws.send(self.config.username)
            ws.send(self.config.password)
            while not self._stop_event.is_set():
                try:
                    msg = ws.recv()
                except (timeout_exc, TimeoutError):
                    if self._stop_event.is_set():
                        break
                    ws.ping()
                    continue
                if not msg:
                    break
                text = msg.decode("utf-8", errors="replace") if isinstance(msg, bytes) else str(msg)
                text = text.strip()
                if text == "authenticated":
                    with self._conn_lock:
                        self._connected = True
                    logger.info("Authenticated with remote push WebSocket server.")
                elif text in ("err: Invalid credentials", "err: Unauthorized"):
                    logger.error("Server push WebSocket rejected credentials: %s", text)
                    self._stop_event.set()
                    break
                elif "notify_file" in text or "file" in text.lower():
                    logger.info("Received real-time push event from server: %s", text)
                    self.on_push_event(text)
        finally:
            with self._conn_lock:
                if self._active_ws is ws:
                    self._active_ws = None
                self._connected = False
            try:
                ws.close()
            except Exception:
                pass

    def _listen_sse(self, sse_url: str) -> None:
        logger.info("Connecting to server push SSE endpoint: %s", self._sanitize_url_for_log(sse_url))
        resp = requests.get(
            sse_url,
            auth=(self.config.username, self.config.password),
            headers={"Accept": "text/event-stream"},
            stream=True,
            verify=self.config.verify_tls,
            timeout=(15, 90),
        )
        with self._conn_lock:
            self._active_sse_resp = resp
        try:
            if self._stop_event.is_set():
                return
            resp.raise_for_status()
            with self._conn_lock:
                self._connected = True
            try:
                for raw_line in resp.iter_lines(chunk_size=1, decode_unicode=True):
                    if self._stop_event.is_set():
                        break
                    if not raw_line:
                        continue
                    line = raw_line if isinstance(raw_line, str) else raw_line.decode("utf-8", errors="replace")
                    if line.startswith("data:"):
                        data = line[5:].strip()
                        logger.info("Received real-time SSE push event: %s", data[:120])
                        self.on_push_event(data)
            except (requests.RequestException, OSError):
                if self._stop_event.is_set():
                    return
                raise
        finally:
            with self._conn_lock:
                if self._active_sse_resp is resp:
                    self._active_sse_resp = None
                self._connected = False
            try:
                resp.close()
            except Exception:
                pass


class WebhookAndHealthServer:
    """
    Lightweight HTTP server exposing:
      - GET  /health       -> Docker healthcheck endpoint (verifies StateDB & daemon liveness)
      - GET  /stats        -> Churn reduction & runtime sync telemetry JSON
      - GET  /errors       -> Per-path error details, troubleshooting hints, and retry queue JSON
      - POST /notify       -> Immediate webhook trigger for remote sync check
      - POST /trigger-sync -> Alias for /notify
    """

    def __init__(
        self,
        config: SyncConfig,
        engine: SyncEngine,
        on_trigger: Callable[[str], None],
        *,
        health_provider: Callable[[], tuple[bool, dict[str, object]]] | None = None,
        stats_provider: Callable[[], dict[str, object]] | None = None,
        errors_provider: Callable[[], dict[str, object]] | None = None,
    ) -> None:
        self.config = config
        self.engine = engine
        self.on_trigger = on_trigger
        self.health_provider = health_provider
        self.stats_provider = stats_provider
        self.errors_provider = errors_provider
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            timeout = 10

            def _normalized_path(self) -> str:
                return urlparse(self.path).path

            def _drain_request_body(self, max_bytes: int = 65536) -> None:
                raw_len = self.headers.get("Content-Length")
                if not raw_len:
                    return
                try:
                    content_len = int(raw_len.strip())
                except ValueError:
                    return
                if content_len <= 0:
                    return
                try:
                    self.rfile.read(min(content_len, max_bytes))
                except OSError:
                    pass

            def do_GET(self) -> None:
                route = self._normalized_path()
                if route == "/health":
                    if parent.health_provider is not None:
                        try:
                            healthy, details = parent.health_provider()
                        except Exception:
                            healthy = False
                            details = {"error": "Health check failed"}
                        payload: dict[str, object] = {
                            "status": "ok" if healthy else "unhealthy",
                            "time": time.time(),
                        }
                        payload.update(details)
                        self._send_json(200 if healthy else 503, payload)
                        return
                    db_ok = parent.engine.state.check_health()
                    self._send_json(
                        200 if db_ok else 503,
                        {
                            "status": "ok" if db_ok else "unhealthy",
                            "time": time.time(),
                            "db_ok": db_ok,
                        },
                    )
                    return
                if route == "/stats":
                    try:
                        dirs, files = parent.engine.state.count_entries()
                    except Exception:
                        self._send_json(
                            503,
                            {
                                "status": "unhealthy",
                                "error": "State database unavailable",
                            },
                        )
                        return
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
                        "files_moved_locally": st.files_moved_locally,
                        "files_moved_remotely": st.files_moved_remotely,
                        "chunked_uploads": getattr(parent.engine.client, "chunked_uploads", 0),
                        "remote_deletes_applied_locally": st.remote_deletes_applied_locally,
                        "local_deletes_pushed_remotely": st.local_deletes_pushed_remotely,
                        "conflicts_resolved": st.conflicts_resolved,
                        "file_errors": st.file_errors,
                        "active_file_errors": parent.engine.active_error_count(),
                        "failing_files": parent.engine.get_active_errors_summary(limit=20),
                        "push_events_received": st.push_events_received,
                        "inotify_overflow_recoveries": st.inotify_overflow_recoveries,
                        "last_root_etag": st.last_root_etag,
                        "last_check_timestamp": st.last_check_timestamp,
                        "last_sync_timestamp": st.last_sync_timestamp,
                    }
                    if parent.stats_provider is not None:
                        try:
                            payload.update(parent.stats_provider())
                        except Exception:
                            pass
                    self._send_json(200, payload)
                    return
                if route == "/errors":
                    payload: dict[str, object] = {
                        "status": "ok",
                        "time": time.time(),
                    }
                    if parent.errors_provider is not None:
                        try:
                            payload.update(parent.errors_provider())
                        except Exception:
                            payload.update(parent.engine.get_error_report())
                    else:
                        payload.update(parent.engine.get_error_report())
                    self._send_json(200, payload)
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                route = self._normalized_path()
                if route not in ("/notify", "/trigger-sync"):
                    self.close_connection = True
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
                        self.close_connection = True
                        self._send_json(401, {"error": "Unauthorized"})
                        return

                self._drain_request_body()
                parent.on_trigger("webhook")
                self._send_json(202, {"status": "triggered"})

            def _send_json(self, status: int, data: dict) -> None:
                body = json.dumps(data, indent=2).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                if self.close_connection:
                    self.send_header("Connection", "close")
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
            "Started health/webhook HTTP server on http://%s:%d (/health, /stats, /errors, /notify)",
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
