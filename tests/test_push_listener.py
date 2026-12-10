from __future__ import annotations

import base64
import contextlib
import json
import socket
import ssl
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

import requests

from _helpers import urlopen_local
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.push_listener import ServerPushListener, WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.webdav import ServerCapabilities
from test_sync_engine import FakeOwnCloudWebDAVClient


class PushListenerAndHttpServerTest(unittest.TestCase):
    """Dedicated tests for ServerPushListener (WS & SSE) and WebhookAndHealthServer."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.config = SyncConfig(
            owncloud_url="https://cloud.example.com",
            username="alice",
            password="push-listener-secret-pw!",
            local_dir=self.local_dir,
            state_db_path=self.base / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="webhook-secret-token!",
            verify_tls=False,
        )
        self.state = StateDB(self.config.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()

    # ------------------------------------------------------------------
    # ServerPushListener: SSE
    # ------------------------------------------------------------------

    def test_sse_listener_receives_chunked_and_unchunked_events_checks_auth_and_stops_fast(self) -> None:
        for mode in ("chunked", "unchunked"):
            with self.subTest(mode=mode):
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                srv.bind(("127.0.0.1", 0))
                srv.listen(1)
                port = srv.getsockname()[1]
                release = threading.Event()
                captured_req: list[bytes] = []

                def serve() -> None:
                    try:
                        conn, _ = srv.accept()
                        try:
                            captured_req.append(conn.recv(4096))
                            if mode == "chunked":
                                chunk1 = b": keepalive\n\ndata: evt-one\n\n"
                                chunk2 = b"data: evt-two\n\n"
                                body = (
                                    b"HTTP/1.1 200 OK\r\n"
                                    b"Content-Type: text/event-stream\r\n"
                                    b"Transfer-Encoding: chunked\r\n\r\n"
                                    + f"{len(chunk1):x}\r\n".encode("ascii")
                                    + chunk1
                                    + b"\r\n"
                                    + f"{len(chunk2):x}\r\n".encode("ascii")
                                    + chunk2
                                    + b"\r\n"
                                )
                            else:
                                body = (
                                    b"HTTP/1.1 200 OK\r\n"
                                    b"Content-Type: text/event-stream\r\n\r\n"
                                    b": keepalive\n\n"
                                    b"data: evt-one\n\n"
                                    b"data: evt-two\n\n"
                                )
                            conn.sendall(body)
                            release.wait(timeout=4.0)
                        finally:
                            with contextlib.suppress(OSError):
                                conn.close()
                    finally:
                        with contextlib.suppress(OSError):
                            srv.close()

                t_srv = threading.Thread(target=serve, daemon=True)
                t_srv.start()

                events: list[str] = []
                got_two = threading.Event()

                def on_evt(payload: str) -> None:
                    events.append(payload)
                    if len(events) >= 2:
                        got_two.set()

                caps = ServerCapabilities(sse_push_url=f"http://127.0.0.1:{port}/sse")
                listener = ServerPushListener(self.config, caps, on_push_event=on_evt)
                real_get = requests.get
                seen_verify: list[bool] = []

                def local_get(*args, **kwargs):
                    seen_verify.append(bool(kwargs.get("verify", True)))
                    kwargs["proxies"] = {"http": None, "https": None}
                    return real_get(*args, **kwargs)

                try:
                    with patch("owncloud_sync.push_listener.requests.get", side_effect=local_get):
                        listener.start()
                        self.assertTrue(got_two.wait(timeout=2.0), f"Timed out waiting for SSE ({mode})")
                        self.assertEqual(events, ["evt-one", "evt-two"])
                        self.assertTrue(listener.is_connected)
                        t0 = time.monotonic()
                        listener.stop()
                        elapsed = time.monotonic() - t0
                finally:
                    listener.stop()
                    release.set()
                    t_srv.join(timeout=2.0)

                self.assertLess(elapsed, 1.0, f"SSE stop() stalled ({elapsed:.2f}s) in {mode} mode")
                self.assertFalse(listener.is_active)
                self.assertFalse(listener.is_connected)
                self.assertEqual(seen_verify, [False])
                expected_auth = base64.b64encode(
                    f"{self.config.username}:{self.config.password}".encode("utf-8")
                ).decode("ascii")
                self.assertIn(f"Authorization: Basic {expected_auth}".encode("ascii"), captured_req[0])

    # ------------------------------------------------------------------
    # ServerPushListener: WebSocket, Keepalive, Auth Reject & Backoff
    # ------------------------------------------------------------------

    def test_websocket_listener_sslopt_ping_keepalive_events_and_immediate_stop(self) -> None:
        received: list[str] = []
        sent_frames: list[str] = []
        ping_evt = threading.Event()
        closed_evt = threading.Event()
        seen_sslopt: list[dict] = []
        step = [0]

        class FakeWS:
            def send(self, data: str) -> None:
                sent_frames.append(data)

            def recv(self) -> str | bytes:
                step[0] += 1
                if step[0] == 1:
                    return b"authenticated"
                if step[0] == 2:
                    raise TimeoutError("idle")
                if step[0] == 3:
                    return b"notify_file"
                closed_evt.wait(timeout=5.0)
                return ""

            def ping(self) -> None:
                ping_evt.set()

            def close(self) -> None:
                closed_evt.set()

        def fake_create(url: str, *, timeout: int, sslopt: dict):
            seen_sslopt.append(dict(sslopt))
            return FakeWS()

        fake_ws_mod = types.SimpleNamespace(
            create_connection=fake_create,
            WebSocketTimeoutException=TimeoutError,
        )
        caps = ServerCapabilities(websocket_push_url="wss://cloud.example.com/push")
        listener = ServerPushListener(self.config, caps, on_push_event=received.append)

        with patch("owncloud_sync.push_listener.websocket", fake_ws_mod):
            listener.start()
            self.assertTrue(ping_evt.wait(timeout=2.0))
            deadline = time.monotonic() + 2.0
            while not received and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(listener.is_connected)
            t0 = time.monotonic()
            listener.stop()
            elapsed = time.monotonic() - t0

        self.assertLess(elapsed, 1.0)
        self.assertEqual(seen_sslopt, [{"cert_reqs": ssl.CERT_NONE}])
        self.assertEqual(sent_frames, [self.config.username, self.config.password])
        self.assertEqual(received, ["notify_file"])
        self.assertFalse(listener.is_connected)

    def test_push_listener_run_loop_backoff_cap_clean_eof_and_unconfigured_noop(self) -> None:
        # Unconfigured listener does not spawn a thread
        unconfigured = ServerPushListener(self.config, ServerCapabilities(), on_push_event=lambda _: None)
        self.assertFalse(unconfigured.is_configured)
        unconfigured.start()
        self.assertFalse(unconfigured.is_active)
        unconfigured.stop()

        # Exponential backoff on repeated errors caps at 60s and resets after healthy duration
        caps = ServerCapabilities(sse_push_url="https://cloud.example.com/sse")
        listener = ServerPushListener(self.config, caps, on_push_event=lambda _: None)
        wait_timeouts: list[float] = []
        attempts = [0]

        def fake_wait(timeout: float | None = None) -> bool:
            if timeout is not None:
                wait_timeouts.append(timeout)
            if len(wait_timeouts) >= 7:
                listener._stop_event.set()
                return True
            return False

        def failing_sse(_url: str) -> None:
            attempts[0] += 1
            if attempts[0] == 7:
                # Clean EOF also triggers backoff instead of spinning
                return
            raise requests.ConnectionError("boom https://alice:secret_pw@cloud.example.com/sse?tok=1")

        with (
            patch.object(listener, "_listen_sse", side_effect=failing_sse),
            patch.object(listener._stop_event, "wait", side_effect=fake_wait),
            self.assertLogs("owncloud_sync.push_listener", level="WARNING") as cm,
        ):
            listener._run_loop()

        self.assertEqual(wait_timeouts, [2.0, 4.0, 8.0, 16.0, 32.0, 60.0, 60.0])
        self.assertNotIn("secret_pw", "\n".join(cm.output))
        self.assertNotIn("tok=1", "\n".join(cm.output))

    def test_push_listener_ws_invalid_credentials_stops_without_retrying(self) -> None:
        connects = [0]

        class BadCredsWS:
            def send(self, _data: str) -> None:
                pass

            def recv(self) -> str:
                return "err: Invalid credentials"

            def close(self) -> None:
                pass

        def fake_create(*args, **kwargs):
            connects[0] += 1
            return BadCredsWS()

        fake_ws_mod = types.SimpleNamespace(
            create_connection=fake_create,
            WebSocketTimeoutException=TimeoutError,
        )
        caps = ServerCapabilities(websocket_push_url="wss://cloud.example.com/push")
        listener = ServerPushListener(self.config, caps, on_push_event=lambda _: None)

        with (
            patch("owncloud_sync.push_listener.websocket", fake_ws_mod),
            self.assertLogs("owncloud_sync.push_listener", level="ERROR"),
        ):
            listener._run_loop()
        self.assertEqual(connects[0], 1)
        self.assertTrue(listener._stop_event.is_set())

    # ------------------------------------------------------------------
    # WebhookAndHealthServer
    # ------------------------------------------------------------------

    def test_webhook_server_routes_query_strings_auth_and_health_503(self) -> None:
        triggers: list[str] = []
        healthy_flag = [True]

        server = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=triggers.append,
            health_provider=lambda: (healthy_flag[0], {"watcher_alive": healthy_flag[0]}),
            stats_provider=lambda: {"remote_connected": True, "pending_local_events": 3},
        )
        server.start()
        try:
            port = server._server.server_port

            # GET /health with query string -> 200
            with urlopen_local(f"http://127.0.0.1:{port}/health?source=docker") as resp:
                self.assertEqual(resp.status, 200)
                data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(data["status"], "ok")
                self.assertTrue(data["watcher_alive"])

            # Flip health provider -> 503
            healthy_flag[0] = False
            with self.assertRaises(urllib.error.HTTPError) as ctx_503:
                urlopen_local(f"http://127.0.0.1:{port}/health")
            self.assertEqual(ctx_503.exception.code, 503)
            unhealthy_body = json.loads(ctx_503.exception.read().decode("utf-8"))
            ctx_503.exception.close()
            self.assertEqual(unhealthy_body["status"], "unhealthy")

            # GET /stats with query string merges stats_provider
            with urlopen_local(f"http://127.0.0.1:{port}/stats?pretty=1") as resp:
                self.assertEqual(resp.status, 200)
                stats = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(stats["remote_connected"])
                self.assertEqual(stats["pending_local_events"], 3)
                self.assertIn("files_moved_locally", stats)
                self.assertIn("files_moved_remotely", stats)

            # GET unknown route -> 404
            with self.assertRaises(urllib.error.HTTPError) as ctx_404:
                urlopen_local(f"http://127.0.0.1:{port}/nope")
            self.assertEqual(ctx_404.exception.code, 404)
            ctx_404.exception.close()

            # POST /notify with X-Webhook-Secret and body -> 202
            req_hdr = urllib.request.Request(
                f"http://127.0.0.1:{port}/notify?event=file",
                data=b'{"event":"created"}',
                method="POST",
                headers={"X-Webhook-Secret": self.config.webhook_secret},
            )
            with urlopen_local(req_hdr) as resp:
                self.assertEqual(resp.status, 202)

            # POST /trigger-sync with lowercase `bearer` prefix -> 202
            req_bearer = urllib.request.Request(
                f"http://127.0.0.1:{port}/trigger-sync",
                data=b"",
                method="POST",
                headers={"Authorization": f"bearer {self.config.webhook_secret}"},
            )
            with urlopen_local(req_bearer) as resp:
                self.assertEqual(resp.status, 202)

            self.assertEqual(triggers, ["webhook", "webhook"])
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
