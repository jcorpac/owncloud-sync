from __future__ import annotations

import base64
import contextlib
import socket
import ssl
import threading
import time
import types
import unittest
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.push_listener import ServerPushListener
from owncloud_sync.webdav import ServerCapabilities
from tests._fixtures import PushListenerTestCase, SeededEngineTestCase, SyncEngineTestCase


class PushListenerUnitTest(PushListenerTestCase):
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


class PushListenerEngineTest(SyncEngineTestCase):
    def test_push_listener_stop_unblocks_immediately_ping_on_timeout_missing_ws_and_sanitized_logs(self) -> None:
        # 1. websocket is None disables cleanly without AttributeError
        caps_ws = ServerCapabilities(websocket_push_url="wss://user:topsecret@owncloud.example.com/push?tok=abc")
        listener_no_ws = ServerPushListener(self.config, caps_ws, on_push_event=lambda _: None)
        with (
            patch("owncloud_sync.push_listener.websocket", None),
            self.assertLogs("owncloud_sync.push_listener", level="WARNING") as cm,
        ):
            listener_no_ws._listen_websocket(caps_ws.websocket_push_url or "")
        self.assertIn("websocket-client", "\n".join(cm.output))
        self.assertNotIn("topsecret", "\n".join(cm.output))

        # 2. Idle WebSocketTimeoutException sends ping() and stop() closes active socket immediately
        received: list[str] = []
        ping_called = threading.Event()
        closed_evt = threading.Event()
        call_idx = 0

        class FakeWS:
            def send(self, _data: str) -> None:
                pass

            def recv(self) -> str:
                nonlocal call_idx
                call_idx += 1
                if call_idx == 1:
                    return "authenticated"
                if call_idx == 2:
                    raise TimeoutError("timed out")
                if call_idx == 3:
                    return "notify_file"
                closed_evt.wait(timeout=10.0)
                return ""

            def ping(self) -> None:
                ping_called.set()

            def close(self) -> None:
                closed_evt.set()

        fake_ws_mod = types.SimpleNamespace(
            create_connection=lambda *args, **kwargs: FakeWS(),
            WebSocketTimeoutException=TimeoutError,
        )
        listener = ServerPushListener(self.config, caps_ws, on_push_event=received.append)
        with patch("owncloud_sync.push_listener.websocket", fake_ws_mod):
            listener.start()
            self.assertTrue(ping_called.wait(timeout=2.0))
            deadline = time.monotonic() + 2.0
            while not received and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(received, ["notify_file"])
            self.assertTrue(listener.is_active)
            t0 = time.monotonic()
            listener.stop()
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0, "ServerPushListener.stop() should unblock immediately")
            self.assertFalse(listener.is_active)

        # 3. Error sanitization redacts embedded URLs/credentials
        sanitized = ServerPushListener._sanitize_error(
            requests.ConnectionError("Failed for url: https://u:supersecret@host/sse?key=123")
        )
        self.assertNotIn("supersecret", sanitized)
        self.assertNotIn("key=123", sanitized)

    def test_bug_push_listener_sse_stop_blocks_on_open_socket(self) -> None:
        """
        BUG EXPOSURE (push_listener.py:109-129, 215-251): When `_listen_sse()` is blocked reading
        from a live SSE socket, `stop()` calls `resp.close()`, which deadlocks behind Python's
        `BufferedReader` lock until the socket receives data or hits the 90s ReadTimeout instead
        of unblocking immediately.
        """
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        server_release = threading.Event()

        def sse_server() -> None:
            try:
                conn, _ = srv.accept()
                try:
                    conn.recv(4096)
                    conn.sendall(
                        b"HTTP/1.1 200 OK\r\n"
                        b"Content-Type: text/event-stream\r\n"
                        b"Transfer-Encoding: chunked\r\n\r\n"
                        b"d\r\ndata: ping1\n\n\r\n"
                    )
                    # Hold socket open for 4s (simulating an idle 90s SSE connection)
                    server_release.wait(timeout=4.0)
                finally:
                    conn.close()
            finally:
                srv.close()

        t_srv = threading.Thread(target=sse_server, daemon=True)
        t_srv.start()

        received_sse: list[str] = []
        first_event = threading.Event()

        def on_sse(data: str) -> None:
            received_sse.append(data)
            first_event.set()

        caps_sse = ServerCapabilities(sse_push_url=f"http://127.0.0.1:{port}/sse")
        listener_sse = ServerPushListener(self.config, caps_sse, on_push_event=on_sse)

        # Bypass any ambient HTTP_PROXY env vars for loopback test
        real_requests_get = requests.get

        def no_proxy_get(*args, **kwargs):
            kwargs.setdefault("proxies", {"http": None, "https": None})
            return real_requests_get(*args, **kwargs)

        try:
            with patch("owncloud_sync.push_listener.requests.get", side_effect=no_proxy_get):
                listener_sse.start()
                self.assertTrue(first_event.wait(timeout=2.0), "Expected initial SSE event")
                time.sleep(0.1)  # Ensure listener thread is blocked in iter_lines/recv
                t0 = time.monotonic()
                listener_sse.stop()
                elapsed = time.monotonic() - t0
        finally:
            server_release.set()
            t_srv.join(timeout=2.0)

        self.assertLess(
            elapsed,
            1.0,
            f"ServerPushListener.stop() blocked for {elapsed:.2f}s on open SSE socket instead of unblocking immediately",
        )

    def test_bug_push_listener_run_loop_spins_on_clean_eof(self) -> None:
        """
        BUG EXPOSURE (push_listener.py:131-145): In `_run_loop()`, when `_listen_websocket()`
        returns normally on clean EOF (`ws.recv()` returns `""`), `backoff` resets to 2.0 and
        the loop reconnects immediately with zero sleep, hammering the server in a tight CPU loop
        and repeatedly transmitting credentials.
        """
        connect_count = 0

        class CleanEofWS:
            def send(self, _data: str) -> None:
                pass

            def recv(self) -> str:
                return ""  # Clean server close / EOF

            def close(self) -> None:
                pass

        def counting_connect(*args, **kwargs):
            nonlocal connect_count
            connect_count += 1
            if connect_count >= 10:
                listener_ws._stop_event.set()
            return CleanEofWS()

        caps_ws = ServerCapabilities(websocket_push_url="wss://owncloud.example.com/push")
        listener_ws = ServerPushListener(self.config, caps_ws, on_push_event=lambda _: None)
        fake_ws_mod = types.SimpleNamespace(
            create_connection=counting_connect,
            WebSocketTimeoutException=TimeoutError,
        )
        with patch("owncloud_sync.push_listener.websocket", fake_ws_mod):
            listener_ws.start()
            time.sleep(0.15)
            listener_ws.stop()

        self.assertLessEqual(
            connect_count,
            2,
            f"_run_loop() spun {connect_count} reconnects in 150ms on clean EOF with zero backoff!",
        )

    def test_bug_push_listener_sse_buffers_small_unchunked_events(self) -> None:
        """
        BUG EXPOSURE (push_listener.py:233): `resp.iter_lines(decode_unicode=True)` uses
        requests' default `chunk_size=512`. On non-chunked SSE streams (HTTP/1.0 or close-delimited
        HTTP/1.1 without `Transfer-Encoding: chunked`), `urllib3.HTTPResponse.stream(512)` blocks
        until 512 bytes arrive or the socket closes, stalling small real-time SSE events instead of
        delivering them immediately (`chunk_size=1`).
        """
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        release_server = threading.Event()
        delivered = threading.Event()
        received: list[str] = []

        def sse_server() -> None:
            conn, _ = srv.accept()
            try:
                conn.recv(4096)
                # Valid HTTP/1.1 close-delimited SSE stream (not chunked) sending a <512-byte event
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: text/event-stream\r\n"
                    b"Cache-Control: no-cache\r\n"
                    b"\r\n"
                    b"data: notify_file\n\n"
                )
                release_server.wait(timeout=2.0)
            finally:
                with contextlib.suppress(Exception):
                    conn.close()
                srv.close()

        t_srv = threading.Thread(target=sse_server, daemon=True)
        t_srv.start()

        sse_url = f"http://127.0.0.1:{port}/events"
        caps = ServerCapabilities(sse_push_url=sse_url)

        def on_event(payload: str) -> None:
            received.append(payload)
            delivered.set()

        listener = ServerPushListener(self.config, caps, on_push_event=on_event)
        orig_get = requests.get

        def local_get(*args, **kwargs):
            kwargs["proxies"] = {"http": None, "https": None}
            kwargs["timeout"] = (1, 1.5)
            return orig_get(*args, **kwargs)

        try:
            with patch("owncloud_sync.push_listener.requests.get", side_effect=local_get):
                t_listen = threading.Thread(
                    target=listener._listen_sse,
                    args=(sse_url,),
                    daemon=True,
                )
                t_listen.start()
                got_it = delivered.wait(timeout=0.5)
                release_server.set()
                listener.stop()
                t_listen.join(timeout=2.5)
        finally:
            release_server.set()
            t_srv.join(timeout=2.0)

        self.assertTrue(
            got_it and received == ["notify_file"],
            "Small (<512B) unchunked SSE event stalled due to iter_lines() default chunk_size=512",
        )

    def test_push_listener_sse_read_timeout_ws_auth_reject_and_url_sanitizer(self) -> None:
        # 1. URL sanitizer strips userinfo, query params, and formats IPv6 safely
        self.assertEqual(
            ServerPushListener._sanitize_url_for_log("wss://u:secret@[::1]:8443/push?token=abc"),
            "wss://[::1]:8443/push",
        )
        self.assertEqual(ServerPushListener._sanitize_url_for_log("not-a-url"), "<url>")

        # 2. WebSocket auth rejection sets _stop_event and terminates without retry storm
        class RejectWS:
            def send(self, _data: str) -> None:
                pass

            def recv(self) -> str:
                return "err: Unauthorized"

            def close(self) -> None:
                pass

        caps_ws = ServerCapabilities(websocket_push_url="wss://owncloud.example.com/push")
        ws_listener = ServerPushListener(self.config, caps_ws, on_push_event=lambda _: None)
        fake_ws_mod = types.SimpleNamespace(
            create_connection=lambda *a, **kw: RejectWS(),
            WebSocketTimeoutException=TimeoutError,
        )
        with (
            patch("owncloud_sync.push_listener.websocket", fake_ws_mod),
            self.assertLogs("owncloud_sync.push_listener", level="ERROR") as cm,
        ):
            ws_listener._run_loop()
        self.assertTrue(ws_listener._stop_event.is_set())
        self.assertIn("rejected credentials", "\n".join(cm.output))

        # 3. SSE ReadTimeout reconnects cleanly without WARNING spam
        sse_calls = [0]

        def sse_side_effect(_url: str) -> None:
            sse_calls[0] += 1
            if sse_calls[0] == 1:
                raise requests.ReadTimeout("idle timeout")
            sse_listener._stop_event.set()

        caps_sse = ServerCapabilities(sse_push_url="https://owncloud.example.com/sse")
        sse_listener = ServerPushListener(self.config, caps_sse, on_push_event=lambda _: None)
        with patch.object(sse_listener, "_listen_sse", side_effect=sse_side_effect):
            sse_listener._run_loop()
        self.assertEqual(sse_calls[0], 2)


class PushListenerSeededTest(SeededEngineTestCase):
    def test_server_push_listener_websocket_handshake_and_notify_event(self) -> None:
        caps = ServerCapabilities(websocket_push_url="wss://owncloud.example.com/push/ws")
        events: list[str] = []
        listener = ServerPushListener(self.config, caps, on_push_event=events.append)
        self.assertTrue(listener.is_configured)

        fake_ws = MagicMock()
        # Simulate authentication success, a file notification, and then empty close
        fake_ws.recv.side_effect = ["authenticated", "notify_file", ""]
        fake_ws_module = MagicMock()
        fake_ws_module.create_connection.return_value = fake_ws

        with patch("owncloud_sync.push_listener.websocket", fake_ws_module):
            listener._listen_websocket("wss://owncloud.example.com/push/ws")

        fake_ws.send.assert_any_call(self.config.username)
        fake_ws.send.assert_any_call(self.config.password)
        self.assertEqual(events, ["notify_file"])
        fake_ws.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
