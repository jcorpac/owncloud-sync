from __future__ import annotations

import json
import socket
import time
import unittest
import urllib.error
import urllib.request

from owncloud_sync.config import SyncConfig
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from tests._fixtures import DaemonResilienceTestCase, PushListenerTestCase, SeededEngineTestCase, SyncEngineTestCase
from tests._helpers import urlopen_local


class WebhookHttpServerPushListenerTest(PushListenerTestCase):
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


class WebhookHttpServerDaemonResilienceTest(DaemonResilienceTestCase):
    def test_webhook_server_open_mode_without_secret_and_404_routes(self) -> None:
        """When webhook_secret is None, POST /notify succeeds without auth; unknown GET/POST return 404."""
        self.config.webhook_secret = None
        triggered: list[str] = []
        server = WebhookAndHealthServer(self.config, self.engine, on_trigger=triggered.append)
        server.start()
        try:
            assert server._server is not None
            base_url = f"http://127.0.0.1:{server._server.server_port}"

            req_notify = urllib.request.Request(f"{base_url}/notify", method="POST")
            with urlopen_local(req_notify, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
                self.assertEqual(json.loads(resp.read().decode("utf-8"))["status"], "triggered")
            self.assertEqual(triggered, ["webhook"])

            with self.assertRaises(urllib.error.HTTPError) as get_404:
                urlopen_local(f"{base_url}/does-not-exist", timeout=5)
            self.assertEqual(get_404.exception.code, 404)

            req_post_404 = urllib.request.Request(f"{base_url}/does-not-exist", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as post_404:
                urlopen_local(req_post_404, timeout=5)
            self.assertEqual(post_404.exception.code, 404)
        finally:
            server.stop()


class WebhookHttpServerEngineTest(SyncEngineTestCase):
    def test_webhook_health_query_strings_post_body_drain_503_unhealthy_and_enriched_stats(self) -> None:
        triggered: list[str] = []
        healthy_flag = [True]

        def health_provider() -> tuple[bool, dict[str, object]]:
            return healthy_flag[0], {"db_ok": True, "watcher_alive": healthy_flag[0]}

        def stats_provider() -> dict[str, object]:
            return {
                "remote_connected": True,
                "last_error": None,
                "watcher_alive": True,
                "push_listener_active": False,
                "pending_local_events": 3,
            }

        server = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=triggered.append,
            health_provider=health_provider,
            stats_provider=stats_provider,
        )
        server.start()
        try:
            port = server._server.server_port
            # Query strings work on /health, /stats, and /notify (with POST body)
            with urlopen_local(f"http://127.0.0.1:{port}/health?probe=1") as resp:
                self.assertEqual(resp.status, 200)
                body = json.loads(resp.read().decode())
                self.assertEqual(body["status"], "ok")
                self.assertTrue(body["db_ok"])

            with urlopen_local(f"http://127.0.0.1:{port}/stats?format=json") as resp:
                self.assertEqual(resp.status, 200)
                stats = json.loads(resp.read().decode())
                self.assertTrue(stats["remote_connected"])
                self.assertIsNone(stats["last_error"])
                self.assertTrue(stats["watcher_alive"])
                self.assertFalse(stats["push_listener_active"])
                self.assertEqual(stats["pending_local_events"], 3)
                self.assertIn("files_moved_locally", stats)
                self.assertIn("files_moved_remotely", stats)
                self.assertIn("chunked_uploads", stats)
                self.assertEqual(stats["active_file_errors"], 0)
                self.assertEqual(stats["failing_files"], [])

            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/notify?source=cron",
                data=b'{"event":"remote_change"}',
                method="POST",
                headers={
                    "X-Webhook-Secret": self.config.webhook_secret or "",
                    "Content-Type": "application/json",
                },
            )
            with urlopen_local(req) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(triggered, ["webhook"])

            # Unhealthy provider returns HTTP 503
            healthy_flag[0] = False
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urlopen_local(f"http://127.0.0.1:{port}/health")
            self.assertEqual(ctx.exception.code, 503)
            err_body = json.loads(ctx.exception.read().decode())
            ctx.exception.close()
            self.assertEqual(err_body["status"], "unhealthy")
        finally:
            server.stop()

    def test_webhook_health_and_stats_closed_db_503_provider_errors_post_drain_and_auth(self) -> None:
        triggered: list[str] = []
        server = WebhookAndHealthServer(self.config, self.engine, on_trigger=triggered.append)
        server.start()
        try:
            port = server._server.server_port
            # Default /health returns 200 with db_ok=True
            with urlopen_local(f"http://127.0.0.1:{port}/health") as r:
                self.assertEqual(r.status, 200)
                self.assertTrue(json.loads(r.read().decode())["db_ok"])

            # POST with invalid Content-Length, Bearer auth, and /trigger-sync alias
            req_bearer = urllib.request.Request(
                f"http://127.0.0.1:{port}/trigger-sync?k=v",
                data=b"x" * 1024,
                method="POST",
                headers={"Authorization": f"Bearer {self.config.webhook_secret}"},
            )
            with urlopen_local(req_bearer) as r:
                self.assertEqual(r.status, 202)
            self.assertEqual(triggered, ["webhook"])

            # Wrong secret returns 401
            req_bad = urllib.request.Request(
                f"http://127.0.0.1:{port}/notify",
                data=b"payload",
                method="POST",
                headers={"X-Webhook-Secret": "wrong_secret"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_401:
                urlopen_local(req_bad)
            self.assertEqual(ctx_401.exception.code, 401)
            ctx_401.exception.close()

            # Closing StateDB causes BOTH /health and /stats to return HTTP 503
            self.state.close()
            for route in ("/health", "/stats"):
                with self.assertRaises(urllib.error.HTTPError) as ctx_503:
                    urlopen_local(f"http://127.0.0.1:{port}{route}")
                self.assertEqual(ctx_503.exception.code, 503)
                body = json.loads(ctx_503.exception.read().decode())
                ctx_503.exception.close()
                self.assertEqual(body["status"], "unhealthy")
        finally:
            server.stop()

        # Re-open state DB to test raising health_provider & stats_provider isolation
        self.state = StateDB(self.state_db_path)
        self.engine.state = self.state
        server2 = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=lambda _: None,
            health_provider=lambda: (_ for _ in ()).throw(RuntimeError(f"boom {self.config.password}")),
            stats_provider=lambda: (_ for _ in ()).throw(RuntimeError("stats boom")),
        )
        server2.start()
        try:
            port2 = server2._server.server_port
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urlopen_local(f"http://127.0.0.1:{port2}/health")
            self.assertEqual(ctx.exception.code, 503)
            raw_err = ctx.exception.read().decode()
            ctx.exception.close()
            self.assertNotIn(self.config.password, raw_err)

            with urlopen_local(f"http://127.0.0.1:{port2}/stats") as r:
                self.assertEqual(r.status, 200)
                body = json.loads(r.read().decode())
                self.assertEqual(body["status"], "ok")
        finally:
            server2.stop()

    def test_webhook_post_rejects_unauth_and_404_before_draining_stalled_body(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="alice",
            password="test-password",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="correct-secret-xyz",
        )
        server = WebhookAndHealthServer(cfg, self.engine, on_trigger=lambda _: None)
        server.start()
        try:
            port = server._server.server_port
            for req_line, expected_status in (
                (b"POST /notify HTTP/1.1\r\n", b"401"),
                (b"POST /unknown HTTP/1.1\r\n", b"404"),
            ):
                t0 = time.monotonic()
                with socket.create_connection(("127.0.0.1", port), timeout=3.0) as sock:
                    # Send headers claiming 64KB body, but intentionally stall (send 0 body bytes)
                    sock.sendall(
                        req_line
                        + b"Host: 127.0.0.1\r\n"
                        + b"X-Webhook-Secret: wrong-secret\r\n"
                        + b"Content-Length: 65536\r\n"
                        + b"\r\n"
                    )
                    sock.settimeout(2.0)
                    response = sock.recv(4096)
                elapsed = time.monotonic() - t0
                self.assertLess(elapsed, 1.0, "Server stalled waiting for body before rejecting request")
                self.assertIn(expected_status, response.splitlines()[0])
                self.assertIn(b"Connection: close", response)
        finally:
            server.stop()

    def test_errors_endpoint_and_stats_failing_files_summary_without_secret_leaks(self) -> None:
        """GET /errors and GET /stats expose failing paths, hints, and retry queues without leaking secrets."""
        secret_url = "https://alice:SecretPw999@cloud.example.com/dav/spaces/1111-secret-space/file.txt"
        self.engine._record_path_error(
            "/Wiki/broken.md",
            operation="upload",
            direction="local_to_remote",
            exc=RuntimeError(f"Failed for url: {secret_url}"),
            category="retryable",
        )

        server = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=lambda _: None,
            errors_provider=lambda: {
                **self.engine.get_error_report(),
                "remote_connected": True,
                "last_error": None,
                "deferred_local_retries": [
                    {"path": "/Wiki/broken.md", "is_move": False, "attempts": 2, "retry_in_sec": 12.5}
                ],
            },
        )
        server.start()
        try:
            port = server._server.server_port
            with urlopen_local(f"http://127.0.0.1:{port}/stats") as resp:
                self.assertEqual(resp.status, 200)
                stats = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(stats["active_file_errors"], 1)
            self.assertEqual(len(stats["failing_files"]), 1)
            self.assertEqual(stats["failing_files"][0]["path"], "/Wiki/broken.md")

            with urlopen_local(f"http://127.0.0.1:{port}/errors") as resp:
                self.assertEqual(resp.status, 200)
                raw_errors = resp.read().decode("utf-8")
                err_data = json.loads(raw_errors)
            self.assertEqual(err_data["status"], "ok")
            self.assertEqual(err_data["active_error_count"], 1)
            self.assertEqual(err_data["active_errors"][0]["path"], "/Wiki/broken.md")
            self.assertEqual(err_data["active_errors"][0]["operation"], "upload")
            self.assertEqual(err_data["deferred_local_retries"][0]["attempts"], 2)
            self.assertNotIn("SecretPw999", raw_errors)
            self.assertNotIn("1111-secret-space", raw_errors)
            self.assertNotIn(self.config.password, raw_errors)
            self.assertNotIn(self.config.webhook_secret or "", raw_errors)
        finally:
            server.stop()

        # Fallback when errors_provider raises
        server_err = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=lambda _: None,
            errors_provider=lambda: (_ for _ in ()).throw(RuntimeError("provider boom")),
        )
        server_err.start()
        try:
            port_err = server_err._server.server_port
            with urlopen_local(f"http://127.0.0.1:{port_err}/errors") as resp:
                self.assertEqual(resp.status, 200)
                fallback = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(fallback["active_error_count"], 1)
        finally:
            server_err.stop()


class WebhookHttpServerSeededTest(SeededEngineTestCase):
    def test_webhook_and_health_server_endpoints_and_secret_auth(self) -> None:
        self.engine.sync_from_remote()
        triggered_sources: list[str] = []

        self.config.webhook_host = "127.0.0.1"
        self.config.webhook_port = 0  # Let OS assign an ephemeral port
        server = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=lambda src: triggered_sources.append(src),
        )
        server.start()
        try:
            assert server._server is not None
            port = server._server.server_port
            base_url = f"http://127.0.0.1:{port}"

            # 1. GET /health -> 200 OK
            with urlopen_local(f"{base_url}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                health_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health_data["status"], "ok")

            # 2. GET /stats -> 200 OK with telemetry and no leaked secrets
            with urlopen_local(f"{base_url}/stats", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                raw_stats = resp.read().decode("utf-8")
                self.assertNotIn("super_secret_password_123", raw_stats)
                self.assertNotIn("my_webhook_secret_token_456", raw_stats)
                stats_data = json.loads(raw_stats)
                self.assertEqual(stats_data["files_downloaded"], 4)
                self.assertIn("files_linked_existing", stats_data)
                self.assertIn("inotify_overflow_recoveries", stats_data)

            # 3. POST /notify without secret -> 401 Unauthorized
            req_unauth = urllib.request.Request(f"{base_url}/notify", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urlopen_local(req_unauth, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            self.assertEqual(len(triggered_sources), 0)

            # 4. POST /notify with wrong secret -> 401 Unauthorized
            req_wrong = urllib.request.Request(
                f"{base_url}/notify",
                method="POST",
                headers={"X-Webhook-Secret": "wrong_secret"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urlopen_local(req_wrong, timeout=5)
            self.assertEqual(ctx2.exception.code, 401)
            self.assertEqual(len(triggered_sources), 0)

            # 5. POST /notify with valid X-Webhook-Secret -> 202 Accepted
            req_valid = urllib.request.Request(
                f"{base_url}/notify",
                method="POST",
                headers={"X-Webhook-Secret": "my_webhook_secret_token_456"},
            )
            with urlopen_local(req_valid, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(triggered_sources, ["webhook"])

            # 6. POST /trigger-sync with 'Bearer ' Authorization header -> 202 Accepted
            req_bearer = urllib.request.Request(
                f"{base_url}/trigger-sync",
                method="POST",
                headers={"Authorization": "Bearer my_webhook_secret_token_456"},
            )
            with urlopen_local(req_bearer, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(len(triggered_sources), 2)

            # 7. POST /trigger-sync with RFC 6750 case-insensitive 'bearer ' scheme -> 202 Accepted
            req_lower_bearer = urllib.request.Request(
                f"{base_url}/trigger-sync",
                method="POST",
                headers={"Authorization": "bearer my_webhook_secret_token_456"},
            )
            with urlopen_local(req_lower_bearer, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(len(triggered_sources), 3)
        finally:
            server.stop()


if __name__ == "__main__":
    unittest.main()
