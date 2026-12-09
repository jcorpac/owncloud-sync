from __future__ import annotations

import json
import logging
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener, WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import OwnCloudWebDAVClient, ServerCapabilities
from _helpers import urlopen_local
from test_sync_engine import FakeOwnCloudWebDAVClient


class DaemonAndWatcherResilienceTest(unittest.TestCase):
    """Independent verification and adversarial edge-case tests for SyncDaemon, LocalSyncWatcher, and SyncEngine."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        base = Path(self.tmp_dir.name)
        self.local_dir = base / "nas_sync"
        self.state_db_path = base / "state" / "state.db"

        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

        self.client.server_put_file("/Engineering/Backend/api.py", b"print('v1')")
        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"numbers-v1")

    def tearDown(self) -> None:
        self.state.close()
        self.tmp_dir.cleanup()

    @staticmethod
    def _make_http_error(
        status_code: int,
        reason: str = "",
        url: str = "https://owncloud.example.com/dav/spaces/11111111-secret-space/file.txt",
        message: str | None = None,
        attach_response: bool = True,
    ) -> requests.HTTPError:
        resp = None
        if attach_response:
            resp = requests.Response()
            resp.status_code = status_code
            resp.reason = reason
            resp.url = url
        msg = message if message is not None else f"{status_code} Server Error: {reason} for url: {url}"
        return requests.HTTPError(msg, response=resp)

    def _new_daemon(self, db_name: str, url: str | None = None) -> SyncDaemon:
        cfg = SyncConfig(
            owncloud_url=url or self.config.owncloud_url,
            username=self.config.username,
            password=self.config.password,
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / db_name / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon = SyncDaemon(cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(cfg, daemon.state, self.client)
        return daemon

    # =========================================================================
    # 1. LocalSyncWatcher Retry, Overflow, Debouncing & Filtering Tests
    # =========================================================================

    def test_watcher_overflow_reconciliation_catches_request_exception_and_retries(self) -> None:
        """Overflow reconciliation must catch requests.RequestException without traceback, invoke on_error, and retry."""
        self.engine.sync_from_remote()
        errors_seen: list[Exception] = []
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05, on_error=errors_seen.append)

        missed_file = self.local_dir / "Engineering" / "Backend" / "missed_after_503.py"
        missed_file.write_bytes(b"print('recovered')")

        err_503 = self._make_http_error(503, "Service Unavailable")
        orig_reconcile = self.engine.reconcile_local_untracked
        attempts = 0

        def fail_once_then_succeed() -> int:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise err_503
            return orig_reconcile()

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="INFO") as log_ctx,
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "reconcile_local_untracked", side_effect=fail_once_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_overflow()
                deadline = time.monotonic() + 3.0
                while (
                    "/Engineering/Backend/missed_after_503.py" not in self.client.nodes
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)
            finally:
                watcher.stop()

        self.assertEqual(attempts, 2)
        self.assertEqual(errors_seen, [err_503])
        self.assertIn("/Engineering/Backend/missed_after_503.py", self.client.nodes)

        warnings = [r for r in log_ctx.records if r.levelno == logging.WARNING]
        errors = [r for r in log_ctx.records if r.levelno >= logging.ERROR]
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIsNone(warnings[0].exc_info)
        self.assertIn("Error during inotify overflow reconciliation (will retry)", warnings[0].getMessage())

    def test_watcher_debounce_loop_invokes_on_error_and_coalesces_concurrent_edits(self) -> None:
        """Rapid consecutive writes coalesce, and concurrent edits during a failed push are preserved for retry."""
        self.engine.sync_from_remote()
        errors_seen: list[Exception] = []
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05, on_error=errors_seen.append)

        target_file = self.local_dir / "Finance" / "coalesced.txt"
        target_file.write_bytes(b"draft-1")

        err_timeout = requests.ReadTimeout("HTTPSConnectionPool: Read timed out. (read timeout=60.0)")
        orig_sync_local = self.engine.sync_local_paths
        attempts = 0

        def fail_once_while_user_edits(rel_paths: set[str] | list[str]) -> int:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                # Simulate user modifying the file again while the failed upload is in flight
                target_file.write_bytes(b"final-edit")
                watcher.record_fs_path(target_file)
                raise err_timeout
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_once_while_user_edits),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(target_file)
                time.sleep(0.01)
                target_file.write_bytes(b"draft-2")
                watcher.record_fs_path(target_file)

                deadline = time.monotonic() + 3.0
                while (
                    self.client.nodes.get("/Finance/coalesced.txt") is None
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)
            finally:
                watcher.stop()

        self.assertEqual(attempts, 2)
        self.assertEqual(errors_seen, [err_timeout])
        self.assertEqual(self.client.nodes["/Finance/coalesced.txt"].content, b"final-edit")

    def test_watcher_ignores_additional_synology_and_temp_paths(self) -> None:
        """@tmp, .SynologyWorkingDirectory, .ocsync_*, ~$, and .~lock.* paths must never be queued."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)

        ignored_rel_paths = [
            Path("@tmp") / "upload.part",
            Path(".SynologyWorkingDirectory") / "state.tmp",
            Path("Finance") / ".ocsync_lock",
            Path("Finance") / "~$annual.xlsx",
            Path("Finance") / ".~lock.annual.xlsx#",
        ]
        for rel in ignored_rel_paths:
            full = self.local_dir / rel
            full.parent.mkdir(parents=True, exist_ok=True)
            full.write_bytes(b"ignored-data")
            watcher.record_fs_path(full)

        self.assertEqual(watcher.flush_now(), 0)
        self.assertEqual(self.client.put_requests, 0)

    # =========================================================================
    # 2. SyncDaemon Error Formatting & Coordinator Loop Resilience Tests
    # =========================================================================

    def test_sync_daemon_format_http_error_edge_cases(self) -> None:
        """Verify HTTP/2 empty reasons, 403 auth, 429/507/520 status codes, and colon reasons without URL leaks."""
        daemon = self._new_daemon("fmt_http_state")
        try:
            # HTTP/2 style empty reason with response attached -> falls back to HTTPStatus phrase
            err_503_empty_reason = self._make_http_error(503, "")
            msg_503 = daemon._format_network_error(err_503_empty_reason)
            self.assertEqual(
                msg_503,
                "Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'. Will retry automatically.",
            )
            self.assertNotIn("secret-space", msg_503)

            # 403 Forbidden includes auth hint
            err_403 = self._make_http_error(403, "Forbidden")
            msg_403 = daemon._format_network_error(err_403)
            self.assertIn("HTTP 403 (Forbidden)", msg_403)
            self.assertIn("(authentication/authorization failed)", msg_403)
            self.assertNotIn("secret-space", msg_403)

            # 429 and 507 WebDAV status codes
            msg_429 = daemon._format_network_error(self._make_http_error(429, ""))
            self.assertIn("HTTP 429 (Too Many Requests)", msg_429)
            msg_507 = daemon._format_network_error(self._make_http_error(507, ""))
            self.assertIn("HTTP 507 (Insufficient Storage)", msg_507)

            # Non-standard Cloudflare 520 (not in HTTPStatus) with empty reason
            msg_520 = daemon._format_network_error(self._make_http_error(520, ""))
            self.assertEqual(
                msg_520,
                "Server returned HTTP 520 for 'owncloud.example.com'. Will retry automatically.",
            )

            # Response=None with colon inside reason text
            err_colon = self._make_http_error(
                502,
                attach_response=False,
                message=(
                    "502 Server Error: Bad Gateway: upstream error for url: "
                    "https://owncloud.example.com/dav/spaces/11111111-secret-space/"
                ),
            )
            msg_502 = daemon._format_network_error(err_colon)
            self.assertEqual(
                msg_502,
                "Server returned HTTP 502 (Bad Gateway) for 'owncloud.example.com'. Will retry automatically.",
            )
            self.assertNotIn("secret-space", msg_502)
        finally:
            daemon.state.close()

    def test_sync_daemon_initial_reconcile_local_untracked_request_exception_caught(self) -> None:
        """If initial sync_from_remote succeeds but reconcile_local_untracked raises RequestException, daemon recovers in loop."""
        daemon = self._new_daemon("init_untracked_err_state")
        err_503 = self._make_http_error(503, "Service Unavailable")
        loop_calls = 0

        def loop_sync() -> bool:
            nonlocal loop_calls
            loop_calls += 1
            if loop_calls == 1:
                return True
            daemon._remote_wake_event.set()
            if loop_calls >= 2:
                daemon._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="INFO") as log_ctx,
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=loop_sync),
            patch.object(daemon.engine, "reconcile_local_untracked", side_effect=[err_503, 0]),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.state.close()

        warnings = [r for r in log_ctx.records if r.levelno == logging.WARNING]
        infos = [r.getMessage() for r in log_ctx.records if r.levelno == logging.INFO]
        errors = [r for r in log_ctx.records if r.levelno >= logging.ERROR]
        self.assertEqual(errors, [])
        self.assertEqual(len(warnings), 1)
        self.assertIsNone(warnings[0].exc_info)
        self.assertIn("Initial sync deferred due to remote error", warnings[0].getMessage())
        self.assertIn("Reconnected successfully to ownCloud server.", infos)

    def test_sync_daemon_read_timeout_disconnect_reconnect_cycle(self) -> None:
        """ReadTimeout during main coordinator loop logs clean timeout WARNING without traceback and recovers."""
        daemon = self._new_daemon("read_timeout_loop_state")
        err_rt = requests.ReadTimeout(
            "HTTPSConnectionPool(host='owncloud.example.com', port=443): Read timed out. (read timeout=60.0)"
        )
        calls = 0

        def controlled_sync() -> bool:
            nonlocal calls
            calls += 1
            daemon._remote_wake_event.set()
            if calls == 1:
                return True
            if calls in (2, 3):
                raise err_rt
            if calls == 4:
                return False
            daemon._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="DEBUG") as log_ctx,
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=controlled_sync),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.state.close()

        warnings = [r for r in log_ctx.records if r.levelno == logging.WARNING]
        debugs = [r for r in log_ctx.records if r.levelno == logging.DEBUG and "Still unable" in r.getMessage()]
        infos = [r.getMessage() for r in log_ctx.records if r.levelno == logging.INFO]
        self.assertEqual(len(warnings), 1)
        self.assertIsNone(warnings[0].exc_info)
        self.assertIn("Connection timed out reaching 'owncloud.example.com'", warnings[0].getMessage())
        self.assertEqual(len(debugs), 1)
        self.assertIn("Reconnected successfully to ownCloud server.", infos)

    # =========================================================================
    # 3. SyncEngine & HTTP Server Boundary / Zero-Churn Tests
    # =========================================================================

    def test_zero_churn_after_empty_dir_mkcol_and_local_delete_via_inotify(self) -> None:
        """Empty directory creation (MKCOL) and local deletion via sync_local_paths must refresh ancestor ETags."""
        self.engine.sync_from_remote()

        # 1. Empty nested directory created locally -> MKCOL + 0 subsequent Depth:1 scans
        empty_dir = self.local_dir / "Engineering" / "EmptyFolder" / "NestedEmpty"
        empty_dir.mkdir(parents=True, exist_ok=True)
        actions = self.engine.sync_local_paths(["/Engineering/EmptyFolder/NestedEmpty"])
        self.assertGreaterEqual(actions, 1)
        self.assertIn("/Engineering/EmptyFolder/NestedEmpty", self.client.nodes)
        self.assertTrue(self.client.nodes["/Engineering/EmptyFolder/NestedEmpty"].is_dir)

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)

        # 2. Local file deleted (after echo-suppression window expires) -> DELETE + 0 subsequent Depth:1 scans
        self.engine._suppressed_paths.clear()
        (self.local_dir / "Engineering" / "Backend" / "api.py").unlink()
        del_actions = self.engine.sync_local_paths(["/Engineering/Backend/api.py"])
        self.assertEqual(del_actions, 1)
        self.assertNotIn("/Engineering/Backend/api.py", self.client.nodes)

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)

    def test_conflict_remote_wins_overwrites_local_and_maintains_zero_churn(self) -> None:
        """conflict_policy='remote_wins' overwrites local changes without creating conflict copies and preserves zero churn."""
        self.config.conflict_policy = "remote_wins"
        self.engine.sync_from_remote()

        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"authoritative-remote")
        local_xlsx = self.local_dir / "Finance" / "Reports" / "annual.xlsx"
        local_xlsx.write_bytes(b"discarded-local-edit")

        self.engine.sync_from_remote()
        self.assertEqual(self.engine.stats.conflicts_resolved, 1)
        self.assertEqual(local_xlsx.read_bytes(), b"authoritative-remote")
        self.assertEqual(list((self.local_dir / "Finance" / "Reports").glob("*conflict*")), [])

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)

    def test_unicode_plus_and_percent_filenames_webdav_and_sync_roundtrip(self) -> None:
        """URL encoding/decoding and sync handle Unicode, '+', '#', '&', and literal '%20' without corruption."""
        real_client = OwnCloudWebDAVClient(self.config)
        special_rel = "/Docs + Notes/café 日本語 100% #1 & 2.txt"
        encoded_url = real_client._url_for(special_rel)
        self.assertIn("%2B", encoded_url)
        self.assertIn("%25", encoded_url)
        self.assertIn("%23", encoded_url)
        self.assertIn("%26", encoded_url)
        parsed_back = real_client._href_to_rel_path(
            encoded_url.replace("https://owncloud.example.com", ""),
            requested_rel_path="/Docs + Notes",
        )
        self.assertEqual(parsed_back, special_rel)

        # End-to-end sync with FakeOwnCloudWebDAVClient
        self.client.server_put_file(special_rel, b"unicode-content")
        self.engine.sync_from_remote()
        local_special = self.engine.local_path_for(special_rel)
        self.assertTrue(local_special.is_file())
        self.assertEqual(local_special.read_bytes(), b"unicode-content")

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)

    def test_echo_suppression_normalization_and_expiry_boundary(self) -> None:
        """suppress_local_path normalizes paths and expires cleanly after duration_sec."""
        self.engine.suppress_local_path("Finance\\Reports/../Reports/echo.txt", duration_sec=0.05)
        self.assertTrue(self.engine.is_local_path_suppressed("/Finance/Reports/echo.txt"))
        time.sleep(0.08)
        self.assertFalse(self.engine.is_local_path_suppressed("/Finance/Reports/echo.txt"))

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

    # =========================================================================
    # 4. Adversarial Bug-Exposing Tests for Recent main.py & watcher.py Changes
    # =========================================================================

    def test_bug_sync_daemon_deferred_initial_sync_never_runs_reconcile_local_untracked_on_recovery(self) -> None:
        """
        BUG EXPOSURE (main.py:120-169): When initial sync_from_remote() raises RequestException
        at startup, reconcile_local_untracked() is skipped. When sync_from_remote() subsequently
        succeeds in the coordinator loop, reconcile_local_untracked() is never executed, leaving
        offline local files unsynced.
        """
        offline_file = self.local_dir / "OfflineCreated" / "unsynced.txt"
        offline_file.parent.mkdir(parents=True, exist_ok=True)
        offline_file.write_bytes(b"created-while-server-was-down")

        daemon = self._new_daemon("deferred_reconcile_bug_state")
        err_503 = self._make_http_error(503, "Service Unavailable")
        orig_sync_from_remote = daemon.engine.sync_from_remote
        calls = 0

        def fail_initial_then_succeed() -> bool:
            nonlocal calls
            calls += 1
            daemon._remote_wake_event.set()
            if calls == 1:
                raise err_503
            if calls == 2:
                return orig_sync_from_remote()
            daemon._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="INFO"),
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=fail_initial_then_succeed),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.state.close()

        self.assertIn(
            "/OfflineCreated/unsynced.txt",
            self.client.nodes,
            "Offline local file was never reconciled after deferred initial sync recovered in coordinator loop!",
        )

    def test_bug_sync_daemon_format_network_error_misses_timeout_subclasses_without_magic_strings(self) -> None:
        """
        BUG EXPOSURE (main.py:87): _format_network_error checks substring literals ('Read timed out',
        'ReadTimeout', etc.) instead of isinstance(exc, requests.Timeout). A ReadTimeout/ConnectTimeout
        with a different message leaks raw URLs and fails to format as a connection timeout.
        """
        daemon = self._new_daemon("timeout_subclass_bug_state")
        try:
            err = requests.ReadTimeout(
                "The read operation timed out for url: https://owncloud.example.com/dav/spaces/11111111-secret-space/"
            )
            formatted = daemon._format_network_error(err)
            self.assertEqual(
                formatted,
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )
            self.assertNotIn("secret-space", formatted)
        finally:
            daemon.state.close()

    def test_bug_sync_daemon_format_network_error_leaks_url_userinfo_credentials(self) -> None:
        """
        BUG EXPOSURE (main.py:82): urlparse(owncloud_url).netloc includes embedded
        user:password credentials in formatted error logs.
        """
        daemon = self._new_daemon(
            "url_cred_leak_bug_state",
            url="https://nasuser:super_secret_password_123@owncloud.example.com/dav/spaces/secret-space",
        )
        try:
            err_503 = self._make_http_error(503, "Service Unavailable")
            msg_cred = daemon._format_network_error(err_503)
            self.assertNotIn("super_secret_password_123", msg_cred)
        finally:
            daemon.state.close()

    def test_bug_sync_daemon_format_http_error_regex_matches_prior_three_digit_number(self) -> None:
        """
        BUG EXPOSURE (main.py:57): _format_http_error regex matches an earlier 3-digit
        number (e.g. '100') in str(exc) instead of the actual HTTP status code '503'.
        """
        daemon = self._new_daemon("http_regex_bug_state")
        try:
            err_prior_num = requests.HTTPError(
                "Retry 100 failed: 503 Server Error: Service Unavailable for url: "
                "https://owncloud.example.com/dav/spaces/11111111-secret-space/"
            )
            msg_prior = daemon._format_http_error("owncloud.example.com", err_prior_num)
            self.assertIn("HTTP 503", msg_prior)
            self.assertNotIn("11111111-secret-space", msg_prior)
        finally:
            daemon.state.close()

    def test_bug_sync_daemon_format_http_error_fallback_leaks_full_space_url(self) -> None:
        """
        BUG EXPOSURE (main.py:77): _format_http_error fallback when no status code is parsed
        interpolates raw `{exc}`, leaking full oCIS Space URLs.
        """
        daemon = self._new_daemon("http_fallback_leak_bug_state")
        try:
            err_no_code = requests.HTTPError(
                "Unexpected failure for url: https://owncloud.example.com/dav/spaces/11111111-secret-space/"
            )
            msg_no_code = daemon._format_http_error("owncloud.example.com", err_no_code)
            self.assertNotIn("11111111-secret-space", msg_no_code)
        finally:
            daemon.state.close()

    def test_bug_watcher_debounce_loop_leaks_full_space_url_in_http_error_warnings(self) -> None:
        """
        BUG EXPOSURE (watcher.py:261, 281): LocalSyncWatcher._debounce_loop logs raw `exc` on
        requests.RequestException, leaking full oCIS Space URLs and paths from HTTPError messages.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)

        local_file = self.local_dir / "Finance" / "sensitive_doc.txt"
        local_file.write_bytes(b"secret")
        err_503 = self._make_http_error(
            503,
            "Service Unavailable",
            url="https://owncloud.example.com/dav/spaces/11111111-secret-space/Finance/sensitive_doc.txt",
        )

        orig_sync_local = self.engine.sync_local_paths
        attempts = 0

        def fail_once(rel_paths: set[str] | list[str]) -> int:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise err_503
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING") as log_ctx,
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_once),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(local_file)
                deadline = time.monotonic() + 3.0
                while "/Finance/sensitive_doc.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.05)
            finally:
                watcher.stop()

        warnings = [r.getMessage() for r in log_ctx.records if r.levelno == logging.WARNING]
        self.assertTrue(warnings)
        for msg in warnings:
            self.assertNotIn(
                "11111111-secret-space",
                msg,
                f"Watcher WARNING leaked full space URL: {msg}",
            )

    def test_bug_watcher_overflow_retry_inflates_inotify_overflow_recoveries_stat(self) -> None:
        """
        BUG EXPOSURE (watcher.py:275): inotify_overflow_recoveries is incremented BEFORE
        reconcile_local_untracked() succeeds, so failed retries inflate /stats telemetry.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)

        missed_file = self.local_dir / "Engineering" / "Backend" / "overflow_stat_check.py"
        missed_file.write_bytes(b"print('ok')")

        err_503 = self._make_http_error(503, "Service Unavailable")
        orig_reconcile = self.engine.reconcile_local_untracked
        attempts = 0

        def fail_twice_then_succeed() -> int:
            nonlocal attempts
            attempts += 1
            if attempts <= 2:
                raise err_503
            return orig_reconcile()

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "reconcile_local_untracked", side_effect=fail_twice_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_overflow()
                deadline = time.monotonic() + 3.0
                while (
                    "/Engineering/Backend/overflow_stat_check.py" not in self.client.nodes
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)
            finally:
                watcher.stop()

        self.assertEqual(attempts, 3)
        self.assertEqual(
            self.engine.stats.inotify_overflow_recoveries,
            1,
            "Failed overflow retry attempts inflated inotify_overflow_recoveries counter!",
        )

    def test_bug_sync_daemon_reconcile_local_untracked_failure_not_retried_on_recovery(self) -> None:
        """
        BUG EXPOSURE (main.py:157-158, 189-190): _initial_local_reconcile_done is set to True
        BEFORE reconcile_local_untracked() completes. If initial sync_from_remote() succeeds
        but reconcile_local_untracked() raises RequestException, reconcile_local_untracked() is
        never retried in the coordinator loop.
        """
        offline_file = self.local_dir / "OfflineCreated" / "retry_local.txt"
        offline_file.parent.mkdir(parents=True, exist_ok=True)
        offline_file.write_bytes(b"created-before-transient-503")

        daemon = self._new_daemon("reconcile_retry_bug_state")
        err_503 = self._make_http_error(503, "Service Unavailable")
        orig_sync = daemon.engine.sync_from_remote
        orig_reconcile = daemon.engine.reconcile_local_untracked
        reconcile_attempts = 0
        sync_calls = 0

        def fail_first_reconcile_then_succeed() -> int:
            nonlocal reconcile_attempts
            reconcile_attempts += 1
            if reconcile_attempts == 1:
                raise err_503
            return orig_reconcile()

        def controlled_sync() -> bool:
            nonlocal sync_calls
            sync_calls += 1
            daemon._remote_wake_event.set()
            if sync_calls == 1:
                return orig_sync()
            if sync_calls == 2:
                return False
            daemon._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="INFO"),
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=controlled_sync),
            patch.object(
                daemon.engine,
                "reconcile_local_untracked",
                side_effect=fail_first_reconcile_then_succeed,
            ),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.state.close()

        self.assertGreaterEqual(reconcile_attempts, 2)
        self.assertIn(
            "/OfflineCreated/retry_local.txt",
            self.client.nodes,
            "Failed initial reconcile_local_untracked() was not retried after recovery!",
        )

    def test_bug_error_sanitization_leaks_urllib3_with_url_space_path(self) -> None:
        """
        BUG EXPOSURE (main.py:59, watcher.py:223): urllib3 MaxRetryError wraps SSLError and
        ConnectionError with 'with url: /dav/spaces/<id>/<path>' (relative path, 'with url:'
        instead of 'for url:'), bypassing URL redaction in both SyncDaemon and LocalSyncWatcher.
        """
        daemon = self._new_daemon("with_url_leak_bug_state")
        try:
            ssl_exc = requests.exceptions.SSLError(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): "
                "Max retries exceeded with url: /dav/spaces/11111111-secret-space/Finance/secret.txt "
                "(Caused by SSLError(SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED]')))"
            )
            daemon_msg = daemon._format_network_error(ssl_exc)
            self.assertNotIn("11111111-secret-space", daemon_msg)
            self.assertNotIn("secret.txt", daemon_msg)

            conn_exc = requests.ConnectionError(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): "
                "Max retries exceeded with url: /dav/spaces/11111111-secret-space/Finance/secret.txt "
                "(Caused by ProtocolError('Connection aborted.', RemoteDisconnected('Remote end closed connection')))"
            )
            watcher_msg = LocalSyncWatcher._sanitize_request_error(conn_exc)
            self.assertNotIn("11111111-secret-space", watcher_msg)
            self.assertNotIn("secret.txt", watcher_msg)
        finally:
            daemon.state.close()

    def test_watcher_exponential_backoff_and_warning_deduplication_on_503(self) -> None:
        """Consecutive 503 failures back off exponentially, log only one WARNING until recovery, and reset after recovery."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.1,
            retry_max_backoff_sec=0.4,
        )

        target_file = self.local_dir / "Finance" / "backoff_503.txt"
        target_file.write_bytes(b"phase-1")
        err_503 = self._make_http_error(503, "Service Unavailable")
        orig_sync_local = self.engine.sync_local_paths
        attempt_times: list[float] = []
        fail_remaining = 3

        def controlled_sync(rel_paths: set[str] | list[str]) -> int:
            nonlocal fail_remaining
            attempt_times.append(time.monotonic())
            if fail_remaining > 0:
                fail_remaining -= 1
                raise err_503
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=controlled_sync),
        ):
            watcher.start()
            try:
                with self.assertLogs("owncloud_sync.watcher", level="DEBUG") as phase1_logs:
                    watcher.record_fs_path(target_file)
                    deadline = time.monotonic() + 5.0
                    while "/Finance/backoff_503.txt" not in self.client.nodes and time.monotonic() < deadline:
                        time.sleep(0.02)
                    # Wait briefly for _record_retry_success to emit recovery log
                    time.sleep(0.05)

                self.assertIn("/Finance/backoff_503.txt", self.client.nodes)
                self.assertEqual(len(attempt_times), 4)
                gap1 = attempt_times[1] - attempt_times[0]
                gap2 = attempt_times[2] - attempt_times[1]
                gap3 = attempt_times[3] - attempt_times[2]
                self.assertGreaterEqual(gap1, 0.07)
                self.assertGreaterEqual(gap2, 0.15)
                self.assertGreaterEqual(gap3, 0.30)
                self.assertGreater(gap2, gap1)
                self.assertGreater(gap3, gap2)

                p1_warnings = [r for r in phase1_logs.records if r.levelno == logging.WARNING]
                p1_debugs = [
                    r for r in phase1_logs.records
                    if r.levelno == logging.DEBUG and "Still unable to push local changes" in r.getMessage()
                ]
                p1_infos = [r.getMessage() for r in phase1_logs.records if r.levelno == logging.INFO]
                self.assertEqual(len(p1_warnings), 1)
                self.assertEqual(len(p1_debugs), 2)
                self.assertIn("Local change push recovered; ownCloud server is reachable again.", p1_infos)

                # Phase 2: after recovery, backoff and warning state reset for subsequent failures
                attempt_times.clear()
                fail_remaining = 1
                second_file = self.local_dir / "Finance" / "backoff_503_second.txt"
                second_file.write_bytes(b"phase-2")
                with self.assertLogs("owncloud_sync.watcher", level="DEBUG") as phase2_logs:
                    watcher.record_fs_path(second_file)
                    deadline = time.monotonic() + 3.0
                    while "/Finance/backoff_503_second.txt" not in self.client.nodes and time.monotonic() < deadline:
                        time.sleep(0.02)
                    time.sleep(0.05)

                self.assertIn("/Finance/backoff_503_second.txt", self.client.nodes)
                self.assertEqual(len(attempt_times), 2)
                self.assertLess(attempt_times[1] - attempt_times[0], 0.30)
                p2_warnings = [r for r in phase2_logs.records if r.levelno == logging.WARNING]
                p2_infos = [r.getMessage() for r in phase2_logs.records if r.levelno == logging.INFO]
                self.assertEqual(len(p2_warnings), 1)
                self.assertIn("Local change push recovered; ownCloud server is reachable again.", p2_infos)
            finally:
                watcher.stop()

    def test_watcher_respects_http_503_retry_after_header(self) -> None:
        """HTTP 503 with Retry-After header delays the next attempt at least as long as Retry-After."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=1.0,
        )

        target_file = self.local_dir / "Finance" / "retry_after.txt"
        target_file.write_bytes(b"retry-after-content")
        err_503 = self._make_http_error(503, "Service Unavailable")
        assert err_503.response is not None
        err_503.response.headers["Retry-After"] = "0.3"

        orig_sync_local = self.engine.sync_local_paths
        attempt_times: list[float] = []

        def fail_once_with_retry_after(rel_paths: set[str] | list[str]) -> int:
            attempt_times.append(time.monotonic())
            if len(attempt_times) == 1:
                raise err_503
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="INFO"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_once_with_retry_after),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(target_file)
                deadline = time.monotonic() + 3.0
                while "/Finance/retry_after.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                watcher.stop()

        self.assertIn("/Finance/retry_after.txt", self.client.nodes)
        self.assertEqual(len(attempt_times), 2)
        self.assertGreaterEqual(attempt_times[1] - attempt_times[0], 0.25)

    def test_sync_daemon_reconnect_wakes_backed_off_watcher_and_formats_watcher_errors(self) -> None:
        """SyncDaemon wires formatted errors into watcher and triggers disconnect/reconnect wakeups."""
        daemon = self._new_daemon("daemon_watcher_coord_state")
        try:
            self.assertIsNotNone(daemon.watcher.error_formatter)
            err_503 = self._make_http_error(503, "Service Unavailable")
            assert daemon.watcher.error_formatter is not None
            formatted_503 = daemon.watcher.error_formatter(err_503)
            self.assertIn("Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'", formatted_503)
            self.assertNotIn("11111111-secret-space", formatted_503)

            # Verify SyncDaemon calls notify_remote_disconnected and notify_remote_reconnected
            calls = 0

            def fail_then_recover() -> bool:
                nonlocal calls
                calls += 1
                daemon._remote_wake_event.set()
                if calls == 1:
                    return True
                if calls == 2:
                    raise err_503
                if calls == 3:
                    return False
                daemon._stop_event.set()
                return False

            with (
                self.assertLogs("owncloud_sync.main", level="INFO"),
                patch.object(
                    daemon.client,
                    "discover_endpoints",
                    return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
                ),
                patch.object(daemon.engine, "sync_from_remote", side_effect=fail_then_recover),
                patch.object(daemon.watcher, "start"),
                patch.object(daemon.watcher, "stop"),
                patch.object(daemon.watcher, "notify_remote_disconnected", wraps=daemon.watcher.notify_remote_disconnected) as mock_disc,
                patch.object(daemon.watcher, "notify_remote_reconnected", wraps=daemon.watcher.notify_remote_reconnected) as mock_reconn,
                patch.object(ServerPushListener, "start"),
                patch.object(ServerPushListener, "stop"),
            ):
                daemon.run()

            self.assertEqual(mock_disc.call_count, 1)
            self.assertEqual(mock_reconn.call_count, 1)
        finally:
            if daemon._http_server:
                daemon._http_server.stop()
            daemon.state.close()

        # Verify notify_remote_reconnected clears a long backoff and wakes watcher immediately
        self.engine.sync_from_remote()
        daemon2 = self._new_daemon("daemon_watcher_wakeup_state")
        try:
            watcher = LocalSyncWatcher(
                self.engine,
                debounce_sec=0.02,
                error_formatter=daemon2._format_network_error,
                retry_initial_backoff_sec=60.0,
                retry_max_backoff_sec=60.0,
            )
            target_file = self.local_dir / "Finance" / "woken_by_daemon.txt"
            target_file.write_bytes(b"wake-up")
            orig_sync_local = self.engine.sync_local_paths
            attempts = 0
            first_failed = threading.Event()

            def fail_once_then_succeed(rel_paths: set[str] | list[str]) -> int:
                nonlocal attempts
                attempts += 1
                if attempts == 1:
                    first_failed.set()
                    raise err_503
                return orig_sync_local(rel_paths)

            fake_observer = MagicMock()
            with (
                self.assertLogs("owncloud_sync.watcher", level="INFO") as watcher_logs,
                patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
                patch.object(self.engine, "sync_local_paths", side_effect=fail_once_then_succeed),
            ):
                watcher.start()
                try:
                    watcher.record_fs_path(target_file)
                    self.assertTrue(first_failed.wait(timeout=2.0))
                    # Allow failure handler to finish entering 60s backoff
                    time.sleep(0.05)
                    start_wake = time.monotonic()
                    watcher.notify_remote_reconnected()
                    deadline = time.monotonic() + 2.0
                    while "/Finance/woken_by_daemon.txt" not in self.client.nodes and time.monotonic() < deadline:
                        time.sleep(0.02)
                    elapsed_after_wake = time.monotonic() - start_wake
                finally:
                    watcher.stop()

            self.assertIn("/Finance/woken_by_daemon.txt", self.client.nodes)
            self.assertEqual(attempts, 2)
            self.assertLess(elapsed_after_wake, 1.0)
            warnings = [r.getMessage() for r in watcher_logs.records if r.levelno == logging.WARNING]
            self.assertEqual(len(warnings), 1)
            self.assertIn("Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'", warnings[0])
            self.assertNotIn("HTTPSConnectionPool", warnings[0])
            self.assertNotIn("11111111-secret-space", warnings[0])
        finally:
            daemon2.state.close()


if __name__ == "__main__":
    unittest.main()
