from __future__ import annotations

import email.utils
import json
import logging
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import ServerCapabilities, WebDAVProtocolError
from tests._fakes import FakeOwnCloudWebDAVClient
from tests._fixtures import (
    DaemonResilienceTestCase,
    Phase2SecretEngineTestCase,
    SeededEngineTestCase,
    SyncEngineTestCase,
    WatcherBackoffTestCase,
)
from tests._helpers import make_http_error as _http_error


class DaemonErrorHandlingDaemonResilienceTest(DaemonResilienceTestCase):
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

    def test_sync_daemon_runtime_stats_and_error_diagnostics_across_directions(self) -> None:
        """SyncDaemon.get_runtime_stats() and get_error_diagnostics() reflect engine errors, watcher retries, and direction."""
        daemon = self._new_daemon("daemon_diag_state")
        try:
            daemon.engine._record_path_error(
                "/Docs/err.md",
                operation="upload",
                direction="local_to_remote",
                exc=RuntimeError("Upload failed for url: https://user:TopSecret@cloud.example.com/dav/spaces/sp1/Docs/err.md"),
                category="retryable",
            )
            with daemon.watcher._lock:
                daemon.watcher._pending["/Docs/err.md"] = time.monotonic()
                daemon.watcher._path_retry_state["/Docs/err.md"] = (2, time.monotonic() + 8.0)

            stats = daemon.get_runtime_stats()
            self.assertIn("remote_connected", stats)
            self.assertIn("deferred_retry_paths", stats)
            self.assertEqual(len(stats["deferred_retry_paths"]), 1)
            self.assertEqual(stats["deferred_retry_paths"][0]["path"], "/Docs/err.md")

            diag = daemon.get_error_diagnostics()
            self.assertEqual(diag["active_error_count"], 1)
            self.assertEqual(len(diag["deferred_local_retries"]), 1)
            serialized = json.dumps(diag)
            self.assertNotIn("TopSecret", serialized)
            self.assertNotIn("sp1", serialized)
        finally:
            daemon.state.close()

        daemon_dl = self._new_daemon("daemon_diag_dl_state")
        try:
            daemon_dl.config.sync_direction = "download_only"
            self.assertEqual(daemon_dl.get_runtime_stats()["deferred_retry_paths"], [])
            self.assertEqual(daemon_dl.get_error_diagnostics()["deferred_local_retries"], [])
        finally:
            daemon_dl.state.close()


class DaemonErrorHandlingPhase2SecretTest(Phase2SecretEngineTestCase):
    def test_daemon_and_watcher_survive_webdav_protocol_error_without_leaking_secrets(self) -> None:
        """
        1. SyncDaemon catches WebDAVProtocolError (circuit breaker) cleanly, marks remote
           disconnected, notifies watcher, and logs no secrets/Space IDs.
        2. LocalSyncWatcher catches WebDAVProtocolError with backoff and retries on recovery.
        """
        daemon = SyncDaemon(self.config)
        daemon.client.close()
        daemon.client = self.client
        daemon.engine = SyncEngine(self.config, daemon.state, self.client)
        daemon.watcher = LocalSyncWatcher(
            daemon.engine,
            debounce_sec=0.02,
            error_formatter=daemon._format_network_error,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.2,
        )

        for i in range(20):
            self.client.server_put_file(f"/Batch/f{i}.txt", f"v-{i}".encode())

        fake_caps = ServerCapabilities(server_product="oCIS", version_string="5.0")
        fake_observer = MagicMock()
        sync_calls = 0
        orig_sync = daemon.engine.sync_from_remote

        def run_then_wipe_then_stop() -> bool:
            nonlocal sync_calls
            sync_calls += 1
            if sync_calls == 1:
                res = orig_sync()
                # Trigger mass-deletion wipe for next cycle
                self.client.server_delete("/Batch")
                daemon.trigger_remote_check("test_wipe")
                return res
            if sync_calls == 2:
                try:
                    return orig_sync()
                finally:
                    daemon.request_stop()
            return False

        with (
            self.assertLogs("owncloud_sync", level="WARNING") as log_ctx,
            patch.object(self.client, "discover_endpoints", return_value=fake_caps),
            patch.object(daemon.engine, "sync_from_remote", side_effect=run_then_wipe_then_stop),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            daemon.run()

        self.assertFalse(daemon._remote_connected)
        for i in range(20):
            self.assertTrue((self.local_dir / "Batch" / f"f{i}.txt").is_file())

        log_text = "\n".join(r.getMessage() for r in log_ctx.records)
        self.assertIn("Mass-deletion circuit breaker tripped", log_text)
        self.assertNotIn("ultra_secret_pw_phase2", log_text)
        self.assertNotIn("ultra_secret_hook_phase2", log_text)
        self.assertNotIn("1111-secret-space", log_text)

        # Watcher also catches WebDAVProtocolError and retries until upload succeeds
        self.state.upsert("/", is_dir=True, remote_etag=self.client.nodes["/"].etag)
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.1,
        )
        new_file = self.local_dir / "proto_retry.txt"
        new_file.write_bytes(b"retry-me")
        attempts = 0
        orig_sync_local = self.engine.sync_local_paths

        def proto_fail_once(paths):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise WebDAVProtocolError("Expected HTTP 207 Multi-Status, got HTTP 200")
            return orig_sync_local(paths)

        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(self.engine, "sync_local_paths", side_effect=proto_fail_once),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(new_file)
                deadline = time.monotonic() + 3.0
                while "/proto_retry.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                watcher.stop()
        self.assertEqual(attempts, 2)
        self.assertIn("/proto_retry.txt", self.client.nodes)


class DaemonErrorHandlingEngineTest(SyncEngineTestCase):
    def test_daemon_backoff_overflow_http_date_retry_after_and_upload_only_offline_recovery(self) -> None:
        """
        1. Coordinator backoff survives 1100+ consecutive failures without OverflowError, respects
           HTTP-date Retry-After, caps at max(300, root_check_interval_sec), and ignores Retry-After: 0.
        2. Offline boot in upload_only mode recovers discovery, pushes offline local files, starts
           NO ServerPushListener, and performs 0 GETs and 0 Depth:1 scans.
        """
        cfg_long = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=600.0,
        )
        d_long = SyncDaemon(cfg_long)
        try:
            self.assertEqual(d_long._remote_max_backoff_sec, 600.0)
            d_long._remote_consecutive_failures = 1100
            delay = d_long._record_remote_failure_backoff(requests.ConnectionError("down"))
            self.assertEqual(delay, 600.0)
        finally:
            d_long.stop()

        # Retry-After HTTP-date, clamping, and Retry-After: 0
        daemon_ra = SyncDaemon(self.config)
        try:
            future_dt = datetime.now(timezone.utc) + timedelta(seconds=90)
            http_date = email.utils.format_datetime(future_dt, usegmt=True)
            d_date = daemon_ra._record_remote_failure_backoff(
                _http_error(503, "Service Unavailable", {"Retry-After": http_date})
            )
            self.assertGreater(d_date, 80.0)
            self.assertLessEqual(d_date, 95.0)

            d_clamped = daemon_ra._record_remote_failure_backoff(
                _http_error(429, "Too Many Requests", {"Retry-After": "99999"})
            )
            self.assertEqual(d_clamped, 300.0)

            daemon_ra._reset_remote_backoff()
            d_zero = daemon_ra._record_remote_failure_backoff(
                _http_error(503, "Service Unavailable", {"Retry-After": "0"})
            )
            self.assertAlmostEqual(d_zero, self.config.root_check_interval_sec, places=4)
        finally:
            daemon_ra.stop()

        # Offline boot in upload_only mode
        up_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.base / "state_up" / "state.db",
            sync_direction="upload_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
            local_debounce_sec=0.02,
        )
        up_client = FakeOwnCloudWebDAVClient(up_cfg)
        up_client.server_put_file("/RemoteOnly/do_not_pull.txt", b"remote")
        (self.local_dir / "local_offline_upload.txt").write_bytes(b"push-me-on-reconnect")

        daemon_up = SyncDaemon(up_cfg)
        daemon_up.client.close()
        daemon_up.client = up_client
        daemon_up.engine = SyncEngine(up_cfg, daemon_up.state, up_client)
        daemon_up.watcher = LocalSyncWatcher(
            daemon_up.engine,
            debounce_sec=0.02,
            error_formatter=daemon_up._format_network_error,
            retry_initial_backoff_sec=0.02,
        )

        disc_calls = 0

        def recover_discovery() -> ServerCapabilities:
            nonlocal disc_calls
            disc_calls += 1
            if disc_calls == 1:
                return ServerCapabilities(discovery_succeeded=False)
            return ServerCapabilities(
                server_product="ownCloud",
                version_string="10.14",
                websocket_push_url="wss://owncloud.example.com/push/ws",
                discovery_succeeded=True,
            )

        orig_reconcile = daemon_up.engine.reconcile_local_untracked

        def reconcile_then_stop() -> int:
            res = orig_reconcile()
            daemon_up.request_stop()
            return res

        push_starts = []
        with (
            self.assertLogs("owncloud_sync", level="INFO"),
            patch.object(up_client, "discover_endpoints", side_effect=recover_discovery),
            patch.object(daemon_up.engine, "reconcile_local_untracked", side_effect=reconcile_then_stop),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(ServerPushListener, "start", side_effect=lambda *a, **kw: push_starts.append(1)),
        ):
            daemon_up.run()

        self.assertEqual(disc_calls, 2)
        self.assertEqual(push_starts, [], "upload_only mode must never start ServerPushListener!")
        self.assertEqual(up_client.get_requests, 0)
        self.assertEqual(up_client.depth1_requests, 0)
        self.assertIn("/local_offline_upload.txt", up_client.nodes)
        self.assertFalse((self.local_dir / "RemoteOnly" / "do_not_pull.txt").exists())

    def test_bug_daemon_sanitize_error_text_crashes_on_bad_port(self) -> None:
        """
        BUG EXPOSURE (main.py:106-122, 340, 425): `_extract_safe_host()` reads `parsed.port`
        without catching `ValueError`, crashing error handling if an exception string contains
        a malformed URL port.
        """
        sanitized_bad_port = SyncDaemon._sanitize_error_text(
            "Connect failed to https://alice:SUPER_SECRET@cloud.example.com:notaport/dav"
        )
        self.assertNotIn("SUPER_SECRET", sanitized_bad_port)

    def test_bug_daemon_sanitize_error_text_leaks_uppercase_https_and_wss_credentials(self) -> None:
        """
        BUG EXPOSURE (main.py:114-122, 340, 425): `_sanitize_error_text()` uses case-sensitive
        `https?://` and omits `wss?://`, allowing uppercase `HTTPS://user:secret@...` or
        `wss://user:secret@...` credentials to leak into `self._last_error` and unauthenticated
        `GET /stats`.
        """
        sanitized_upper = SyncDaemon._sanitize_error_text(
            "Proxy error reaching HTTPS://alice:TOP_SECRET_UPPER@cloud.example.com/dav?token=xyz"
        )
        self.assertNotIn("TOP_SECRET_UPPER", sanitized_upper)
        self.assertNotIn("token=xyz", sanitized_upper)

        sanitized_wss = SyncDaemon._sanitize_error_text(
            "Handshake error on wss://alice:TOP_SECRET_WSS@cloud.example.com/push?secret=999"
        )
        self.assertNotIn("TOP_SECRET_WSS", sanitized_wss)
        self.assertNotIn("secret=999", sanitized_wss)

        sanitized_bare = SyncDaemon._sanitize_error_text(
            "Error on /dav/spaces/sp-secret-99/doc.md and /remote.php/dav/files/alice/a and /remote.php/dav/uploads/bob/u1"
        )
        self.assertNotIn("sp-secret-99", sanitized_bare)
        self.assertNotIn("alice", sanitized_bare)
        self.assertNotIn("bob", sanitized_bare)


class DaemonErrorHandlingSeededTest(SeededEngineTestCase):
    def test_sync_daemon_format_network_error_all_variants(self) -> None:
        """
        Verify SyncDaemon._format_network_error produces clean, human-readable
        messages without leaking credentials or raw stack traces across:
        1. DNS lookup failure (NameResolutionError, gaierror, Temporary failure in name resolution)
        2. Connection timeout (ConnectTimeout, Connection timed out)
        3. Connection refused (ConnectionRefusedError, Connection refused)
        4. TLS/SSL handshake failure (SSLError, CERTIFICATE_VERIFY_FAILED)
        5. Generic network errors (Connection reset, RemoteDisconnected)
        6. URLs with custom ports, subpaths, and bare hostnames
        """
        daemon = SyncDaemon(self.config)
        try:
            # 1. DNS resolution failures
            err_dns1 = requests.ConnectionError(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): "
                "Max retries exceeded with url: /dav (Caused by NameResolutionError('<obj>: Failed to resolve'))"
            )
            msg_dns1 = daemon._format_network_error(err_dns1)
            self.assertEqual(
                msg_dns1,
                "DNS lookup failed for 'owncloud.example.com' (temporary name resolution failure). Will retry automatically.",
            )

            err_dns2 = requests.ConnectionError("[Errno -3] Temporary failure in name resolution")
            msg_dns2 = daemon._format_network_error(err_dns2)
            self.assertEqual(
                msg_dns2,
                "DNS lookup failed for 'owncloud.example.com' (temporary name resolution failure). Will retry automatically.",
            )

            err_dns3 = requests.ConnectionError("Failed to establish a new connection: [Errno 11001] getaddrinfo failed (gaierror)")
            msg_dns3 = daemon._format_network_error(err_dns3)
            self.assertEqual(
                msg_dns3,
                "DNS lookup failed for 'owncloud.example.com' (temporary name resolution failure). Will retry automatically.",
            )

            # 2. Connection timeouts
            err_timeout1 = requests.ConnectTimeout("HTTPSConnectionPool: ConnectTimeout: Connection timed out after 30s")
            msg_timeout1 = daemon._format_network_error(err_timeout1)
            self.assertEqual(
                msg_timeout1,
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )

            err_timeout2 = requests.Timeout("Connection timed out waiting for server response")
            msg_timeout2 = daemon._format_network_error(err_timeout2)
            self.assertEqual(
                msg_timeout2,
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )

            # 3. Connection refused
            err_refused1 = requests.ConnectionError("ConnectionRefusedError: [Errno 111] Connection refused")
            msg_refused1 = daemon._format_network_error(err_refused1)
            self.assertEqual(
                msg_refused1,
                "Connection refused by 'owncloud.example.com'. Will retry automatically.",
            )

            err_refused2 = requests.ConnectionError("Failed to establish connection: Connection refused by target machine")
            msg_refused2 = daemon._format_network_error(err_refused2)
            self.assertEqual(
                msg_refused2,
                "Connection refused by 'owncloud.example.com'. Will retry automatically.",
            )

            # 4. TLS/SSL handshake failures
            err_ssl1 = requests.exceptions.SSLError("SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
            msg_ssl1 = daemon._format_network_error(err_ssl1)
            self.assertIn("TLS/SSL handshake failed connecting to 'owncloud.example.com':", msg_ssl1)
            self.assertIn("CERTIFICATE_VERIFY_FAILED", msg_ssl1)

            err_ssl2 = requests.ConnectionError("CERTIFICATE_VERIFY_FAILED: self-signed certificate in chain")
            msg_ssl2 = daemon._format_network_error(err_ssl2)
            self.assertIn("TLS/SSL handshake failed connecting to 'owncloud.example.com':", msg_ssl2)

            # 5. Generic network error fallback
            err_generic = requests.ConnectionError("RemoteDisconnected: Remote end closed connection without response")
            msg_generic = daemon._format_network_error(err_generic)
            self.assertEqual(
                msg_generic,
                "Network error connecting to 'owncloud.example.com': RemoteDisconnected: Remote end closed connection without response",
            )

            # 6. Host extraction from custom port and bare hostnames
            daemon.config.owncloud_url = "https://nas.internal:8443/dav/spaces/my-space"
            msg_port = daemon._format_network_error(err_timeout1)
            self.assertEqual(
                msg_port,
                "Connection timed out reaching 'nas.internal:8443'. Will retry automatically.",
            )

            daemon.config.owncloud_url = "bare-hostname-no-scheme"
            msg_bare = daemon._format_network_error(err_dns1)
            self.assertEqual(
                msg_bare,
                "DNS lookup failed for 'bare-hostname-no-scheme' (temporary name resolution failure). Will retry automatically.",
            )
        finally:
            daemon.state.close()

    def test_sync_daemon_remote_disconnect_reconnect_cycle_and_log_deduplication(self) -> None:
        """
        Verify the coordinator loop in SyncDaemon.run():
        1. When requests.ConnectionError / requests.Timeout occurs during remote Root ETag checks,
           the daemon logs a WARNING with the clean formatted error without crashing.
        2. _remote_connected transitions from True to False.
        3. Subsequent failed checks are logged at DEBUG (no duplicate warning spam).
        4. Once sync_from_remote succeeds again, daemon transitions _remote_connected back to True
           and logs 'Reconnected successfully to ownCloud server.'.
        5. Further successful checks do NOT log duplicate reconnection messages.
        6. Unexpected non-network exceptions (e.g. RuntimeError) are caught and logged at
           EXCEPTION/ERROR level without crashing the loop.
        """
        daemon_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_net_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon = SyncDaemon(daemon_cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, self.client)

        calls: list[str] = []
        cycle_count = 0

        def controlled_sync_from_remote() -> bool:
            nonlocal cycle_count
            cycle_count += 1
            daemon._remote_wake_event.set()  # keep loop executing immediately

            if cycle_count == 1:
                # Initial sync before loop starts
                calls.append("initial_sync")
                return True
            elif cycle_count == 2:
                # Loop iteration 1: First network disconnect (DNS NameResolutionError)
                calls.append("loop_dns_fail_1")
                raise requests.ConnectionError("NameResolutionError: Failed to resolve 'owncloud.example.com'")
            elif cycle_count == 3:
                # Loop iteration 2: Second network failure (DNS temporary failure) -> suppressed to DEBUG
                calls.append("loop_dns_fail_2")
                raise requests.ConnectionError("Temporary failure in name resolution")
            elif cycle_count == 4:
                # Loop iteration 3: Third network failure (ConnectTimeout) -> suppressed to DEBUG
                calls.append("loop_timeout_3")
                raise requests.ConnectTimeout("ConnectTimeout: connection timed out")
            elif cycle_count == 5:
                # Loop iteration 4: Reconnected successfully
                calls.append("loop_reconnected_4")
                return False
            elif cycle_count == 6:
                # Loop iteration 5: Subsequent successful cycle (no duplicate reconnection log)
                calls.append("loop_still_ok_5")
                return False
            elif cycle_count == 7:
                # Loop iteration 6: Unexpected runtime error caught gracefully
                calls.append("loop_unexpected_exc_6")
                raise RuntimeError("simulated transient local error")
            else:
                daemon._stop_event.set()
                return False

        with (
            self.assertLogs("owncloud_sync.main", level="DEBUG") as log_ctx,
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=controlled_sync_from_remote),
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
                daemon.watcher.stop()
                daemon.state.close()

        # Verify all cycles were hit in order
        expected_calls = [
            "initial_sync",
            "loop_dns_fail_1",
            "loop_dns_fail_2",
            "loop_timeout_3",
            "loop_reconnected_4",
            "loop_still_ok_5",
            "loop_unexpected_exc_6",
        ]
        self.assertEqual(calls, expected_calls)

        # Inspect logged messages
        warnings = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.WARNING]
        infos = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.INFO]
        debugs = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.DEBUG]
        errors = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.ERROR]

        # 1. Warning logged exactly once for the initial disconnect
        disconnect_warnings = [m for m in warnings if "Remote connection lost during Root ETag check" in m]
        self.assertEqual(
            len(disconnect_warnings),
            1,
            f"Expected exactly 1 disconnect warning, found {len(disconnect_warnings)}: {disconnect_warnings}",
        )
        self.assertIn("DNS lookup failed for 'owncloud.example.com'", disconnect_warnings[0])

        # 2. Subsequent failures logged at DEBUG to prevent log spam
        subsequent_debugs = [m for m in debugs if "Still unable to reach remote server" in m]
        self.assertEqual(
            len(subsequent_debugs),
            2,
            f"Expected 2 suppressed debug logs, found {len(subsequent_debugs)}: {subsequent_debugs}",
        )
        self.assertIn("DNS lookup failed for 'owncloud.example.com'", subsequent_debugs[0])
        self.assertIn("Connection timed out reaching 'owncloud.example.com'", subsequent_debugs[1])

        # 3. Exactly one reconnection INFO message logged upon recovery
        reconnect_infos = [m for m in infos if "Reconnected successfully to ownCloud server." in m]
        self.assertEqual(
            len(reconnect_infos),
            1,
            f"Expected exactly 1 reconnect info message, found {len(reconnect_infos)}: {reconnect_infos}",
        )

        # 4. Unexpected RuntimeError logged at ERROR/EXCEPTION level without terminating daemon
        loop_errors = [m for m in errors if "Error during remote Root ETag check" in m]
        self.assertEqual(len(loop_errors), 1)
        self.assertIn("simulated transient local error", loop_errors[0])

    def test_sync_daemon_format_http_and_read_timeout_errors(self) -> None:
        """
        Verify SyncDaemon._format_network_error formats HTTPError (both with Response
        and message-only) and ReadTimeout cleanly without leaking full URLs or stack traces.
        """
        daemon = SyncDaemon(self.config)
        try:
            # 1. HTTPError with attached requests.Response (503 Service Unavailable)
            resp_503 = requests.Response()
            resp_503.status_code = 503
            resp_503.reason = "Service Unavailable"
            resp_503.url = "https://owncloud.example.com/dav/spaces/11111111%2422222222/"
            err_http_resp = requests.HTTPError(
                f"503 Server Error: Service Unavailable for url: {resp_503.url}",
                response=resp_503,
            )
            self.assertEqual(
                daemon._format_network_error(err_http_resp),
                "Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'. Will retry automatically.",
            )

            # 2. HTTPError without response object (string parsing fallback)
            err_http_msg = requests.HTTPError(
                "503 Server Error: Service Unavailable for url: "
                "https://owncloud.example.com/dav/spaces/11111111%2422222222/"
            )
            self.assertEqual(
                daemon._format_network_error(err_http_msg),
                "Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'. Will retry automatically.",
            )

            # 3. HTTPError 401 Unauthorized includes auth guidance
            resp_401 = requests.Response()
            resp_401.status_code = 401
            resp_401.reason = "Unauthorized"
            err_http_401 = requests.HTTPError("401 Client Error: Unauthorized", response=resp_401)
            msg_401 = daemon._format_network_error(err_http_401)
            self.assertIn("HTTP 401 (Unauthorized)", msg_401)
            self.assertIn("(authentication/authorization failed)", msg_401)

            # 4. ReadTimeout formats as connection timeout
            err_read_timeout = requests.ReadTimeout(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): "
                "Read timed out. (read timeout=60.0)"
            )
            self.assertEqual(
                daemon._format_network_error(err_read_timeout),
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )
        finally:
            daemon.state.close()

    def test_sync_daemon_handles_http_503_gracefully_without_stack_trace(self) -> None:
        """
        Verify SyncDaemon.run() catches requests.HTTPError (e.g. HTTP 503) in both initial
        reconciliation and the main coordinator loop without logging a Python stack trace
        (rec.exc_info is None), deduplicates warnings, and recovers upon 200 OK.
        """
        # Case A: HTTP 503 during main loop, then recovery
        daemon_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_http503_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon = SyncDaemon(daemon_cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, self.client)

        resp_503 = requests.Response()
        resp_503.status_code = 503
        resp_503.reason = "Service Unavailable"
        http_503 = requests.HTTPError(
            "503 Server Error: Service Unavailable for url: https://owncloud.example.com/dav/spaces/secret-space/",
            response=resp_503,
        )

        cycle_count = 0

        def loop_503_then_recover() -> bool:
            nonlocal cycle_count
            cycle_count += 1
            daemon._remote_wake_event.set()
            if cycle_count == 1:
                return True
            if cycle_count in (2, 3):
                raise http_503
            if cycle_count == 4:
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
            patch.object(daemon.engine, "sync_from_remote", side_effect=loop_503_then_recover),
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
                daemon.watcher.stop()
                daemon.state.close()

        warnings = [rec for rec in log_ctx.records if rec.levelno == logging.WARNING]
        debugs = [rec for rec in log_ctx.records if rec.levelno == logging.DEBUG]
        errors = [rec for rec in log_ctx.records if rec.levelno >= logging.ERROR]
        infos = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.INFO]

        self.assertEqual(errors, [], f"Expected no ERROR/traceback logs for HTTP 503, got: {errors}")
        self.assertEqual(len(warnings), 1)
        self.assertIsNone(warnings[0].exc_info)
        self.assertIn("Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'", warnings[0].getMessage())
        self.assertNotIn("secret-space", warnings[0].getMessage())

        suppressed = [r for r in debugs if "Still unable to reach remote server" in r.getMessage()]
        self.assertEqual(len(suppressed), 1)
        self.assertIsNone(suppressed[0].exc_info)
        self.assertIn("Reconnected successfully to ownCloud server.", infos)

        # Case B: HTTP 503 during initial sync logs WARNING without exc_info and sets _remote_connected = False
        daemon_cfg_init = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_http503_init_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon_init = SyncDaemon(daemon_cfg_init)
        init_calls = 0

        def initial_503_then_ok() -> bool:
            nonlocal init_calls
            init_calls += 1
            daemon_init._remote_wake_event.set()
            if init_calls == 1:
                raise http_503
            daemon_init._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="INFO") as init_log_ctx,
            patch.object(
                daemon_init.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon_init.engine, "sync_from_remote", side_effect=initial_503_then_ok),
            patch.object(daemon_init.watcher, "start"),
            patch.object(daemon_init.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon_init.run()
            finally:
                if daemon_init._http_server:
                    daemon_init._http_server.stop()
                daemon_init.watcher.stop()
                daemon_init.state.close()

        init_warnings = [rec for rec in init_log_ctx.records if rec.levelno == logging.WARNING]
        init_errors = [rec for rec in init_log_ctx.records if rec.levelno >= logging.ERROR]
        init_infos = [rec.getMessage() for rec in init_log_ctx.records if rec.levelno == logging.INFO]
        self.assertEqual(init_errors, [])
        self.assertEqual(len(init_warnings), 1)
        self.assertIsNone(init_warnings[0].exc_info)
        self.assertIn("Initial sync deferred due to remote error", init_warnings[0].getMessage())
        self.assertIn("HTTP 503 (Service Unavailable)", init_warnings[0].getMessage())
        self.assertIn("Reconnected successfully to ownCloud server.", init_infos)


class DaemonErrorHandlingWatcherBackoffTest(WatcherBackoffTestCase):
    def test_bug_sync_daemon_format_http_error_misidentifies_port_443_as_http_443(self) -> None:
        """
        BUG EXPOSURE (main.py:88): `_format_http_error` fallback regex
        `r"\\b(?:HTTP[/\\s]+)?([45]\\d{2})\\b"` matches `443` inside `port=443` in
        connection-pool error messages when `response is None`, misreporting HTTP 443
        instead of the actual status code (e.g. 503) or a generic HTTP error.
        """
        daemon = self._new_daemon("port_443_regex_bug_state")
        try:
            err_with_port_and_503 = requests.HTTPError(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): HTTP 503 Bad gateway",
                response=None,
            )
            msg = daemon._format_network_error(err_with_port_and_503)
            self.assertNotIn("HTTP 443", msg, f"port=443 was misparsed as HTTP 443: {msg}")
            self.assertIn("HTTP 503", msg)

            err_only_port = requests.HTTPError(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): unexpected EOF",
                response=None,
            )
            msg_only_port = daemon._format_network_error(err_only_port)
            self.assertNotIn("HTTP 443", msg_only_port, f"port=443 was misparsed as HTTP 443: {msg_only_port}")
        finally:
            daemon.state.close()

    def test_end_to_end_daemon_and_live_watcher_outage_reconnect_and_zero_churn(self) -> None:
        """
        Full integration of SyncDaemon + live LocalSyncWatcher thread + SyncEngine:
        1. Initial sync succeeds.
        2. Remote goes down (HTTP 503): local file creation, empty nested dir creation,
           and local deletion happen during outage. Both watcher and daemon detect 503
           without leaking credentials/space IDs or spamming warnings.
        3. Remote recovers: SyncDaemon reconnects -> notify_remote_reconnected() wakes watcher ->
           watcher pushes PUT, MKCOL, DELETE and refreshes ancestor ETags up to '/'.
        4. Next remote check runs 1 Depth:0 PROPFIND and 0 Depth:1 PROPFINDs (zero-churn invariant).
        """
        daemon = self._new_daemon("e2e_daemon_live_watcher_state")
        server_down = False
        err_503 = self._make_http_error(503, "Service Unavailable")

        orig_d0 = self.client.propfind_depth0
        orig_upload = self.client.upload_file
        orig_mkcol = self.client.mkcol
        orig_delete = self.client.delete

        def gated_d0(rel_path: str = "/"):
            if server_down:
                raise err_503
            return orig_d0(rel_path)

        def gated_upload(rel_path: str, local_source: Path, **kwargs) -> str:
            if server_down:
                raise err_503
            return orig_upload(rel_path, local_source, **kwargs)

        def gated_mkcol(rel_path: str) -> str:
            if server_down:
                raise err_503
            return orig_mkcol(rel_path)

        def gated_delete(rel_path: str, **kwargs) -> None:
            if server_down:
                raise err_503
            return orig_delete(rel_path, **kwargs)

        fake_observer = MagicMock()
        fake_caps = ServerCapabilities(server_product="oCIS", version_string="5.0")

        with (
            self.assertLogs("owncloud_sync", level="INFO") as all_logs,
            patch.object(self.client, "discover_endpoints", return_value=fake_caps),
            patch.object(self.client, "propfind_depth0", side_effect=gated_d0),
            patch.object(self.client, "upload_file", side_effect=gated_upload),
            patch.object(self.client, "mkcol", side_effect=gated_mkcol),
            patch.object(self.client, "delete", side_effect=gated_delete),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            daemon_thread = threading.Thread(target=daemon.run, daemon=True)
            daemon_thread.start()
            try:
                # 1. Wait for initial sync to finish
                deadline = time.monotonic() + 3.0
                while daemon.engine.stats.root_etag_checks < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertTrue((self.local_dir / "Engineering" / "Backend" / "api.py").is_file())

                # 2. Simulate outage
                server_down = True
                deadline = time.monotonic() + 3.0
                while daemon._remote_connected and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertFalse(daemon._remote_connected)

                # Local operations during outage (expire initial download echo-suppression first)
                daemon.engine._suppressed_paths.clear()
                new_file = self.local_dir / "Finance" / "outage_doc.txt"
                new_file.write_bytes(b"created-during-outage")
                empty_dir = self.local_dir / "Engineering" / "NewEmptyDir"
                empty_dir.mkdir(parents=True, exist_ok=True)
                deleted_file = self.local_dir / "Engineering" / "Backend" / "api.py"
                deleted_file.unlink()

                daemon.watcher.record_fs_path(new_file)
                daemon.watcher.record_fs_path(empty_dir)
                daemon.watcher.record_fs_path(deleted_file)
                time.sleep(0.12)

                # Nothing pushed while server is down
                self.assertNotIn("/Finance/outage_doc.txt", self.client.nodes)
                self.assertNotIn("/Engineering/NewEmptyDir", self.client.nodes)
                self.assertIn("/Engineering/Backend/api.py", self.client.nodes)

                # 3. Restore server
                server_down = False
                daemon.trigger_remote_check("test_recover")

                deadline = time.monotonic() + 4.0
                while (
                    (
                        "/Finance/outage_doc.txt" not in self.client.nodes
                        or "/Engineering/NewEmptyDir" not in self.client.nodes
                        or "/Engineering/Backend/api.py" in self.client.nodes
                    )
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.02)

                self.assertIn("/Finance/outage_doc.txt", self.client.nodes)
                self.assertIn("/Engineering/NewEmptyDir", self.client.nodes)
                self.assertNotIn("/Engineering/Backend/api.py", self.client.nodes)
            finally:
                daemon.stop()
                daemon_thread.join(timeout=3.0)

        # 4. Zero-churn check after daemon/watcher recovery
        reopen_state = StateDB(daemon.config.state_db_path)
        try:
            verify_engine = SyncEngine(daemon.config, reopen_state, self.client)
            before_d0 = self.client.depth0_requests
            before_d1 = self.client.depth1_requests
            self.assertFalse(verify_engine.sync_from_remote())
            self.assertEqual(self.client.depth0_requests, before_d0 + 1)
            self.assertEqual(self.client.depth1_requests, before_d1)
        finally:
            reopen_state.close()

        log_text = "\n".join(r.getMessage() for r in all_logs.records)
        self.assertNotIn("ultra_secret_password_999", log_text)
        self.assertNotIn("ultra_secret_webhook_888", log_text)
        self.assertNotIn("11111111-secret-space", log_text)

    def test_upload_only_daemon_disconnect_reconnect_coordinates_watcher_with_zero_gets(self) -> None:
        """In upload_only mode, SyncDaemon still coordinates watcher disconnect/reconnect with 0 GETs & 0 Depth:1 scans."""
        daemon = self._new_daemon(
            "upload_only_coord_state",
            sync_direction="upload_only",
        )
        err_503 = self._make_http_error(503, "Service Unavailable")
        calls = 0

        def controlled_d0(rel_path: str = "/"):
            nonlocal calls
            calls += 1
            if calls in (2, 3):
                raise err_503
            return FakeOwnCloudWebDAVClient.propfind_depth0(self.client, rel_path)

        fake_observer = MagicMock()
        fake_caps = ServerCapabilities(server_product="oCIS", version_string="5.0")
        with (
            self.assertLogs("owncloud_sync.main", level="INFO"),
            patch.object(self.client, "discover_endpoints", return_value=fake_caps),
            patch.object(self.client, "propfind_depth0", side_effect=controlled_d0),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(daemon.watcher, "notify_remote_disconnected", wraps=daemon.watcher.notify_remote_disconnected) as mock_disc,
            patch.object(daemon.watcher, "notify_remote_reconnected", wraps=daemon.watcher.notify_remote_reconnected) as mock_reconn,
        ):
            t = threading.Thread(target=daemon.run, daemon=True)
            t.start()
            try:
                deadline = time.monotonic() + 3.0
                while mock_reconn.call_count < 1 and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                daemon.stop()
                t.join(timeout=3.0)

        self.assertEqual(mock_disc.call_count, 1)
        self.assertEqual(mock_reconn.call_count, 1)
        self.assertEqual(self.client.get_requests, 0)
        self.assertEqual(self.client.depth1_requests, 0)


if __name__ == "__main__":
    unittest.main()
