from __future__ import annotations

import email.utils
import json
import logging
import tempfile
import threading
import time
import unittest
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
from owncloud_sync.webdav import ServerCapabilities
from _helpers import urlopen_local
from test_sync_engine import FakeOwnCloudWebDAVClient


class WatcherBackoffAndDaemonAdversarialTest(unittest.TestCase):
    """Independent adversarial tests for watcher retry/backoff, daemon coordination, credentials, and zero-churn invariants."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        base = Path(self.tmp_dir.name)
        self.local_dir = base / "nas_sync"
        self.state_db_path = base / "state" / "state.db"

        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="ultra_secret_password_999",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="ultra_secret_webhook_888",
            root_check_interval_sec=0.02,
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
        url: str = "https://nasuser:ultra_secret_password_999@owncloud.example.com/dav/spaces/11111111-secret-space/file.txt",
        retry_after: str | None = None,
        headers_key: str = "Retry-After",
        message: str | None = None,
        attach_response: bool = True,
    ) -> requests.HTTPError:
        resp = None
        if attach_response:
            resp = requests.Response()
            resp.status_code = status_code
            resp.reason = reason
            resp.url = url
            if retry_after is not None:
                resp.headers[headers_key] = retry_after
        msg = message if message is not None else f"{status_code} Server Error: {reason} for url: {url}"
        return requests.HTTPError(msg, response=resp)

    def _new_daemon(self, db_name: str, *, url: str | None = None, sync_direction: str = "two_way") -> SyncDaemon:
        cfg = SyncConfig(
            owncloud_url=url or self.config.owncloud_url,
            username=self.config.username,
            password=self.config.password,
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / db_name / "state.db",
            sync_direction=sync_direction,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret=self.config.webhook_secret,
            root_check_interval_sec=0.02,
            local_debounce_sec=0.02,
        )
        daemon = SyncDaemon(cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(cfg, daemon.state, self.client)
        daemon.watcher = LocalSyncWatcher(
            daemon.engine,
            debounce_sec=cfg.local_debounce_sec,
            error_formatter=daemon._format_network_error,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.2,
        )
        return daemon

    # =========================================================================
    # 1. Bug-Exposing Adversarial Tests
    # =========================================================================

    def test_bug_watcher_backoff_overflow_after_1024_consecutive_failures(self) -> None:
        """
        BUG EXPOSURE (watcher.py:287): `_record_retry_failure` computes
        `self._retry_initial_backoff_sec * (2 ** (attempt - 1))`. Once `attempt >= 1025`,
        `2 ** 1024` exceeds IEEE 754 float range and raises `OverflowError: int too large
        to convert to float` inside `except requests.RequestException`, crashing the
        `local-inotify-debouncer` worker thread permanently.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.1,
        )

        # Direct boundary check at attempt 1024 -> 1025
        watcher._consecutive_failures = 1024
        err_503 = self._make_http_error(503, "Service Unavailable")
        delay, _, attempt = watcher._record_retry_failure(err_503)
        self.assertEqual(attempt, 1025)
        self.assertEqual(delay, 0.1)

        # End-to-end check inside live _debounce_loop thread
        watcher2 = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.08,
        )
        watcher2._consecutive_failures = 1023
        watcher2._remote_error_active = True

        target_file = self.local_dir / "Finance" / "long_outage_survive.txt"
        target_file.write_bytes(b"must-eventually-sync")

        orig_sync_local = self.engine.sync_local_paths
        calls = 0

        def fail_twice_across_1024_boundary(rel_paths: set[str] | list[str]) -> int:
            nonlocal calls
            calls += 1
            if calls <= 2:
                raise err_503
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_twice_across_1024_boundary),
        ):
            watcher2.start()
            try:
                watcher2.record_fs_path(target_file)
                deadline = time.monotonic() + 2.5
                while (
                    "/Finance/long_outage_survive.txt" not in self.client.nodes
                    and watcher2._worker_thread is not None
                    and watcher2._worker_thread.is_alive()
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.02)
                alive_after = watcher2._worker_thread is not None and watcher2._worker_thread.is_alive()
            finally:
                watcher2.stop()

        self.assertTrue(alive_after, "Watcher worker thread crashed with OverflowError at attempt 1025!")
        self.assertIn("/Finance/long_outage_survive.txt", self.client.nodes)

    def test_bug_watcher_notify_remote_reconnected_stalled_by_reset_debounce_timestamp(self) -> None:
        """
        BUG EXPOSURE (watcher.py:412-415, 444): On RequestException, `_debounce_loop`
        re-queues failed paths with `retry_ts = time.monotonic()`. Because those paths
        already completed `debounce_sec` prior to the failed upload, resetting `last_seen`
        to `time.monotonic()` forces `notify_remote_reconnected()` (and sub-debounce
        `retry_initial_backoff_sec` retries) to stall for another full `debounce_sec`!
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=1.5,
            retry_initial_backoff_sec=60.0,
            retry_max_backoff_sec=60.0,
        )

        target_file = self.local_dir / "Finance" / "wake_immediately.txt"
        target_file.write_bytes(b"urgent-after-reconnect")
        err_503 = self._make_http_error(503, "Service Unavailable")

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
            self.assertLogs("owncloud_sync.watcher", level="INFO"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_once_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(target_file)
                self.assertTrue(first_failed.wait(timeout=3.0))
                # Let _debounce_loop finish re-queuing and enter 60s backoff
                time.sleep(0.05)

                wake_start = time.monotonic()
                watcher.notify_remote_reconnected()
                deadline = time.monotonic() + 3.0
                while "/Finance/wake_immediately.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                elapsed_after_wake = time.monotonic() - wake_start
            finally:
                watcher.stop()

        self.assertIn("/Finance/wake_immediately.txt", self.client.nodes)
        self.assertLess(
            elapsed_after_wake,
            0.5,
            f"notify_remote_reconnected() stalled for {elapsed_after_wake:.2f}s due to reset debounce timestamp!",
        )

    def test_bug_watcher_overflow_notify_remote_reconnected_stalled_by_reset_debounce(self) -> None:
        """
        BUG EXPOSURE (watcher.py:427, 444): On RequestException (or in_backoff skip) during
        overflow reconciliation, `_overflow_last_seen` is reset to `time.monotonic()`. When
        `notify_remote_reconnected()` clears backoff and wakes the loop immediately,
        overflow reconciliation still stalls for a full `debounce_sec`!
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=1.5,
            retry_initial_backoff_sec=60.0,
            retry_max_backoff_sec=60.0,
        )

        missed = self.local_dir / "Engineering" / "Backend" / "overflow_wake_fast.py"
        missed.write_bytes(b"print('urgent')")
        err_503 = self._make_http_error(503, "Service Unavailable")

        orig_reconcile = self.engine.reconcile_local_untracked
        attempts = 0
        first_failed = threading.Event()

        def fail_once_then_succeed() -> int:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                first_failed.set()
                raise err_503
            return orig_reconcile()

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="INFO"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "reconcile_local_untracked", side_effect=fail_once_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_overflow()
                self.assertTrue(first_failed.wait(timeout=3.0))
                time.sleep(0.05)

                wake_start = time.monotonic()
                watcher.notify_remote_reconnected()
                deadline = time.monotonic() + 3.0
                while "/Engineering/Backend/overflow_wake_fast.py" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                elapsed_after_wake = time.monotonic() - wake_start
            finally:
                watcher.stop()

        self.assertIn("/Engineering/Backend/overflow_wake_fast.py", self.client.nodes)
        self.assertLess(
            elapsed_after_wake,
            0.5,
            f"Overflow notify_remote_reconnected() stalled for {elapsed_after_wake:.2f}s due to reset _overflow_last_seen!",
        )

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

    # =========================================================================
    # 2. Retry-After Parsing, Overflow Backoff, & Error Handling Edge Cases
    # =========================================================================

    def test_parse_retry_after_http_date_case_insensitive_cap_and_invalid_inputs(self) -> None:
        """Verify _parse_retry_after across HTTP-dates, case-insensitive headers, extreme values, and capping."""
        # Future RFC 7231 HTTP-date
        future_http_date = email.utils.formatdate(time.time() + 10.0, usegmt=True)
        err_future_date = self._make_http_error(429, "Too Many Requests", retry_after=future_http_date, headers_key="retry-after")
        parsed_future = LocalSyncWatcher._parse_retry_after(err_future_date)
        self.assertIsNotNone(parsed_future)
        assert parsed_future is not None
        self.assertGreater(parsed_future, 5.0)
        self.assertLessEqual(parsed_future, 11.0)

        # Naive HTTP-date (no tz suffix) is treated as UTC
        naive_future = email.utils.formatdate(time.time() + 8.0, usegmt=False).rsplit(" ", 1)[0]
        err_naive = self._make_http_error(503, "Service Unavailable", retry_after=naive_future)
        parsed_naive = LocalSyncWatcher._parse_retry_after(err_naive)
        self.assertIsNotNone(parsed_naive)
        assert parsed_naive is not None
        self.assertGreater(parsed_naive, 4.0)

        # Past HTTP-date and negative numbers clamp to 0.0
        err_past = self._make_http_error(503, "Service Unavailable", retry_after="Wed, 21 Oct 2015 07:28:00 GMT")
        self.assertEqual(LocalSyncWatcher._parse_retry_after(err_past), 0.0)
        err_neg = self._make_http_error(503, "Service Unavailable", retry_after="-15")
        self.assertEqual(LocalSyncWatcher._parse_retry_after(err_neg), 0.0)

        # Non-finite, garbage, empty, and missing response return None cleanly
        for bad_hdr in ("nan", "inf", "-inf", "1e400", "not-a-date", "   ", ""):
            err_bad = self._make_http_error(503, "Service Unavailable", retry_after=bad_hdr)
            self.assertIsNone(LocalSyncWatcher._parse_retry_after(err_bad), f"Expected None for {bad_hdr!r}")

        self.assertIsNone(LocalSyncWatcher._parse_retry_after(self._make_http_error(503, attach_response=False)))
        self.assertIsNone(LocalSyncWatcher._parse_retry_after(requests.ConnectionError("lost")))

        # Huge Retry-After is capped by retry_max_backoff_sec
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.25,
        )
        err_huge = self._make_http_error(429, "Too Many Requests", retry_after="86400")
        delay, is_first, attempt = watcher._record_retry_failure(err_huge)
        self.assertEqual(attempt, 1)
        self.assertTrue(is_first)
        self.assertEqual(delay, 0.25)

    def test_watcher_respects_http_429_http_date_retry_after_in_live_loop(self) -> None:
        """HTTP 429 with HTTP-date Retry-After delays retry appropriately in _debounce_loop."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=2.0,
        )

        target_file = self.local_dir / "Finance" / "rate_limited.txt"
        target_file.write_bytes(b"rate-limited-payload")

        orig_sync_local = self.engine.sync_local_paths
        attempt_times: list[float] = []

        def fail_429_then_succeed(rel_paths: set[str] | list[str]) -> int:
            attempt_times.append(time.monotonic())
            if len(attempt_times) == 1:
                # HTTP-date has 1-second resolution; +2s guarantees >= 1s future delta
                future_date = email.utils.formatdate(time.time() + 2.0, usegmt=True)
                raise self._make_http_error(429, "Too Many Requests", retry_after=future_date)
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="INFO"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_429_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(target_file)
                deadline = time.monotonic() + 5.0
                while "/Finance/rate_limited.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                watcher.stop()

        self.assertIn("/Finance/rate_limited.txt", self.client.nodes)
        self.assertEqual(len(attempt_times), 2)
        self.assertGreaterEqual(attempt_times[1] - attempt_times[0], 0.9)

    def test_overflow_reconciliation_exponential_backoff_formatting_and_warning_dedup(self) -> None:
        """Overflow reconciliation uses error_formatter, backs off exponentially, deduplicates WARNINGs, and logs recovery."""
        self.engine.sync_from_remote()
        daemon = self._new_daemon("overflow_backoff_fmt_state")
        try:
            watcher = LocalSyncWatcher(
                self.engine,
                debounce_sec=0.02,
                error_formatter=daemon._format_network_error,
                retry_initial_backoff_sec=0.1,
                retry_max_backoff_sec=0.4,
            )

            missed = self.local_dir / "Engineering" / "Backend" / "overflow_backoff.py"
            missed.write_bytes(b"print('recovered')")
            err_503 = self._make_http_error(503, "Service Unavailable")

            orig_reconcile = self.engine.reconcile_local_untracked
            attempt_times: list[float] = []

            def fail_3_times_then_succeed() -> int:
                attempt_times.append(time.monotonic())
                if len(attempt_times) <= 3:
                    raise err_503
                return orig_reconcile()

            fake_observer = MagicMock()
            with (
                self.assertLogs("owncloud_sync.watcher", level="DEBUG") as log_ctx,
                patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
                patch.object(self.engine, "reconcile_local_untracked", side_effect=fail_3_times_then_succeed),
            ):
                watcher.start()
                try:
                    watcher.record_overflow()
                    deadline = time.monotonic() + 5.0
                    while "/Engineering/Backend/overflow_backoff.py" not in self.client.nodes and time.monotonic() < deadline:
                        time.sleep(0.02)
                    time.sleep(0.05)
                finally:
                    watcher.stop()

            self.assertEqual(len(attempt_times), 4)
            self.assertEqual(self.engine.stats.inotify_overflow_recoveries, 1)
            gap1 = attempt_times[1] - attempt_times[0]
            gap2 = attempt_times[2] - attempt_times[1]
            gap3 = attempt_times[3] - attempt_times[2]
            self.assertGreater(gap2, gap1)
            self.assertGreater(gap3, gap2)

            warnings = [r.getMessage() for r in log_ctx.records if r.levelno == logging.WARNING]
            debugs = [
                r.getMessage() for r in log_ctx.records
                if r.levelno == logging.DEBUG and "Still unable to reconcile after inotify overflow" in r.getMessage()
            ]
            infos = [r.getMessage() for r in log_ctx.records if r.levelno == logging.INFO]
            self.assertEqual(len(warnings), 1)
            self.assertEqual(len(debugs), 2)
            self.assertIn("Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'", warnings[0])
            self.assertNotIn("11111111-secret-space", warnings[0])
            self.assertNotIn("ultra_secret_password_999", warnings[0])
            self.assertIn("Local change push recovered; ownCloud server is reachable again.", infos)
        finally:
            daemon.state.close()

    def test_new_events_during_backoff_do_not_hammer_server_and_flush_together_on_reconnect(self) -> None:
        """Additional record_fs_path and record_overflow calls while in backoff must wait until reconnect wakeup."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=60.0,
            retry_max_backoff_sec=60.0,
        )

        file1 = self.local_dir / "Finance" / "first_outage.txt"
        file1.write_bytes(b"one")
        file2 = self.local_dir / "Finance" / "second_during_backoff.txt"

        err_503 = self._make_http_error(503, "Service Unavailable")
        orig_sync_local = self.engine.sync_local_paths
        sync_calls: list[set[str]] = []
        first_failed = threading.Event()

        def controlled_sync(rel_paths: set[str] | list[str]) -> int:
            sync_calls.append(set(rel_paths))
            if len(sync_calls) == 1:
                first_failed.set()
                raise err_503
            return orig_sync_local(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=controlled_sync),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(file1)
                self.assertTrue(first_failed.wait(timeout=2.0))
                time.sleep(0.05)

                # While in 60s backoff, record a second file and an overflow
                file2.write_bytes(b"two")
                watcher.record_fs_path(file2)
                missed_overflow = self.local_dir / "Engineering" / "Backend" / "extra_overflow.py"
                missed_overflow.write_bytes(b"three")
                watcher.record_overflow()
                time.sleep(0.15)

                # Still only 1 attempt so far!
                self.assertEqual(len(sync_calls), 1)
                self.assertEqual(self.engine.stats.inotify_overflow_recoveries, 0)

                # Reconnect wakes watcher and flushes everything cleanly
                watcher.notify_remote_reconnected()
                deadline = time.monotonic() + 2.0
                while (
                    (
                        "/Finance/first_outage.txt" not in self.client.nodes
                        or "/Finance/second_during_backoff.txt" not in self.client.nodes
                        or "/Engineering/Backend/extra_overflow.py" not in self.client.nodes
                    )
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.02)
            finally:
                watcher.stop()

        self.assertIn("/Finance/first_outage.txt", self.client.nodes)
        self.assertIn("/Finance/second_during_backoff.txt", self.client.nodes)
        self.assertIn("/Engineering/Backend/extra_overflow.py", self.client.nodes)
        self.assertEqual(self.engine.stats.inotify_overflow_recoveries, 1)

    def test_notify_remote_reconnected_without_pending_resets_error_and_disconnect_preserves_longer_backoff(self) -> None:
        """
        1. notify_remote_reconnected() with empty queues resets _remote_error_active so future errors log WARNING.
        2. notify_remote_disconnected() never shortens an already longer backoff window.
        3. Non-RequestException logs exception traceback, invokes on_error, and does not re-queue.
        """
        self.engine.sync_from_remote()
        errors_seen: list[Exception] = []
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            on_error=errors_seen.append,
            retry_initial_backoff_sec=0.1,
            retry_max_backoff_sec=10.0,
        )

        # Simulate prior failure state with no pending items (e.g., cleared externally)
        watcher._consecutive_failures = 4
        watcher._retry_not_before = time.monotonic() + 5.0
        watcher._remote_error_active = True

        # Preserve longer backoff on notify_remote_disconnected()
        before_not_before = watcher._retry_not_before
        watcher.notify_remote_disconnected()
        self.assertGreaterEqual(watcher._retry_not_before, before_not_before)
        self.assertEqual(watcher._consecutive_failures, 4)

        # notify_remote_reconnected() with no pending items clears _remote_error_active & _consecutive_failures
        watcher.notify_remote_reconnected()
        self.assertFalse(watcher._remote_error_active)
        self.assertEqual(watcher._consecutive_failures, 0)
        self.assertEqual(watcher._retry_not_before, 0.0)

        # Future RequestException must log WARNING (not DEBUG) and reset attempt count to 1
        err_503 = self._make_http_error(503, "Service Unavailable")
        with self.assertLogs("owncloud_sync.watcher", level="WARNING") as warn_logs:
            watcher._log_retry_failure(err_503, "Push failed", "Still failing")
        self.assertEqual(len(warn_logs.records), 1)
        self.assertEqual(watcher._consecutive_failures, 1)

        # Non-RequestException inside _debounce_loop logs ERROR with traceback, invokes on_error, does not spin
        watcher.notify_remote_reconnected()
        bad_file = self.local_dir / "Finance" / "runtime_err.txt"
        bad_file.write_bytes(b"boom")
        runtime_err = RuntimeError("disk error")
        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="ERROR") as err_logs,
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=runtime_err) as mock_sync,
        ):
            watcher.start()
            try:
                watcher.record_fs_path(bad_file)
                deadline = time.monotonic() + 2.0
                while not errors_seen and time.monotonic() < deadline:
                    time.sleep(0.02)
                time.sleep(0.05)
            finally:
                watcher.stop()

        self.assertEqual(mock_sync.call_count, 1)
        self.assertEqual(errors_seen, [runtime_err])
        self.assertIsNotNone(err_logs.records[0].exc_info)

    # =========================================================================
    # 3. End-to-End SyncDaemon + Live Watcher Outage & Zero-Churn Integration
    # =========================================================================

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

    # =========================================================================
    # 4. Credentials & Secret Hygiene Audits
    # =========================================================================

    def test_credentials_not_leaked_in_watcher_sanitizer_daemon_formatter_or_stats(self) -> None:
        """Neither LocalSyncWatcher._sanitize_request_error nor SyncDaemon._format_network_error nor /stats leak secrets."""
        daemon = self._new_daemon(
            "creds_audit_state",
            url="https://nasuser:ultra_secret_password_999@owncloud.example.com:8443/dav/spaces/11111111-secret-space",
        )
        try:
            exceptions = [
                self._make_http_error(401, "Unauthorized"),
                self._make_http_error(503, "Service Unavailable"),
                requests.ConnectionError(
                    "HTTPSConnectionPool(host='owncloud.example.com', port=8443): "
                    "Max retries exceeded with url: /dav/spaces/11111111-secret-space/secret.txt "
                    "(Caused by NewConnectionError('Failed to connect to "
                    "https://nasuser:ultra_secret_password_999@owncloud.example.com:8443/dav/spaces/11111111-secret-space'))"
                ),
                requests.ReadTimeout(
                    "Read timed out requesting https://nasuser:ultra_secret_password_999@owncloud.example.com:8443/dav/spaces/11111111-secret-space"
                ),
                requests.exceptions.SSLError(
                    "SSL failure for https://nasuser:ultra_secret_password_999@owncloud.example.com:8443/dav/spaces/11111111-secret-space"
                ),
            ]
            for exc in exceptions:
                w_msg = LocalSyncWatcher._sanitize_request_error(exc)
                d_msg = daemon._format_network_error(exc)
                for rendered in (w_msg, d_msg):
                    self.assertNotIn("ultra_secret_password_999", rendered)
                    self.assertNotIn("11111111-secret-space", rendered)
                    self.assertNotIn("ultra_secret_webhook_888", rendered)

            # Verify /stats does not expose credentials or secrets
            server = WebhookAndHealthServer(daemon.config, daemon.engine, on_trigger=lambda _: None)
            server.start()
            try:
                assert server._server is not None
                port = server._server.server_port
                with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=5) as resp:
                    raw = resp.read().decode("utf-8")
                    data = json.loads(raw)
                self.assertEqual(data["status"], "ok")
                self.assertNotIn("ultra_secret_password_999", raw)
                self.assertNotIn("ultra_secret_webhook_888", raw)
            finally:
                server.stop()
        finally:
            daemon.state.close()


if __name__ == "__main__":
    unittest.main()
