from __future__ import annotations

import email.utils
import json
import logging
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.watcher import LocalSyncWatcher
from tests._fixtures import DaemonResilienceTestCase, SyncEngineTestCase, WatcherBackoffTestCase
from tests._helpers import urlopen_local


class BackoffAndRetriesDaemonResilienceTest(DaemonResilienceTestCase):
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


class BackoffAndRetriesWatcherBackoffTest(WatcherBackoffTestCase):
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


class BackoffAndRetriesEngineTest(SyncEngineTestCase):
    def test_extract_safe_host_and_watcher_sanitizer_handle_ipv6_invalid_brackets_and_wss(self) -> None:
        # Valid IPv6 with port & credentials
        self.assertEqual(
            SyncDaemon._extract_safe_host("https://alice:SECRET@[2001:db8::1]:8443/dav/files/alice"),
            "[2001:db8::1]:8443",
        )
        # Malformed IPv6 brackets (urlparse raises ValueError)
        bad_ipv6 = SyncDaemon._sanitize_error_text(
            "Connect error to https://alice:SECRET_IPV6@[bad::ipv6/dav?token=abc"
        )
        self.assertNotIn("SECRET_IPV6", bad_ipv6)
        self.assertNotIn("token=abc", bad_ipv6)

        # Watcher sanitizer also handles uppercase HTTPS:// and wss://
        watcher_sanitized = LocalSyncWatcher._sanitize_request_error(
            RuntimeError(
                "Proxy fail HTTPS://alice:SECRET_1@host.example/dav and WSS://bob:SECRET_2@host.example/push"
            )
        )
        self.assertNotIn("SECRET_1", watcher_sanitized)
        self.assertNotIn("SECRET_2", watcher_sanitized)

    def test_watcher_per_path_http_500_backoff_isolates_edits_and_preserves_move_fallback(self) -> None:
        """
        1. A single HTTP 500 path backs off per-path while healthy siblings & subsequent edits sync immediately.
        2. When a local move falls back from MOVE (405) to upload+delete and dst fails with 500, both src and dst
           are retried together so src is deleted from remote once dst succeeds.
        """
        self.client.server_put_file("/Docs/src_move.txt", b"payload")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.35,
            retry_max_backoff_sec=0.6,
        )

        poison = self.local_dir / "Docs" / "b_poison_500.txt"
        healthy1 = self.local_dir / "Docs" / "a_healthy.txt"
        healthy2 = self.local_dir / "Docs" / "c_later_healthy.txt"
        poison.parent.mkdir(parents=True, exist_ok=True)
        poison.write_bytes(b"poison")
        healthy1.write_bytes(b"healthy-1")

        orig_upload = self.client.upload_file
        poison_should_fail = [True]

        def scripted_upload(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Docs/b_poison_500.txt" and poison_should_fail[0]:
                raise requests.HTTPError(
                    "500 Server Error",
                    response=MagicMock(status_code=500, reason="Internal Server Error", headers={}),
                )
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(self.client, "upload_file", side_effect=scripted_upload),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(healthy1)
                watcher.record_fs_path(poison)
                deadline = time.monotonic() + 2.0
                while "/Docs/a_healthy.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                time.sleep(0.05)

                self.assertIn("/Docs/a_healthy.txt", self.client.nodes)
                self.assertEqual(watcher.pending_event_count(), 1)

                # Subsequent healthy edit MUST upload immediately even while poison is in backoff!
                healthy2.write_bytes(b"healthy-2")
                watcher.record_fs_path(healthy2)
                deadline = time.monotonic() + 0.25
                while "/Docs/c_later_healthy.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIn("/Docs/c_later_healthy.txt", self.client.nodes)

                # Once 500 resolves, poison path retries after backoff and succeeds
                poison_should_fail[0] = False
                deadline = time.monotonic() + 2.0
                while "/Docs/b_poison_500.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertIn("/Docs/b_poison_500.txt", self.client.nodes)
            finally:
                watcher.stop()

        # Move fallback (405) + dst upload 500 -> retry deletes src_move.txt once dst_move.txt succeeds
        src = self.local_dir / "Docs" / "src_move.txt"
        dst = self.local_dir / "Docs" / "dst_move.txt"
        src.rename(dst)
        watcher2 = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.08,
            retry_max_backoff_sec=0.2,
        )
        fail_dst = [True]

        def flaky_move_upload(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Docs/dst_move.txt" and fail_dst[0]:
                raise requests.HTTPError(
                    "500 Server Error",
                    response=MagicMock(status_code=500, reason="Internal Server Error", headers={}),
                )
            return orig_upload(rel_path, local_source, **kwargs)

        def move_405(src_rel: str, dst_rel: str, **kwargs):
            raise requests.HTTPError(
                "405 Method Not Allowed",
                response=MagicMock(status_code=405, reason="Method Not Allowed", headers={}),
            )

        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(self.client, "move", side_effect=move_405),
            patch.object(self.client, "upload_file", side_effect=flaky_move_upload),
        ):
            watcher2.start()
            try:
                watcher2.record_fs_move(src, dst)
                time.sleep(0.12)
                fail_dst[0] = False
                deadline = time.monotonic() + 2.0
                while "/Docs/dst_move.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                time.sleep(0.05)
            finally:
                watcher2.stop()

        self.assertIn("/Docs/dst_move.txt", self.client.nodes)
        self.assertNotIn("/Docs/src_move.txt", self.client.nodes)

    def test_watcher_per_path_404_405_exponential_backoff_changed_warning_and_redaction(self) -> None:
        """Per-path 404/405 and global retry logs back off exponentially, redact secrets, and warn on error change."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.08,
            retry_max_backoff_sec=0.4,
        )

        # Direct _log_retry_failure changed-error warning check
        err_503 = requests.HTTPError(
            "503",
            response=MagicMock(status_code=503, reason="Service Unavailable", headers={}),
        )
        err_500 = requests.HTTPError(
            "500",
            response=MagicMock(status_code=500, reason="Internal Server Error", headers={}),
        )
        with self.assertLogs("owncloud_sync.watcher", level="WARNING") as direct_logs:
            watcher._log_retry_failure(err_503, "Push failed", "Still failing")
            watcher._log_retry_failure(err_503, "Push failed", "Still failing")
            watcher._log_retry_failure(err_500, "Push failed", "Still failing")
        direct_warnings = [r for r in direct_logs.records if r.levelno == logging.WARNING]
        self.assertEqual(len(direct_warnings), 2)
        self.assertIn("503", direct_warnings[0].getMessage())
        self.assertIn("500", direct_warnings[1].getMessage())
        watcher._record_retry_success()

        poison = self.local_dir / "Docs" / "per_path_404_405.txt"
        poison.parent.mkdir(parents=True, exist_ok=True)
        poison.write_bytes(b"retry-me")
        secret_url = "https://admin:SecretPass999@cloud.example.com/remote.php/dav/files/admin/Docs/per_path_404_405.txt"

        attempt_times: list[float] = []
        orig_upload = self.client.upload_file

        def scripted_upload(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Docs/per_path_404_405.txt":
                attempt_times.append(time.monotonic())
                if len(attempt_times) <= 2:
                    raise requests.HTTPError(
                        f"404 Not Found for url: {secret_url}",
                        response=MagicMock(status_code=404, reason="Not Found", headers={}),
                    )
                if len(attempt_times) == 3:
                    raise requests.HTTPError(
                        f"405 Method Not Allowed for url: {secret_url}",
                        response=MagicMock(status_code=405, reason="Method Not Allowed", headers={}),
                    )
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING") as log_ctx,
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(self.client, "upload_file", side_effect=scripted_upload),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(poison)
                deadline = time.monotonic() + 3.0
                while "/Docs/per_path_404_405.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                watcher.stop()

        self.assertIn("/Docs/per_path_404_405.txt", self.client.nodes)
        self.assertEqual(len(attempt_times), 4)
        gap1 = attempt_times[1] - attempt_times[0]
        gap2 = attempt_times[2] - attempt_times[1]
        gap3 = attempt_times[3] - attempt_times[2]
        self.assertGreater(gap2, gap1)
        self.assertGreater(gap3, gap2)

        warnings = [r.getMessage() for r in log_ctx.records if r.levelno == logging.WARNING]
        # 2 warnings: first 404 (second 404 suppressed), then changed error 405
        self.assertEqual(len(warnings), 2)
        self.assertIn("404", warnings[0])
        self.assertIn("405", warnings[1])
        combined = "\n".join(warnings)
        self.assertNotIn("SecretPass999", combined)
        self.assertNotIn("cloud.example.com", combined)

    def test_watcher_periodic_reconcile_skips_backed_off_paths_without_global_backoff(self) -> None:
        """Periodic local reconciliation skips per-path backed-off paths so healthy edits are never globally blocked."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.5,
            retry_max_backoff_sec=1.0,
            periodic_reconcile_interval_sec=0.08,
        )
        poison = self.local_dir / "Docs" / "poison_500.txt"
        poison.parent.mkdir(parents=True, exist_ok=True)
        poison.write_bytes(b"poison")

        orig_upload = self.client.upload_file

        def fail_poison(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Docs/poison_500.txt":
                raise requests.HTTPError(
                    "500 Server Error",
                    response=MagicMock(status_code=500, reason="Internal Server Error", headers={}),
                )
            return orig_upload(rel_path, local_source, **kwargs)

        healthy = self.local_dir / "Docs" / "healthy_during_reconcile.txt"
        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(self.client, "upload_file", side_effect=fail_poison),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(poison)
                deadline = time.monotonic() + 1.0
                while watcher.pending_event_count() == 0 and time.monotonic() < deadline:
                    time.sleep(0.01)
                time.sleep(0.25)
                self.assertEqual(watcher._retry_not_before, 0.0)
                healthy.write_bytes(b"healthy")
                watcher.record_fs_path(healthy)
                deadline = time.monotonic() + 0.5
                while "/Docs/healthy_during_reconcile.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertIn("/Docs/healthy_during_reconcile.txt", self.client.nodes)
            finally:
                watcher.stop()

    def test_watcher_get_pending_retry_details_sorting_clamping_limit_and_clear(self) -> None:
        """Verifies retry detail reporting, sorting, 0.0 clamping, limit slicing, orphan omission, and clear."""
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02, retry_initial_backoff_sec=0.5)
        now = time.monotonic()
        with watcher._lock:
            watcher._pending["/Docs/retry_me.md"] = now
            watcher._path_retry_state["/Docs/retry_me.md"] = (3, now + 10.0)
            watcher._pending_moves["/Docs/dst.md"] = ("/Docs/src.md", now)
            watcher._path_retry_state["/Docs/dst.md"] = (2, now + 5.0)
            watcher._pending["/Docs/z_past.md"] = now
            watcher._path_retry_state["/Docs/z_past.md"] = (1, now - 5.0)
            watcher._pending["/Docs/a_past.md"] = now
            watcher._path_retry_state["/Docs/a_past.md"] = (2, now - 1.0)
            # Stale retry state without matching _pending/_pending_moves entry must be omitted
            watcher._path_retry_state["/Docs/orphaned.md"] = (1, now + 3.0)

        details = watcher.get_pending_retry_details()
        self.assertEqual(len(details), 4)
        self.assertEqual(details[0]["path"], "/Docs/a_past.md")
        self.assertEqual(details[0]["retry_in_sec"], 0.0)
        self.assertEqual(details[1]["path"], "/Docs/z_past.md")
        self.assertEqual(details[1]["retry_in_sec"], 0.0)
        self.assertEqual(details[2]["path"], "/Docs/src.md -> /Docs/dst.md")
        self.assertTrue(details[2]["is_move"])
        self.assertEqual(details[2]["attempts"], 2)
        self.assertGreater(float(details[2]["retry_in_sec"]), 0.0)
        self.assertEqual(details[3]["path"], "/Docs/retry_me.md")
        self.assertFalse(details[3]["is_move"])
        self.assertEqual(details[3]["attempts"], 3)

        limited = watcher.get_pending_retry_details(limit=2)
        self.assertEqual(len(limited), 2)
        self.assertEqual(limited[0]["path"], "/Docs/a_past.md")
        self.assertEqual(limited[1]["path"], "/Docs/z_past.md")

        watcher.notify_remote_reconnected()
        self.assertEqual(watcher.get_pending_retry_details(), [])


if __name__ == "__main__":
    unittest.main()
