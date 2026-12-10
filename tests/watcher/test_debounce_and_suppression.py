from __future__ import annotations

import logging
import os
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.watcher import LocalSyncWatcher
from tests._fixtures import DaemonResilienceTestCase, SeededEngineTestCase, SyncEngineTestCase


class DebounceAndSuppressionSeededTest(SeededEngineTestCase):
    def test_watcher_debounce_suppression_and_ignore_filtering(self) -> None:
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)

        # 1. Ignored paths should never be queued
        watcher.record_fs_path(self.local_dir / "@eaDir" / "SYNO@.file")
        watcher.record_fs_path(self.local_dir / "#recycle" / "trashed.doc")
        watcher.record_fs_path(self.local_dir / "Finance" / ".annual.xlsx.ocsync.tmp.123")
        self.assertEqual(watcher.flush_now(), 0)

        # 2. Suppressed paths should not be queued
        self.engine.suppress_local_path("/Finance/suppressed.txt", duration_sec=10.0)
        (self.local_dir / "Finance").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "Finance" / "suppressed.txt").write_bytes(b"from-remote")
        watcher.record_fs_path(self.local_dir / "Finance" / "suppressed.txt")
        self.assertEqual(watcher.flush_now(), 0)

        # 3. Valid new local file should be queued and pushed on flush_now()
        valid_file = self.local_dir / "Finance" / "budget.txt"
        valid_file.write_bytes(b"2026-budget")
        watcher.record_fs_path(valid_file)
        pushed = watcher.flush_now()
        self.assertEqual(pushed, 1)
        self.assertEqual(self.client.nodes["/Finance/budget.txt"].content, b"2026-budget")

    def test_inotify_overflow_log_handler_triggers_reconcile_local_untracked_and_increments_stats(self) -> None:
        """
        Verify that when watchdog logs 'Inotify queue overflowed; filesystem events were lost.',
        _InotifyOverflowLogHandler records the overflow, and the watcher runs
        reconcile_local_untracked() after debounce to upload any local files missed during overflow.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)
        fake_observer = MagicMock()

        with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
            watcher.start()
            try:
                # Create a new local file WITHOUT notifying watcher.record_fs_path()
                # to simulate an inotify event dropped due to kernel queue overflow.
                missed_file = self.local_dir / "Engineering" / "Backend" / "missed_overflow.py"
                missed_file.write_bytes(b"print('recovered after overflow')")

                # Emit the exact warning logged by watchdog's InotifyBuffer on IN_Q_OVERFLOW
                logging.getLogger("watchdog.observers").warning(
                    "Inotify queue overflowed; filesystem events were lost."
                )

                # Wait for debounce_loop to process the overflow reconciliation
                deadline = time.monotonic() + 2.0
                while (
                    (
                        self.engine.stats.inotify_overflow_recoveries == 0
                        or "/Engineering/Backend/missed_overflow.py" not in self.client.nodes
                    )
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)

                self.assertEqual(self.engine.stats.inotify_overflow_recoveries, 1)
                self.assertIn("/Engineering/Backend/missed_overflow.py", self.client.nodes)
                self.assertEqual(
                    self.client.nodes["/Engineering/Backend/missed_overflow.py"].content,
                    b"print('recovered after overflow')",
                )
            finally:
                watcher.stop()

    def test_watcher_debounce_loop_catches_http_error_without_traceback_and_retries(self) -> None:
        """
        Verify LocalSyncWatcher._debounce_loop() catches requests.HTTPError cleanly at
        WARNING level without a stack trace (exc_info is None) and re-queues pending paths
        so they are pushed automatically once the server recovers.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)

        local_file = self.local_dir / "Finance" / "retry_after_503.txt"
        local_file.write_bytes(b"important local edit")

        resp_503 = requests.Response()
        resp_503.status_code = 503
        resp_503.reason = "Service Unavailable"
        err_503 = requests.HTTPError("503 Server Error: Service Unavailable", response=resp_503)

        orig_sync_local_paths = self.engine.sync_local_paths
        attempts = 0

        def fail_once_then_succeed(rel_paths: set[str] | list[str]) -> int:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise err_503
            return orig_sync_local_paths(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="INFO") as log_ctx,
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_once_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(local_file)
                deadline = time.monotonic() + 3.0
                while "/Finance/retry_after_503.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.05)
            finally:
                watcher.stop()

        self.assertEqual(attempts, 2)
        self.assertIn("/Finance/retry_after_503.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/Finance/retry_after_503.txt"].content, b"important local edit")

        watcher_warnings = [rec for rec in log_ctx.records if rec.levelno == logging.WARNING]
        watcher_errors = [rec for rec in log_ctx.records if rec.levelno >= logging.ERROR]
        self.assertEqual(watcher_errors, [])
        self.assertEqual(len(watcher_warnings), 1)
        self.assertIsNone(watcher_warnings[0].exc_info)
        self.assertIn("Error pushing local changes to ownCloud (will retry)", watcher_warnings[0].getMessage())


class DebounceAndSuppressionDaemonResilienceTest(DaemonResilienceTestCase):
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


class DebounceAndSuppressionEngineTest(SyncEngineTestCase):
    def test_watcher_periodic_local_reconcile_catches_missed_file(self) -> None:
        self.engine.sync_from_remote()
        fake_observer = MagicMock()
        fake_observer.is_alive.return_value = True

        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            periodic_reconcile_interval_sec=0.06,
        )
        with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
            watcher.start()
            try:
                self.assertTrue(watcher.is_alive)
                # Write a file directly to disk without firing any watchdog event
                (self.local_dir / "missed_by_inotify.txt").write_bytes(b"recovered-periodically")
                deadline = time.monotonic() + 2.0
                while "/missed_by_inotify.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                self.assertIn("/missed_by_inotify.txt", self.client.nodes)
                self.assertEqual(
                    self.client.nodes["/missed_by_inotify.txt"].content,
                    b"recovered-periodically",
                )
            finally:
                watcher.stop()
        self.assertFalse(watcher.is_alive)

    def test_bug_periodic_local_reconcile_runs_during_active_debounce_defeating_webdav_move(self) -> None:
        """
        BUG EXPOSURE (watcher.py:587-592, 649-657): Periodic local reconciliation does not check
        whether `_pending` or `_pending_moves` contain unsettled debounced events. When the
        periodic timer fires during a write/rename debounce window, `reconcile_local_untracked()`
        runs immediately, performing a full PUT + DELETE instead of waiting for the debounced MOVE.
        """
        self.client.server_put_file("/Docs/big_movie.bin", b"movie-payload-bytes")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        fake_observer = MagicMock()
        fake_observer.is_alive.return_value = True
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.30,
            periodic_reconcile_interval_sec=0.06,
        )
        with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
            watcher.start()
            try:
                src = self.local_dir / "Docs" / "big_movie.bin"
                dst = self.local_dir / "Docs" / "big_movie_renamed.bin"
                os.rename(src, dst)
                watcher.record_fs_move(src, dst)

                puts_before = self.client.put_requests
                dels_before = self.client.delete_requests
                moves_before = self.client.move_requests

                # Wait past debounce_sec so the move completes
                deadline = time.monotonic() + 2.0
                while "/Docs/big_movie_renamed.bin" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                time.sleep(0.05)

                self.assertEqual(
                    self.client.move_requests - moves_before,
                    1,
                    "Periodic reconcile preempted debounced local rename and prevented WebDAV MOVE",
                )
                self.assertEqual(
                    self.client.put_requests,
                    puts_before,
                    "Periodic reconcile uploaded renamed file via PUT instead of waiting for debounced MOVE",
                )
                self.assertEqual(self.client.delete_requests, dels_before)
            finally:
                watcher.stop()


if __name__ == "__main__":
    unittest.main()
