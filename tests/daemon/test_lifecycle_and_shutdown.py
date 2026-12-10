from __future__ import annotations

import json
import logging
import os
import signal
import subprocess
import sys
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon, _SignalSafeEvent, main
from owncloud_sync.push_listener import ServerPushListener
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import ServerCapabilities
from tests._fakes import FakeOwnCloudWebDAVClient
from tests._fixtures import SeededEngineTestCase, SyncEngineTestCase, TempDirTestCase
from tests._helpers import PROJECT_ROOT, make_http_error as _http_error, urlopen_local


class DaemonLifecycleTempDirTest(TempDirTestCase):
    def test_request_stop_during_active_sync_does_not_close_sqlite_prematurely(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=5.0,
        )
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        fake_client.server_put_file("/doc.txt", b"hello-world")
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        entered_sync = threading.Event()
        allow_sync_continue = threading.Event()
        sync_errors: list[Exception] = []
        orig_sync = daemon.engine.sync_from_remote

        def slow_sync() -> bool:
            entered_sync.set()
            allow_sync_continue.wait(timeout=5.0)
            try:
                return orig_sync()
            except Exception as exc:
                sync_errors.append(exc)
                raise

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=slow_sync),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(fake_client, "close", wraps=fake_client.close) as mock_client_close,
        ):
            t = threading.Thread(target=daemon.run, daemon=True)
            t.start()
            self.assertTrue(entered_sync.wait(timeout=3.0))

            # Trigger external stop() while sync_from_remote() is actively running
            daemon.stop()
            # StateDB must still be open until daemon.run() finishes!
            self.assertFalse(daemon.state._closed)

            allow_sync_continue.set()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(sync_errors, [])
        self.assertTrue((self.local_dir / "doc.txt").is_file())
        self.assertTrue(daemon.state._closed)
        mock_client_close.assert_called_once()

    def test_clean_shutdown_flushes_pending_watcher_events(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=5.0,
            local_debounce_sec=10.0,  # Long debounce so event stays pending until shutdown
        )
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)
        daemon.watcher.engine = daemon.engine

        local_file = self.local_dir / "pending_on_exit.txt"

        orig_sync = daemon.engine.sync_from_remote

        def sync_then_queue_pending_and_stop() -> bool:
            res = orig_sync()
            local_file.write_bytes(b"must-flush-on-exit")
            daemon.watcher.record_fs_path(local_file)
            self.assertTrue(daemon.watcher.has_pending_events())
            daemon.request_stop()
            return res

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=sync_then_queue_pending_and_stop),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        self.assertIn("/pending_on_exit.txt", fake_client.nodes)
        self.assertEqual(fake_client.nodes["/pending_on_exit.txt"].content, b"must-flush-on-exit")

    def test_main_applies_dotenv_log_level_and_uses_signal_safe_request_stop(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            log_level="WARNING",
        )
        registered_handlers: dict[int, object] = {}
        fake_daemon = MagicMock()

        def fake_signal(signum: int, handler: object) -> None:
            registered_handlers[signum] = handler

        root_logger = logging.getLogger()
        prev_level = root_logger.level
        try:
            with (
                patch("owncloud_sync.main.SyncConfig.from_env", return_value=cfg),
                patch("owncloud_sync.main.SyncDaemon", return_value=fake_daemon),
                patch("owncloud_sync.main.signal.signal", side_effect=fake_signal),
            ):
                main()
            self.assertEqual(root_logger.level, logging.WARNING)
            self.assertIn(signal.SIGINT, registered_handlers)
            self.assertIn(signal.SIGTERM, registered_handlers)
            handler = registered_handlers[signal.SIGTERM]
            assert callable(handler)
            handler(signal.SIGTERM, None)
            fake_daemon.request_stop.assert_called_once()
            fake_daemon.stop.assert_not_called()
        finally:
            root_logger.setLevel(prev_level)

    def test_shutdown_flush_preserves_zero_churn_after_restart_and_sanitizes_flush_errors(self) -> None:
        """
        1. Pending file flushed during clean shutdown updates ancestor ETags in StateDB so
           reopening StateDB on the next startup performs 1 Depth:0 and 0 Depth:1 scans.
        2. Pending inotify overflow is also flushed on clean shutdown.
        3. Flush RequestException during shutdown logs a sanitized warning (no Space URL / secrets)
           and still closes client and StateDB.
        4. download_only and disconnected daemons skip shutdown flush.
        """
        # Part A: Cross-restart zero-churn after shutdown flush (including overflow)
        cfg = SyncConfig(**{**self._base_config_kwargs(), "local_debounce_sec": 30.0})
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        fake_client.server_put_file("/Engineering/existing.txt", b"v1")
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)
        daemon.watcher.engine = daemon.engine

        orig_sync = daemon.engine.sync_from_remote

        def sync_queue_events_and_stop() -> bool:
            res = orig_sync()
            p1 = self.local_dir / "Engineering" / "flushed_on_exit.txt"
            p1.write_bytes(b"flushed-data")
            daemon.watcher.record_fs_path(p1)
            # Also create an untracked file and trigger overflow
            p2 = self.local_dir / "OverflowDir" / "overflow_flushed.txt"
            p2.parent.mkdir(parents=True, exist_ok=True)
            p2.write_bytes(b"overflow-data")
            daemon.watcher.record_overflow()
            daemon.request_stop()
            return res

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=sync_queue_events_and_stop),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        self.assertTrue(daemon.state._closed)
        self.assertIn("/Engineering/flushed_on_exit.txt", fake_client.nodes)
        self.assertIn("/OverflowDir/overflow_flushed.txt", fake_client.nodes)

        # Simulate container restart: fresh StateDB + SyncEngine pointing to same state_db_path
        restarted_state = StateDB(self.state_db_path)
        try:
            restarted_engine = SyncEngine(cfg, restarted_state, fake_client)
            d0_before = fake_client.depth0_requests
            d1_before = fake_client.depth1_requests
            changed = restarted_engine.sync_from_remote()
            self.assertFalse(changed, "Restarted daemon should see matching Root ETag after shutdown flush!")
            self.assertEqual(fake_client.depth0_requests, d0_before + 1)
            self.assertEqual(fake_client.depth1_requests, d1_before)
        finally:
            restarted_state.close()

        # Part B: Flush RequestException logs sanitized warning (no secret/space leak) and closes resources
        cfg_err = SyncConfig(
            **{
                **self._base_config_kwargs(),
                "owncloud_url": "https://nasuser:super_secret_password_123@owncloud.example.com/dav/spaces/secret-space-id",
                "state_db_path": self.base / "err_state" / "state.db",
            }
        )
        daemon_err = SyncDaemon(cfg_err)
        err_resp = requests.Response()
        err_resp.status_code = 503
        err_resp.reason = "Service Unavailable"
        err_503 = requests.HTTPError(
            "503 Server Error: Service Unavailable for url: "
            "https://nasuser:super_secret_password_123@owncloud.example.com/dav/spaces/secret-space-id/f.txt",
            response=err_resp,
        )
        daemon_err.watcher.record_fs_path(self.local_dir / "Engineering" / "existing.txt")
        with (
            self.assertLogs("owncloud_sync.main", level="WARNING") as log_ctx,
            patch.object(daemon_err.watcher, "flush_now", side_effect=err_503),
            patch.object(daemon_err.client, "close", wraps=daemon_err.client.close) as mock_close,
        ):
            daemon_err.stop()

        warnings = "\n".join(r.getMessage() for r in log_ctx.records)
        self.assertNotIn("super_secret_password_123", warnings)
        self.assertNotIn("secret-space-id", warnings)
        self.assertIn("HTTP 503", warnings)
        mock_close.assert_called_once()
        self.assertTrue(daemon_err.state._closed)

        # Part C: download_only and disconnected daemons skip shutdown flush
        cfg_dl = SyncConfig(
            **{
                **self._base_config_kwargs(),
                "sync_direction": "download_only",
                "state_db_path": self.base / "dl_state" / "state.db",
            }
        )
        daemon_dl = SyncDaemon(cfg_dl)
        with patch.object(daemon_dl.watcher, "flush_now") as mock_dl_flush:
            daemon_dl.stop()
        mock_dl_flush.assert_not_called()

        cfg_off = SyncConfig(
            **{
                **self._base_config_kwargs(),
                "state_db_path": self.base / "off_state" / "state.db",
            }
        )
        daemon_off = SyncDaemon(cfg_off)
        daemon_off._remote_connected = False
        daemon_off.watcher.record_fs_path(self.local_dir / "Engineering" / "existing.txt")
        with patch.object(daemon_off.watcher, "flush_now") as mock_off_flush:
            daemon_off.stop()
        mock_off_flush.assert_not_called()

    def test_bug_log_level_non_int_logging_attr_crashes_main_and_invalid_level_not_validated(self) -> None:
        """
        BUG EXPOSURE (config.py:123 & main.py:294-307): `main()` resolves LOG_LEVEL via
        `getattr(logging, ..., logging.INFO)` and `SyncConfig.__post_init__` does not
        validate `log_level`. Setting LOG_LEVEL=BASIC_FORMAT or _STYLES returns a str/dict
        from `logging`, crashing `main()` with an unhandled ValueError/TypeError.
        """
        # 1. SyncConfig should reject invalid log_level values including non-int logging attrs
        for bad_level in ("BASIC_FORMAT", "_STYLES", "NOT_A_REAL_LEVEL"):
            with self.subTest(bad_level=bad_level):
                with self.assertRaises(ValueError):
                    SyncConfig(**{**self._base_config_kwargs(), "log_level": bad_level})

        # 2. main() must not crash with unhandled ValueError/TypeError if env has LOG_LEVEL=BASIC_FORMAT
        #    (should exit cleanly via SystemExit(2) on config validation error)
        env_file = self.base / "bad_log.env"
        env_file.write_text(
            "OWNCLOUD_URL=https://owncloud.example.com\n"
            "OWNCLOUD_USERNAME=nasuser\n"
            "OWNCLOUD_PASSWORD=pw\n"
            "LOG_LEVEL=BASIC_FORMAT\n",
            encoding="utf-8",
        )
        root_logger = logging.getLogger()
        prev_level = root_logger.level
        prev_handlers = list(root_logger.handlers)
        try:
            with (
                patch.dict(
                    os.environ,
                    {
                        "LOG_LEVEL": "BASIC_FORMAT",
                        "SYNC_DOTENV_PATH": str(env_file),
                        "SYNC_LOCAL_DIR": str(self.local_dir),
                        "SYNC_STATE_DB": str(self.state_db_path),
                    },
                    clear=True,
                ),
                self.assertRaises(SystemExit) as exit_ctx,
            ):
                main()
            self.assertEqual(exit_ctx.exception.code, 2)
        finally:
            root_logger.setLevel(prev_level)
            root_logger.handlers[:] = prev_handlers

    def test_bug_daemon_stop_before_run_leaks_http_server_and_calls_discover_endpoints(self) -> None:
        """
        BUG EXPOSURE (main.py:139-157, 250-290): If daemon.stop() runs before daemon.run()
        starts (e.g., cancelled startup or thread scheduling race), stop() marks _cleaned_up=True.
        When run() subsequently executes, it lacks an early `_stop_event.is_set()` check, so it
        starts WebhookAndHealthServer and calls discover_endpoints(), and then finally's
        _cleanup_resources() is a no-op — permanently leaking the bound HTTP server!
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        daemon.stop()
        with patch.object(
            fake_client,
            "discover_endpoints",
            return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
        ) as mock_discover:
            try:
                daemon.run()
                mock_discover.assert_not_called()
                if daemon._http_server is not None:
                    self.assertIsNone(
                        daemon._http_server._server,
                        "LEAK: WebhookAndHealthServer remained bound and running after daemon.run() exited!",
                    )
            finally:
                # Ensure test doesn't leak a socket even when the assertion fails
                if daemon._http_server is not None:
                    daemon._http_server.stop()

    def test_bug_daemon_stop_on_active_run_thread_closes_sqlite_prematurely(self) -> None:
        """
        BUG EXPOSURE (main.py:288): `stop()` checks `or running_thread is threading.current_thread()`
        and calls `_cleanup_resources()` immediately while `run()` is still active on the call stack!
        Calling `daemon.stop()` inside `sync_from_remote()` (on the `run()` thread) closes StateDB
        before `sync_from_remote()` completes, causing sqlite3.ProgrammingError.
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        fake_client.server_put_file("/doc.txt", b"hello")
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        orig_sync = daemon.engine.sync_from_remote
        sync_errors: list[Exception] = []

        def stop_mid_sync_on_same_thread() -> bool:
            daemon.stop()
            # StateDB MUST still be open while run() is actively inside sync_from_remote()
            if daemon.state._closed:
                sync_errors.append(AssertionError("StateDB was closed prematurely during active sync!"))
            try:
                return orig_sync()
            except Exception as exc:
                sync_errors.append(exc)
                raise

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=stop_mid_sync_on_same_thread),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        self.assertEqual(sync_errors, [], f"Same-thread stop() broke active sync: {sync_errors}")
        self.assertTrue((self.local_dir / "doc.txt").is_file())
        self.assertTrue(daemon.state._closed)

    def test_bug_coordinator_loop_runs_reconcile_local_untracked_after_stop_requested(self) -> None:
        """
        BUG EXPOSURE (main.py:216-219): In the coordinator loop recovery path,
        `reconcile_local_untracked()` is NOT guarded by `not self._stop_event.is_set()`.
        If stop is requested during recovery `sync_from_remote()`, the daemon still launches
        a full local tree walk and upload sweep before shutting down.
        """
        cfg = SyncConfig(**{**self._base_config_kwargs(), "root_check_interval_sec": 0.01})
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        calls = 0

        def fail_initial_then_stop_during_recovery() -> bool:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise requests.ConnectionError("transient outage")
            daemon.request_stop()
            return False

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=fail_initial_then_stop_during_recovery),
            patch.object(daemon.engine, "reconcile_local_untracked") as mock_reconcile,
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        mock_reconcile.assert_not_called()

    def test_bug_cleanup_resources_exception_in_earlier_step_leaks_client_and_state(self) -> None:
        """
        BUG EXPOSURE (main.py:258-278): `_cleanup_resources()` has no per-step exception
        isolation. If `_http_server.stop()` or `watcher.stop()` raises, `client.close()` and
        `state.close()` are skipped permanently because `_cleaned_up` was already set to True.
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        daemon._http_server = MagicMock()
        daemon._http_server.stop.side_effect = RuntimeError("http shutdown boom")

        try:
            with patch.object(daemon.client, "close", wraps=daemon.client.close) as mock_client_close:
                try:
                    daemon.stop()
                except RuntimeError:
                    pass
                mock_client_close.assert_called_once()
                self.assertTrue(
                    daemon.state._closed,
                    "StateDB was leaked because an earlier cleanup step raised RuntimeError!",
                )
        finally:
            daemon.client.close()
            daemon.state.close()

    def test_bug_cleanup_resources_stops_watcher_before_flushing_pending_events(self) -> None:
        """
        BUG EXPOSURE (main.py:262-276): `_cleanup_resources()` calls `watcher.flush_now()`
        BEFORE `watcher.stop()`, leaving the observer/worker active during flush. Events
        arriving while `flush_now()` runs (or just before `watcher.stop()`) are dropped.
        Stopping the watcher first ensures zero concurrency and flushes all buffered events.
        """
        cfg = SyncConfig(**{**self._base_config_kwargs(), "local_debounce_sec": 30.0})
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)
        daemon.watcher.engine = daemon.engine

        daemon.engine.sync_from_remote()
        call_order: list[str] = []
        p = self.local_dir / "pending.txt"
        p.write_bytes(b"data")
        daemon.watcher.record_fs_path(p)

        orig_stop = daemon.watcher.stop
        orig_flush = daemon.watcher.flush_now

        def tracked_stop() -> None:
            call_order.append("watcher.stop")
            orig_stop()

        def tracked_flush() -> int:
            call_order.append("watcher.flush_now")
            return orig_flush()

        with (
            patch.object(daemon.watcher, "stop", side_effect=tracked_stop),
            patch.object(daemon.watcher, "flush_now", side_effect=tracked_flush),
        ):
            daemon.stop()

        self.assertIn("/pending.txt", fake_client.nodes)
        self.assertEqual(
            call_order,
            ["watcher.stop", "watcher.flush_now"],
            f"watcher.flush_now() ran before watcher.stop() ({call_order}), leaving an event-drop race window!",
        )

    def test_bug_request_stop_deadlocks_if_signal_interrupts_remote_wake_event_lock(self) -> None:
        """
        BUG EXPOSURE (main.py:245-248, 311-313): `request_stop()` claims to avoid acquiring
        locks so it is async-signal-safe, but calls `threading.Event.set()` on `_remote_wake_event`,
        which acquires the non-reentrant `_remote_wake_event._cond._lock` also acquired by the
        main thread in `run()` (`_remote_wake_event.clear()` / `.wait()`).
        If SIGTERM interrupts the main thread while that lock is held, `request_stop()` deadlocks.
        """
        script = (
            "import tempfile\n"
            "from pathlib import Path\n"
            "from owncloud_sync.config import SyncConfig\n"
            "from owncloud_sync.main import SyncDaemon\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    base = Path(td)\n"
            "    cfg = SyncConfig(\n"
            "        owncloud_url='https://owncloud.example.com',\n"
            "        username='u', password='p',\n"
            "        local_dir=base / 'sync', state_db_path=base / 'state.db',\n"
            "    )\n"
            "    d = SyncDaemon(cfg)\n"
            "    try:\n"
            "        cond = getattr(d._remote_wake_event, '_cond', None)\n"
            "        if cond is not None:\n"
            "            with cond:\n"
            "                d.request_stop()\n"
            "        else:\n"
            "            d.request_stop()\n"
            "        assert d._stop_event.is_set()\n"
            "    finally:\n"
            "        d.client.close()\n"
            "        d.state.close()\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
        try:
            res = subprocess.run(
                [sys.executable, "-c", script],
                env=env,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
        except subprocess.TimeoutExpired:
            self.fail(
                "DEADLOCK: SyncDaemon.request_stop() deadlocked when called on the same thread "
                "holding _remote_wake_event._cond (simulating SIGTERM during _remote_wake_event.clear())."
            )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_signal_safe_event_semantics_bounded_queue_and_signal_during_clear(self) -> None:
        """
        Verify _SignalSafeEvent:
        1. wait(timeout=0) and timed wait return False when unset, True immediately when set.
        2. Cross-thread set() wakes a blocked waiter promptly.
        3. Repeated set() calls do not grow the internal queue unboundedly.
        4. Re-entrant set() invoked during clear() (simulating a signal interrupting clear())
           never deadlocks and preserves the wakeup for the next wait().
        """
        ev = _SignalSafeEvent()
        self.assertFalse(ev.is_set())
        self.assertFalse(ev.wait(timeout=0))

        t0 = time.monotonic()
        self.assertFalse(ev.wait(timeout=0.05))
        self.assertGreaterEqual(time.monotonic() - t0, 0.03)

        # Repeated set() calls keep queue bounded
        for _ in range(500):
            ev.set()
        self.assertTrue(ev.is_set())
        self.assertLessEqual(ev._queue.qsize(), 2)
        self.assertTrue(ev.wait(timeout=0))
        self.assertTrue(ev.wait(timeout=1.0))

        ev.clear()
        self.assertFalse(ev.is_set())
        self.assertTrue(ev._queue.empty())

        # Cross-thread wakeup
        def trigger_soon() -> None:
            time.sleep(0.05)
            ev.set()

        t = threading.Thread(target=trigger_soon, daemon=True)
        t.start()
        t_start = time.monotonic()
        self.assertTrue(ev.wait(timeout=3.0))
        self.assertLess(time.monotonic() - t_start, 1.5)
        t.join(timeout=2.0)

        # Simulate a signal handler calling ev.set() mid-way through ev.clear()'s queue drain.
        # (_queue.SimpleQueue is a C extension type with read-only methods, so wrap ev._queue.)
        ev.set()
        orig_queue = ev._queue
        injected = False

        class _ReentryQueueProxy:
            def put_nowait(self, item: None) -> None:
                orig_queue.put_nowait(item)

            def empty(self) -> bool:
                return orig_queue.empty()

            def qsize(self) -> int:
                return orig_queue.qsize()

            def get(self, timeout: float | None = None) -> None:
                return orig_queue.get(timeout=timeout)

            def get_nowait(self) -> None:
                nonlocal injected
                val = orig_queue.get_nowait()
                if not injected:
                    injected = True
                    ev.set()
                return val

        ev._queue = _ReentryQueueProxy()  # type: ignore[assignment]
        try:
            ev.clear()
        finally:
            ev._queue = orig_queue
        self.assertTrue(ev.is_set())
        self.assertTrue(ev.wait(timeout=0.05))

    def test_bug_run_stop_toctou_race_before_running_thread_assigned_leaks_http_server(self) -> None:
        """
        BUG EXPOSURE (main.py:183-186): `run()` checks `self._stop_event.is_set()` BEFORE
        assigning `self._running_thread = threading.current_thread()`. If another thread calls
        `daemon.stop()` in the window between line 183 returning False and line 186 executing,
        `stop()` sees `_running_thread is None`, runs `_cleanup_resources()` (`_cleaned_up=True`),
        and then `run()` starts `WebhookAndHealthServer` whose cleanup is skipped in `finally:`!
        Setting `self._running_thread` BEFORE checking `self._stop_event.is_set()` eliminates the race.
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        orig_is_set = daemon._stop_event.is_set
        raced = False

        def is_set_with_concurrent_stop_race() -> bool:
            nonlocal raced
            if not raced:
                raced = True
                # Simulate another thread calling daemon.stop() right as run() checks _stop_event
                daemon.stop()
                return False
            return orig_is_set()

        with (
            patch.object(daemon._stop_event, "is_set", side_effect=is_set_with_concurrent_stop_race),
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
        ):
            try:
                daemon.run()
                if daemon._http_server is not None:
                    self.assertIsNone(
                        daemon._http_server._server,
                        "LEAK: WebhookAndHealthServer remained bound after run()/stop() startup race!",
                    )
            finally:
                if daemon._http_server is not None:
                    daemon._http_server.stop()

    def test_main_exits_2_on_invalid_sync_direction_without_leaking_secrets(self) -> None:
        empty_dotenv = self.base / "empty.env"
        empty_dotenv.write_text("", encoding="utf-8")
        env = {
            "OWNCLOUD_URL": "https://ocis.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "super_secret_pw_never_log",
            "SYNC_WEBHOOK_SECRET": "super_secret_hook_never_log",
            "SYNC_DIRECTION": "invalid_direction_xyz",
            "SYNC_DOTENV_PATH": str(empty_dotenv),
        }
        with (
            patch.dict(os.environ, env, clear=True),
            self.assertLogs("owncloud_sync.main", level="ERROR") as log_ctx,
            self.assertRaises(SystemExit) as exit_ctx,
        ):
            main()
        self.assertEqual(exit_ctx.exception.code, 2)
        joined_logs = "\n".join(r.getMessage() for r in log_ctx.records)
        self.assertIn("Configuration error:", joined_logs)
        self.assertIn("SYNC_DIRECTION", joined_logs)
        self.assertNotIn("super_secret_pw_never_log", joined_logs)
        self.assertNotIn("super_secret_hook_never_log", joined_logs)


class DaemonLifecycleEngineTest(SyncEngineTestCase):
    def test_daemon_offline_boot_recovers_discovery_starts_push_listener_and_applies_backoff(self) -> None:
        daemon = SyncDaemon(self.config)
        daemon.client.close()
        daemon.client = self.client
        daemon.engine = SyncEngine(self.config, daemon.state, self.client)
        daemon.watcher = LocalSyncWatcher(
            daemon.engine,
            debounce_sec=0.02,
            error_formatter=daemon._format_network_error,
            retry_initial_backoff_sec=0.02,
        )

        # Verify exponential backoff + Retry-After calculation directly
        d1 = daemon._record_remote_failure_backoff(requests.ConnectionError("down"))
        d2 = daemon._record_remote_failure_backoff(requests.ConnectionError("down"))
        d3 = daemon._record_remote_failure_backoff(_http_error(429, "Too Many Requests", {"Retry-After": "120"}))
        self.assertAlmostEqual(d1, 0.05, places=4)
        self.assertAlmostEqual(d2, 0.10, places=4)
        self.assertEqual(d3, 120.0)
        daemon._reset_remote_backoff()
        self.assertAlmostEqual(daemon._next_remote_wait_sec, 0.05, places=4)

        # Simulate offline boot: discover_endpoints fails twice, then succeeds with WebSocket push URL!
        self.client.server_put_file("/Remote/hello.txt", b"from-remote")
        (self.local_dir / "offline_local.txt").write_bytes(b"created-offline")

        discover_calls = 0
        started_push_urls: list[str | None] = []

        def discover_recovering() -> ServerCapabilities:
            nonlocal discover_calls
            discover_calls += 1
            if discover_calls <= 2:
                return ServerCapabilities(discovery_succeeded=False)
            return ServerCapabilities(
                server_product="ownCloud",
                version_string="10.14",
                websocket_push_url="wss://owncloud.example.com/push/ws",
                discovery_succeeded=True,
            )

        orig_sync_from_remote = daemon.engine.sync_from_remote

        def sync_then_stop() -> bool:
            res = orig_sync_from_remote()
            # Stop right after initial sync + reconcile will finish in this iteration
            threading.Timer(0.05, daemon.request_stop).start()
            return res

        def record_push_start(push_self: ServerPushListener) -> None:
            started_push_urls.append(push_self.capabilities.websocket_push_url)

        with (
            self.assertLogs("owncloud_sync", level="INFO"),
            patch.object(self.client, "discover_endpoints", side_effect=discover_recovering),
            patch.object(daemon.engine, "sync_from_remote", side_effect=sync_then_stop),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(ServerPushListener, "start", record_push_start),
            patch.object(ServerPushListener, "stop"),
        ):
            daemon.run()

        self.assertEqual(discover_calls, 3)
        self.assertIn("wss://owncloud.example.com/push/ws", started_push_urls)
        self.assertTrue(daemon._discovery_completed)
        self.assertTrue(daemon._remote_connected)
        self.assertEqual((self.local_dir / "Remote" / "hello.txt").read_bytes(), b"from-remote")
        self.assertIn("/offline_local.txt", self.client.nodes)

    def test_daemon_health_and_stats_live_integration_without_leaking_secrets(self) -> None:
        daemon = SyncDaemon(self.config)
        daemon.client.close()
        daemon.client = self.client
        daemon.engine.client = self.client
        fake_observer = MagicMock()
        fake_observer.is_alive.return_value = True

        stats_captured: dict[str, object] = {}
        health_captured: dict[str, object] = {}
        err_503 = _http_error(503, "Service Unavailable")
        call_n = 0

        def flaky_sync() -> bool:
            nonlocal call_n
            call_n += 1
            if call_n == 1:
                raise err_503
            if call_n == 2 and daemon._http_server and daemon._http_server._server:
                port = daemon._http_server._server.server_port
                with urlopen_local(f"http://127.0.0.1:{port}/health") as r:
                    health_captured["status"] = r.status
                    health_captured["body"] = json.loads(r.read().decode())
                with urlopen_local(f"http://127.0.0.1:{port}/stats") as r:
                    stats_captured["raw"] = r.read().decode()
                    stats_captured["body"] = json.loads(str(stats_captured["raw"]))
                daemon.request_stop()
            return False

        with (
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=flaky_sync),
            patch.object(daemon.engine, "reconcile_local_untracked", return_value=0),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
        ):
            daemon.run()

        self.assertEqual(health_captured.get("status"), 200)
        self.assertTrue(health_captured["body"]["db_ok"])  # type: ignore[index]
        self.assertTrue(health_captured["body"]["coordinator_alive"])  # type: ignore[index]
        self.assertTrue(health_captured["body"]["watcher_alive"])  # type: ignore[index]
        stats_body = stats_captured["body"]
        assert isinstance(stats_body, dict)
        self.assertIn("remote_connected", stats_body)
        self.assertIn("last_error", stats_body)
        self.assertIn("503", str(stats_body["last_error"]))
        self.assertNotIn(self.config.password, str(stats_captured["raw"]))
        self.assertNotIn(self.config.webhook_secret or "", str(stats_captured["raw"]))

    def test_daemon_health_status_watcher_death_and_download_only_mode(self) -> None:
        daemon = SyncDaemon(self.config)
        try:
            daemon._running_thread = threading.current_thread()
            daemon._watcher_started = True
            # Watcher not started -> is_alive is False -> health must be False!
            healthy, details = daemon.get_health_status()
            self.assertFalse(healthy)
            self.assertTrue(details["db_ok"])
            self.assertTrue(details["coordinator_alive"])
            self.assertFalse(details["watcher_alive"])

            # In download_only mode, watcher is not required -> healthy is True!
            daemon.config.sync_direction = "download_only"
            healthy_dl, details_dl = daemon.get_health_status()
            self.assertTrue(healthy_dl)
            self.assertNotIn("watcher_alive", details_dl)
        finally:
            daemon._running_thread = None
            daemon.stop()


class DaemonLifecycleSeededTest(SeededEngineTestCase):
    def test_sync_daemon_starts_http_server_before_initial_sync_and_exposes_files_linked_existing(self) -> None:
        """
        Verify SyncDaemon.run() starts WebhookAndHealthServer BEFORE discover_endpoints(),
        sync_from_remote(), and reconcile_local_untracked() so /health and /stats are reachable
        while initial sync of a pre-populated folder is still in progress.
        """
        # Pre-populate one existing file so files_linked_existing increments during initial sync
        api_local = self.local_dir / "Engineering" / "Backend" / "api.py"
        api_local.parent.mkdir(parents=True, exist_ok=True)
        api_local.write_bytes(b"print('v1')")

        daemon_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,  # ephemeral port
        )
        daemon = SyncDaemon(daemon_cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, self.client)

        health_status_during_sync: list[int] = []
        stats_during_sync: list[dict] = []

        orig_sync_from_remote = daemon.engine.sync_from_remote

        def wrapped_sync_from_remote() -> bool:
            try:
                # Verify HTTP server is already started and serving /health BEFORE initial sync finishes
                assert daemon._http_server is not None
                assert daemon._http_server._server is not None
                port = daemon._http_server._server.server_port
                with urlopen_local(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                    health_status_during_sync.append(resp.status)

                result = orig_sync_from_remote()

                # Query /stats right after sync_from_remote (while still inside initial startup)
                with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=5) as resp:
                    stats_during_sync.append(json.loads(resp.read().decode("utf-8")))
                return result
            finally:
                # Always signal daemon to stop after initial startup completes so run() exits cleanly
                daemon._stop_event.set()
                daemon._remote_wake_event.set()

        with (
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=wrapped_sync_from_remote),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.state.close()

        self.assertEqual(health_status_during_sync, [200])
        self.assertEqual(len(stats_during_sync), 1)
        self.assertEqual(stats_during_sync[0]["files_linked_existing"], 1)
        self.assertEqual(stats_during_sync[0]["files_downloaded"], 3)


if __name__ == "__main__":
    unittest.main()
