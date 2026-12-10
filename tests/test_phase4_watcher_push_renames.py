from __future__ import annotations

import errno
import json
import os
import sys
import tempfile
import threading
import time
import types
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests
from watchdog.events import DirMovedEvent, FileMovedEvent

from _helpers import urlopen_local
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener, WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import (
    _ACTIVE_ENGINE_REF,
    _ACTIVE_WATCHERS,
    LocalSyncWatcher,
    _DebounceHandler,
)
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem, ServerCapabilities
from test_sync_engine import FakeOwnCloudWebDAVClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _http_error(status_code: int, reason: str = "Error") -> requests.HTTPError:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    return requests.HTTPError(f"{status_code} Client Error: {reason}", response=resp)


class Phase4WatcherPushRenamesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"
        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="phase4_secret_password",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="phase4_secret_hook",
            root_check_interval_sec=0.05,
            local_debounce_sec=0.02,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()

    def test_config_local_reconcile_interval_validation_and_env_loading(self) -> None:
        self.assertEqual(self.config.local_reconcile_interval_sec, 0.0)
        for bad in (-1.0, float("nan"), float("inf"), True, False):
            with self.assertRaises(ValueError):
                SyncConfig(
                    owncloud_url="https://owncloud.example.com",
                    username="u",
                    password="p",
                    local_dir=self.local_dir,
                    state_db_path=self.state_db_path,
                    local_reconcile_interval_sec=bad,  # type: ignore[arg-type]
                )
        with patch.dict(os.environ, {}, clear=True):
            cfg = SyncConfig.from_env(dotenv_path=PROJECT_ROOT / ".env.example")
        self.assertEqual(cfg.local_reconcile_interval_sec, 0.0)

        with patch.dict(
            os.environ,
            {
                "OWNCLOUD_URL": "https://owncloud.example.com",
                "OWNCLOUD_USERNAME": "u",
                "OWNCLOUD_PASSWORD": "p",
                "SYNC_LOCAL_DIR": str(self.local_dir),
                "SYNC_STATE_DB": str(self.state_db_path),
                "SYNC_LOCAL_RECONCILE_INTERVAL_SEC": "1800",
            },
            clear=True,
        ):
            cfg2 = SyncConfig.from_env(dotenv_path=self.base / "missing.env")
        self.assertEqual(cfg2.local_reconcile_interval_sec, 1800.0)

    def test_inotify_pruner_dynamic_add_watch_enospc_warning_overflow_buffer_and_stop_cleanup(self) -> None:
        (self.local_dir / "GoodDir").mkdir()
        (self.local_dir / "@eaDir" / "thumb").mkdir(parents=True)
        (self.local_dir / "LimitHitDir").mkdir()

        watched_paths: list[str] = []

        class DummyInotify:
            def _add_watch(self, path: bytes, mask: int) -> int:
                decoded = os.fsdecode(path)
                if decoded.endswith("LimitHitDir"):
                    raise OSError(errno.ENOSPC, "No space left on device")
                watched_paths.append(decoded)
                return len(watched_paths)

            def _add_dir_watch(self, path: bytes, mask: int, *, recursive: bool) -> None:
                pass

            @staticmethod
            def _parse_event_buffer(buf: bytes):
                yield (-1, 0x00004000, 0, b"")

        fake_mod = types.ModuleType("watchdog.observers.inotify_c")
        fake_mod.Inotify = DummyInotify  # type: ignore[attr-defined]

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        with (
            patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_mod}),
            patch("owncloud_sync.watcher._LAST_INOTIFY_LIMIT_WARN", float("-inf")),
            self.assertLogs("owncloud_sync.watcher", level="WARNING") as cm,
        ):
            watcher._install_inotify_ignore_pruner()
            dummy = DummyInotify()
            # Dynamic runtime _add_watch on ignored dir raises OSError(EACCES) so watchdog skips _recursive_simulate
            with self.assertRaises(OSError) as err_ctx:
                dummy._add_watch(os.fsencode(str(self.local_dir / "@eaDir")), 0xFFF)
            self.assertEqual(err_ctx.exception.errno, errno.EACCES)
            # Dynamic runtime _add_watch on normal dir succeeds
            res_good = dummy._add_watch(os.fsencode(str(self.local_dir / "GoodDir")), 0xFFF)
            self.assertGreater(res_good, 0)
            # Startup _add_dir_watch logs actionable ENOSPC warning instead of silently hiding it
            dummy._add_dir_watch(os.fsencode(str(self.local_dir)), 0xFFF, recursive=True)
            # Watchdog 6.x silent IN_Q_OVERFLOW buffer event triggers record_overflow()
            events = list(DummyInotify._parse_event_buffer(b"fake"))
            self.assertEqual(len(events), 1)
            self.assertTrue(watcher.has_pending_events())

        joined = "\n".join(cm.output)
        self.assertIn("fs.inotify.max_user_watches", joined)
        self.assertIn("IN_Q_OVERFLOW", joined)
        self.assertFalse(any("@eaDir" in p for p in watched_paths))

        watcher.stop()
        self.assertNotIn(watcher, _ACTIVE_WATCHERS)
        self.assertNotIn(self.engine, _ACTIVE_ENGINE_REF)

    def test_watchdog7_inotify_fd_watch_group_pruner_overflow_and_is_alive(self) -> None:
        (self.local_dir / "GoodDir" / "@eaDir").mkdir(parents=True)
        (self.local_dir / "GoodDir" / "@eaDir" / "thumb.jpg").write_bytes(b"thumb")
        (self.local_dir / "GoodDir" / "doc.txt").write_bytes(b"doc")
        (self.local_dir / "@eaDir" / "nested").mkdir(parents=True)
        (self.local_dir / "#recycle" / "trash").mkdir(parents=True)
        (self.local_dir / "@tmp" / "scratch").mkdir(parents=True)
        (self.local_dir / ".space" / "meta").mkdir(parents=True)
        (self.local_dir / "LimitHitDir").mkdir()

        watched_paths: list[str] = []

        class DummyInotifyFD:
            def add_callback(self, path: bytes, mask: int, callback: object, id_: object) -> int:
                decoded = os.fsdecode(path)
                if decoded.endswith("LimitHitDir"):
                    raise OSError(errno.ENOSPC, "inotify watch limit reached")
                watched_paths.append(decoded)
                return len(watched_paths)

            @staticmethod
            def _parse_event_buffer(buf: bytes):
                yield (-1, 0x00004000, 0, b"")

        fake_inotify_c = types.ModuleType("watchdog.observers.inotify_c")
        fake_inotify_c.InotifyFD = DummyInotifyFD  # type: ignore[attr-defined]

        fake_inotify = types.ModuleType("watchdog.observers.inotify")
        fake_inotify.os = os  # type: ignore[attr-defined]

        class DummyInotifyWatchGroup:
            def __init__(self, fd: DummyInotifyFD, path: bytes, *, is_recursive: bool = True) -> None:
                self._inotify_fd = fd
                self.path = path
                self.event_mask = 0xFFF
                self.is_recursive = is_recursive
                self.follow_symlink = False
                self._callbacks: list[bytes] = []

            def _add_callback(self, path: bytes) -> None:
                self._inotify_fd.add_callback(path, self.event_mask, self, id(self))
                self._callbacks.append(path)

            def _add_all_callbacks(self, path: bytes) -> None:
                pass

            def _recursive_simulate(self, src_path: bytes):
                simulated: list[bytes] = []
                for root, dirnames, filenames in fake_inotify.os.walk(src_path):
                    for d in dirnames:
                        simulated.append(os.path.join(root, d))
                    for f in filenames:
                        simulated.append(os.path.join(root, f))
                return simulated

        fake_inotify.InotifyWatchGroup = DummyInotifyWatchGroup  # type: ignore[attr-defined]

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        try:
            with (
                patch.dict(
                    sys.modules,
                    {
                        "watchdog.observers.inotify_c": fake_inotify_c,
                        "watchdog.observers.inotify": fake_inotify,
                    },
                ),
                patch("owncloud_sync.watcher._LAST_INOTIFY_LIMIT_WARN", float("-inf")),
                self.assertLogs("owncloud_sync.watcher", level="WARNING") as cm,
            ):
                watcher._install_inotify_ignore_pruner()
                fd = DummyInotifyFD()
                group = DummyInotifyWatchGroup(fd, os.fsencode(str(self.local_dir)), is_recursive=True)

                # Dynamic ignored add_callback raises OSError(EACCES) at InotifyFD and is skipped cleanly at WatchGroup
                with self.assertRaises(OSError) as err_ctx:
                    fd.add_callback(os.fsencode(str(self.local_dir / "@eaDir")), 0xFFF, group, 1)
                self.assertEqual(err_ctx.exception.errno, errno.EACCES)
                group._add_callback(os.fsencode(str(self.local_dir / "@eaDir")))
                self.assertEqual(group._callbacks, [])

                # Startup _add_all_callbacks skips ignored trees and handles ENOSPC cleanly
                group._add_all_callbacks(os.fsencode(str(self.local_dir)))
                self.assertEqual(
                    group._recursive_simulate(os.fsencode(str(self.local_dir / "@eaDir"))),
                    [],
                )
                sim_good = group._recursive_simulate(os.fsencode(str(self.local_dir / "GoodDir")))
                self.assertIn(os.fsencode(str(self.local_dir / "GoodDir" / "doc.txt")), sim_good)
                self.assertFalse(any(b"@eaDir" in p for p in sim_good))

                # IN_Q_OVERFLOW buffer event triggers overflow recovery
                events = list(DummyInotifyFD._parse_event_buffer(b"fake"))
                self.assertEqual(len(events), 1)
                self.assertTrue(watcher.has_pending_events())

            joined = "\n".join(cm.output)
            self.assertIn("fs.inotify.max_user_watches", joined)
            self.assertIn("IN_Q_OVERFLOW", joined)
            self.assertFalse(any("@eaDir" in p or "#recycle" in p or "@tmp" in p or ".space" in p for p in watched_paths))

            # EventsLostEvent (watchdog 7.x) triggers overflow recovery via _DebounceHandler
            watcher2 = LocalSyncWatcher(self.engine, debounce_sec=0.02)
            try:
                handler = _DebounceHandler(watcher2)
                lost_event = types.SimpleNamespace(event_type="events_lost", src_path=str(self.local_dir))
                handler.on_any_event(lost_event)  # type: ignore[arg-type]
                self.assertTrue(watcher2.has_pending_events())
            finally:
                watcher2.stop()

            # is_alive checks emitter -> _inotify -> _inotify_fd (watchdog 7.x shared singleton thread)
            watcher._worker_thread = MagicMock()
            watcher._worker_thread.is_alive.return_value = True
            dead_fd = MagicMock()
            dead_fd.is_alive.return_value = False
            alive_watch_group = MagicMock()
            alive_watch_group.is_alive.return_value = True
            alive_watch_group._inotify_fd = dead_fd
            emitter = MagicMock()
            emitter.is_alive.return_value = True
            emitter._inotify = alive_watch_group
            emitter._inotify_fd = None
            obs = MagicMock()
            obs.is_alive.return_value = True
            obs._emitters = {emitter}
            watcher._observer = obs
            self.assertFalse(watcher.is_alive)
            dead_fd.is_alive.return_value = True
            self.assertTrue(watcher.is_alive)
        finally:
            watcher._observer = None
            watcher._worker_thread = None
            watcher.stop()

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

    def test_state_db_schema_v2_file_id_index_check_health_and_rename_subtree(self) -> None:
        self.assertEqual(StateDB.SCHEMA_VERSION, 2)
        self.assertEqual(self.state._conn.execute("PRAGMA user_version;").fetchone()[0], 2)
        idx_rows = self.state._conn.execute("PRAGMA index_list(sync_state);").fetchall()
        idx_names = {r[1] for r in idx_rows}
        self.assertIn("idx_sync_state_file_id", idx_names)
        self.assertTrue(self.state.check_health())

        self.state.upsert("/100%_dir", is_dir=True, remote_etag="d1", remote_file_id="dir-fid")
        self.state.upsert("/100%_dir/a.txt", is_dir=False, remote_etag="f1", remote_file_id="file-fid", local_mtime=123.0, local_size=10)
        self.state.upsert("/100%_dir_other/b.txt", is_dir=False, remote_etag="f2", remote_file_id="other-fid")

        matches = self.state.get_by_file_id("file-fid")
        self.assertEqual([m.rel_path for m in matches], ["/100%_dir/a.txt"])

        moved_count = self.state.rename_subtree("/100%_dir", "/Renamed", new_etag="d2")
        self.assertEqual(moved_count, 2)
        self.assertIsNone(self.state.get("/100%_dir"))
        self.assertIsNone(self.state.get("/100%_dir/a.txt"))
        self.assertIsNotNone(self.state.get("/100%_dir_other/b.txt"))
        renamed_dir = self.state.get("/Renamed")
        renamed_file = self.state.get("/Renamed/a.txt")
        self.assertIsNotNone(renamed_dir)
        self.assertEqual(renamed_dir.remote_etag, "d2")
        self.assertIsNotNone(renamed_file)
        self.assertEqual(renamed_file.parent_path, "/Renamed")
        self.assertEqual(renamed_file.remote_file_id, "file-fid")
        self.assertEqual(renamed_file.local_size, 10)

        self.state.close()
        self.assertFalse(self.state.check_health())

    def test_webdav_client_move_headers_etag_fallback_and_errors(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            with self.assertRaises(ValueError):
                real_client.move("/", "/dst")

            seen_calls: list[tuple[str, str, dict]] = []

            def fake_req(method: str, url: str, **kwargs):
                seen_calls.append((method, url, dict(kwargs.get("headers") or {})))
                resp = MagicMock()
                resp.status_code = 201
                resp.headers = {"ETag": '"moved-etag-1"'}
                resp.raise_for_status.return_value = None
                return resp

            with patch.object(real_client.session, "request", side_effect=fake_req):
                etag = real_client.move("/Docs/a #1.txt", "/Archive/b #2.txt", overwrite=False, if_match="etag-old")
            self.assertEqual(etag, "moved-etag-1")
            self.assertEqual(real_client.move_requests, 1)
            method, url, hdrs = seen_calls[0]
            self.assertEqual(method, "MOVE")
            self.assertTrue(url.endswith("/Docs/a%20%231.txt"))
            self.assertEqual(hdrs["Overwrite"], "F")
            self.assertEqual(hdrs["If-Match"], '"etag-old"')
            self.assertTrue(hdrs["Destination"].endswith("/Archive/b%20%232.txt"))

            # Missing ETag header falls back to propfind_depth0
            def fake_req_no_etag(method: str, url: str, **kwargs):
                resp = MagicMock()
                resp.status_code = 204
                resp.headers = {}
                resp.raise_for_status.return_value = None
                return resp

            with (
                patch.object(real_client.session, "request", side_effect=fake_req_no_etag),
                patch.object(
                    real_client,
                    "propfind_depth0",
                    return_value=RemoteItem(rel_path="/Archive/c.txt", is_dir=False, etag="fallback-etag"),
                ) as mock_d0,
            ):
                etag2 = real_client.move("/Docs/c.txt", "/Archive/c.txt", overwrite=True)
            self.assertEqual(etag2, "fallback-etag")
            mock_d0.assert_called_once_with("/Archive/c.txt")
        finally:
            real_client.close()

    def test_remote_file_rename_same_dir_and_cross_dir_both_scan_orders_zero_downloads(self) -> None:
        self.client.server_put_file("/Alpha/big1.bin", b"payload-one-123456")
        self.client.server_put_file("/Zeta/big2.bin", b"payload-two-654321")
        self.client.server_put_file("/Docs/same.bin", b"payload-same-dir")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        gets_before = self.client.get_requests
        # 1. Same-dir rename
        self.client.server_move("/Docs/same.bin", "/Docs/same_renamed.bin")
        # 2. Cross-dir move where source (/Alpha) is scanned before dest (/Zeta)
        self.client.server_move("/Alpha/big1.bin", "/Zeta/big1_moved.bin")
        # 3. Cross-dir move where dest (/Alpha) is scanned before source (/Zeta)
        self.client.server_move("/Zeta/big2.bin", "/Alpha/big2_moved.bin")

        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.client.get_requests, gets_before, "Remote renames must trigger 0 downloads")
        self.assertEqual(self.engine.stats.files_moved_locally, 3)
        self.assertEqual(self.engine.stats.remote_deletes_applied_locally, 0)

        self.assertFalse((self.local_dir / "Docs" / "same.bin").exists())
        self.assertEqual((self.local_dir / "Docs" / "same_renamed.bin").read_bytes(), b"payload-same-dir")
        self.assertFalse((self.local_dir / "Alpha" / "big1.bin").exists())
        self.assertEqual((self.local_dir / "Zeta" / "big1_moved.bin").read_bytes(), b"payload-one-123456")
        self.assertFalse((self.local_dir / "Zeta" / "big2.bin").exists())
        self.assertEqual((self.local_dir / "Alpha" / "big2_moved.bin").read_bytes(), b"payload-two-654321")

        # Subsequent idle check must be zero-churn (1 Depth:0, 0 Depth:1)
        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_remote_directory_rename_prunes_subtree_and_avoids_mass_delete_breaker(self) -> None:
        # Create 25 files (> default 20-file mass-deletion guard threshold) inside /BigProject
        for i in range(25):
            self.client.server_put_file(f"/BigProject/file_{i:02d}.dat", f"content-{i}".encode())
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        gets_before = self.client.get_requests
        d1_before = self.client.depth1_requests
        self.client.server_move("/BigProject", "/ArchivedProject")

        # Must NOT trip mass-deletion circuit breaker, must do 0 downloads, and must prune /ArchivedProject!
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.client.get_requests, gets_before)
        self.assertEqual(self.client.depth1_requests - d1_before, 1, "Only '/' should be scanned when moved dir ETag is unchanged")
        self.assertEqual(self.engine.stats.files_moved_locally, 1)
        self.assertFalse((self.local_dir / "BigProject").exists())
        self.assertEqual((self.local_dir / "ArchivedProject" / "file_24.dat").read_bytes(), b"content-24")
        self.assertIsNotNone(self.state.get("/ArchivedProject/file_24.dat"))
        self.assertIsNone(self.state.get("/BigProject/file_24.dat"))

        # Idle check is 1 Depth:0 + 0 Depth:1
        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_local_rename_via_watcher_issues_webdav_move_with_zero_puts_and_zero_churn(self) -> None:
        self.client.server_put_file("/Docs/video.bin", b"large-video-bytes")
        self.client.server_put_file("/TeamA/spec.md", b"spec-v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        handler = _DebounceHandler(watcher)

        # 1. File move + chained rename A -> B -> C coalesces to single MOVE
        (self.local_dir / "Archive").mkdir()
        src_file = self.local_dir / "Docs" / "video.bin"
        mid_file = self.local_dir / "Archive" / "video_tmp.bin"
        dst_file = self.local_dir / "Archive" / "video_final.bin"
        os.rename(src_file, mid_file)
        handler.on_any_event(FileMovedEvent(str(src_file), str(mid_file)))
        os.rename(mid_file, dst_file)
        handler.on_any_event(FileMovedEvent(str(mid_file), str(dst_file)))

        # 2. Directory move
        src_dir = self.local_dir / "TeamA"
        dst_dir = self.local_dir / "TeamB"
        os.rename(src_dir, dst_dir)
        handler.on_any_event(DirMovedEvent(str(src_dir), str(dst_dir)))

        puts_before = self.client.put_requests
        dels_before = self.client.delete_requests
        moves_before = self.client.move_requests

        watcher.flush_now()

        self.assertEqual(self.client.move_requests - moves_before, 2)
        self.assertEqual(self.client.put_requests, puts_before, "Pure local renames must issue 0 PUT uploads")
        self.assertEqual(self.client.delete_requests, dels_before, "Pure local renames must issue 0 DELETE calls")
        self.assertIn("/Archive/video_final.bin", self.client.nodes)
        self.assertNotIn("/Docs/video.bin", self.client.nodes)
        self.assertIn("/TeamB/spec.md", self.client.nodes)
        self.assertNotIn("/TeamA", self.client.nodes)
        self.assertEqual(self.engine.stats.files_moved_remotely, 2)

        # Zero-churn check after local MOVEs
        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_local_move_fallback_on_405_412_and_modified_content_after_rename(self) -> None:
        self.client.server_put_file("/Docs/f1.txt", b"v1")
        self.client.server_put_file("/Docs/f2.txt", b"v2")
        self.client.server_put_file("/Docs/f3.txt", b"v3")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # 1. Server returns 405 on MOVE -> falls back cleanly to upload + delete
        os.rename(self.local_dir / "Docs" / "f1.txt", self.local_dir / "Docs" / "f1_moved.txt")
        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "move", side_effect=_http_error(405, "Method Not Allowed")),
        ):
            self.engine.sync_local_paths([], moves=[("/Docs/f1.txt", "/Docs/f1_moved.txt")])
        self.assertIn("/Docs/f1_moved.txt", self.client.nodes)
        self.assertNotIn("/Docs/f1.txt", self.client.nodes)

        # 2. Server edited f2.txt concurrently -> MOVE returns 412 -> falls back without losing remote edit!
        self.client.server_put_file("/Docs/f2.txt", b"remote-concurrent-edit")
        os.rename(self.local_dir / "Docs" / "f2.txt", self.local_dir / "Docs" / "f2_moved.txt")
        with self.assertLogs("owncloud_sync.engine", level="WARNING"):
            self.engine.sync_local_paths([], moves=[("/Docs/f2.txt", "/Docs/f2_moved.txt")])
        # Remote concurrent edit on /Docs/f2.txt was preserved (412 aborted delete & restored it) and f2_moved.txt uploaded!
        self.assertIn("/Docs/f2.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/Docs/f2.txt"].content, b"remote-concurrent-edit")
        self.assertIn("/Docs/f2_moved.txt", self.client.nodes)

        # 3. File renamed AND modified locally in same batch -> MOVE runs, then modified bytes upload!
        f3_dst = self.local_dir / "Docs" / "f3_edited.txt"
        os.rename(self.local_dir / "Docs" / "f3.txt", f3_dst)
        f3_dst.write_bytes(b"v3-modified-content")
        os.utime(f3_dst, (1700500000.0, 1700500000.0))
        moves_before = self.client.move_requests
        puts_before = self.client.put_requests
        self.engine.sync_local_paths([], moves=[("/Docs/f3.txt", "/Docs/f3_edited.txt")])
        self.assertEqual(self.client.move_requests - moves_before, 1)
        self.assertEqual(self.client.put_requests - puts_before, 1)
        self.assertEqual(self.client.nodes["/Docs/f3_edited.txt"].content, b"v3-modified-content")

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


if __name__ == "__main__":
    unittest.main()
