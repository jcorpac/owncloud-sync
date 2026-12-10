from __future__ import annotations

import ast
import contextlib
import errno
import json
import logging
import os
import socket
import sqlite3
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
from watchdog.events import DirMovedEvent, FileDeletedEvent, FileMovedEvent, generate_sub_moved_events

from _helpers import urlopen_local
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener, WebhookAndHealthServer
from owncloud_sync.state import StateDB
import owncloud_sync.watcher as watcher_mod
from owncloud_sync.watcher import LocalSyncWatcher, _DebounceHandler
from owncloud_sync.webdav import (
    OwnCloudWebDAVClient,
    RemoteItem,
    ServerCapabilities,
    WebDAVProtocolError,
)
from test_sync_engine import FakeOwnCloudWebDAVClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent
_INITIAL_LAST_INOTIFY_LIMIT_WARN = watcher_mod._LAST_INOTIFY_LIMIT_WARN


def _http_error(status_code: int, reason: str = "Error") -> requests.HTTPError:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    return requests.HTTPError(f"{status_code} Client Error: {reason}", response=resp)


class Phase4AdversarialVerificationTest(unittest.TestCase):
    """Independent adversarial verification and bug-exposure tests for Phase 4."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"
        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="phase4_adv_secret_password!",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="phase4_adv_webhook_secret!",
            root_check_interval_sec=0.05,
            local_debounce_sec=0.03,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()

    # =========================================================================
    # SECTION A: Bug-Exposing Adversarial Tests
    # =========================================================================

    def test_bug_state_db_like_case_insensitivity_corrupts_sibling_on_rename_and_remove(self) -> None:
        """
        BUG EXPOSURE (state.py:139-152, 245-248, 269-272): SQLite's LIKE operator is ASCII
        case-insensitive by default. On case-sensitive filesystems (Linux/ownCloud/Synology),
        sibling directories differing only by case (e.g. '/Docs' and '/docs') collide under
        `rel_path LIKE '/Docs/%'`:
          1. rename_subtree('/Docs', '/Archive') steals '/docs/b.txt' into '/Archive/b.txt'.
          2. count_files_in_subtree('/Docs') counts '/docs/b.txt'.
          3. remove_subtree('/Docs') deletes '/docs/b.txt'.
        """
        self.state.upsert("/Docs", is_dir=True, remote_etag="e-d1", remote_file_id="fid-D")
        self.state.upsert("/Docs/a.txt", is_dir=False, remote_etag="e-a", remote_file_id="fid-a")
        self.state.upsert("/docs", is_dir=True, remote_etag="e-d2", remote_file_id="fid-d")
        self.state.upsert("/docs/b.txt", is_dir=False, remote_etag="e-b", remote_file_id="fid-b")

        # count_files_in_subtree must ONLY count /Docs/a.txt, not /docs/b.txt
        self.assertEqual(
            self.state.count_files_in_subtree("/Docs"),
            1,
            "count_files_in_subtree('/Docs') must not match case-variant sibling '/docs/b.txt'",
        )

        # rename_subtree('/Docs', '/Archive') must NOT touch '/docs/b.txt'
        moved = self.state.rename_subtree("/Docs", "/Archive", new_etag="e-d1-new")
        self.assertEqual(moved, 2)
        self.assertIsNotNone(self.state.get("/Archive/a.txt"))
        self.assertIsNotNone(
            self.state.get("/docs/b.txt"),
            "rename_subtree('/Docs', '/Archive') corrupted unrelated sibling '/docs/b.txt'",
        )
        self.assertIsNone(self.state.get("/Archive/b.txt"))

        # remove_subtree('/docs') must not affect case-variant '/DOCS/keep.txt'
        self.state.upsert("/DOCS", is_dir=True, remote_etag="ep3")
        self.state.upsert("/DOCS/keep.txt", is_dir=False, remote_etag="ef3")
        self.state.remove_subtree("/docs")
        self.assertIsNotNone(
            self.state.get("/DOCS/keep.txt"),
            "remove_subtree('/docs') deleted case-variant sibling '/DOCS/keep.txt'",
        )

    def test_bug_state_db_rename_subtree_crashes_with_integrity_error_on_case_variant_same_filename(
        self,
    ) -> None:
        """
        BUG EXPOSURE (state.py:139-183): When case-variant sibling directories '/Proj' and '/proj'
        both contain 'readme.md', rename_subtree('/Proj', '/ProjRenamed') selects both via
        case-insensitive LIKE, maps both to '/ProjRenamed/readme.md', and crashes with
        sqlite3.IntegrityError: UNIQUE constraint failed: sync_state.rel_path.
        """
        self.state.upsert("/Proj", is_dir=True, remote_etag="ep1")
        self.state.upsert("/Proj/readme.md", is_dir=False, remote_etag="ef1")
        self.state.upsert("/proj", is_dir=True, remote_etag="ep2")
        self.state.upsert("/proj/readme.md", is_dir=False, remote_etag="ef2")

        moved = self.state.rename_subtree("/Proj", "/ProjRenamed")
        self.assertEqual(moved, 2)
        self.assertIsNotNone(self.state.get("/ProjRenamed/readme.md"))
        self.assertIsNotNone(self.state.get("/proj/readme.md"))

    def test_bug_inotify_filtered_add_watch_returns_minus_one_crashing_watchdog_recursive_simulate(self) -> None:
        """
        BUG EXPOSURE (watcher.py:202-210): In watchdog 6.x (`watchdog/observers/inotify_c.py:368-382`
        and `276-302`), when a directory is created at runtime (`IN_CREATE | IN_ISDIR`),
        `Inotify.read_events()` executes:
            try:
                self._add_watch(src_path, self._event_mask)
            except OSError:
                continue
            event_list.extend(_recursive_simulate(src_path))
        Because `_filtered_add_watch` returns `-1` (without raising OSError or inserting into
        `_wd_for_path`), `read_events()` falls straight into `_recursive_simulate(src_path)` on
        newly created ignored dirs (e.g. Synology `@eaDir/thumb.jpg`), where
        `self._wd_for_path[os.path.dirname(full_path)]` raises an uncaught `KeyError` and
        permanently kills the `InotifyBuffer` thread.
        """
        ea_dir = self.local_dir / "@eaDir"
        ea_dir.mkdir(parents=True, exist_ok=True)
        (ea_dir / "SYNOPHOTO_THUMB_M.jpg").write_bytes(b"thumb")

        class RealisticWatchdog6Inotify:
            """Replicates watchdog 6.x Inotify._add_watch + read_events/_recursive_simulate flow."""

            def __init__(self) -> None:
                self._wd_for_path: dict[bytes, int] = {}
                self._path_for_wd: dict[int, bytes] = {}
                self._event_mask = 0xFFF
                self._next_wd = 1

            def _add_watch(self, path: bytes, mask: int) -> int:
                wd = self._next_wd
                self._next_wd += 1
                self._wd_for_path[path] = wd
                self._path_for_wd[wd] = path
                return wd

            def _add_dir_watch(self, path: bytes, mask: int, *, recursive: bool) -> None:
                pass

            def simulate_runtime_dir_create(self, src_path: bytes) -> list[tuple[int, bytes]]:
                # Exact control flow of watchdog 6.x Inotify.read_events() lines 376-381 & 276-302
                try:
                    self._add_watch(src_path, self._event_mask)
                except OSError:
                    return []
                events: list[tuple[int, bytes]] = []
                for root, dirnames, filenames in os.walk(src_path):
                    for dirname in dirnames:
                        with contextlib.suppress(OSError):
                            full_path = os.path.join(root, dirname)
                            wd_dir = self._add_watch(full_path, self._event_mask)
                            events.append((wd_dir, full_path))
                    for filename in filenames:
                        full_path = os.path.join(root, filename)
                        # Exact line 293 of watchdog/observers/inotify_c.py:
                        wd_parent_dir = self._wd_for_path[os.path.dirname(full_path)]
                        events.append((wd_parent_dir, full_path))
                return events

        fake_mod = types.ModuleType("watchdog.observers.inotify_c")
        fake_mod.Inotify = RealisticWatchdog6Inotify  # type: ignore[attr-defined]

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        try:
            with patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_mod}):
                watcher._install_inotify_ignore_pruner()
                inotify = RealisticWatchdog6Inotify()
                # Must NOT raise KeyError and must NOT add a watch or simulate events inside @eaDir
                simulated = inotify.simulate_runtime_dir_create(os.fsencode(str(ea_dir)))
                self.assertEqual(simulated, [])
                self.assertNotIn(os.fsencode(str(ea_dir)), inotify._wd_for_path)
        finally:
            watcher.stop()

    def test_bug_local_dir_move_after_child_delete_or_rename_in_same_batch_leaves_zombie_on_remote(self) -> None:
        """
        BUG EXPOSURE (engine.py:1217-1386, watcher.py:312-326): When a file inside `/TeamA` is
        deleted (or renamed) locally and `/TeamA` is then renamed to `/TeamB` within the same
        debounce batch, `sync_local_paths` executes WebDAV `MOVE /TeamA -> /TeamB` FIRST (which
        moves the still-present remote child to `/TeamB/...` and renames StateDB entries to
        `/TeamB/...`), and then skips the queued `/TeamA/...` path because `state.get('/TeamA/...')`
        is now None, while `_scan_local_subtree('/TeamB')` never deletes missing tracked children.
        Result: deleted/renamed-away files remain as zombies on the remote server and in StateDB.
        """
        self.client.server_put_file("/TeamA/keep.txt", b"keep-me")
        self.client.server_put_file("/TeamA/secret_deleted.txt", b"delete-me")
        self.client.server_put_file("/TeamA/old_name.txt", b"rename-me")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)
        handler = _DebounceHandler(watcher)

        # 1. Delete /TeamA/secret_deleted.txt locally
        del_path = self.local_dir / "TeamA" / "secret_deleted.txt"
        del_path.unlink()
        handler.on_any_event(FileDeletedEvent(str(del_path)))

        # 2. Rename /TeamA/old_name.txt -> /TeamA/new_name.txt locally
        old_child = self.local_dir / "TeamA" / "old_name.txt"
        new_child = self.local_dir / "TeamA" / "new_name.txt"
        os.rename(old_child, new_child)
        handler.on_any_event(FileMovedEvent(str(old_child), str(new_child)))

        # 3. Within the same debounce window, rename /TeamA -> /TeamB
        src_dir = self.local_dir / "TeamA"
        dst_dir = self.local_dir / "TeamB"
        os.rename(src_dir, dst_dir)
        handler.on_any_event(DirMovedEvent(str(src_dir), str(dst_dir)))

        watcher.flush_now()

        # Remote server and StateDB MUST reflect the local deletions and renames (no zombies!)
        self.assertIn("/TeamB/keep.txt", self.client.nodes)
        self.assertIn("/TeamB/new_name.txt", self.client.nodes)
        self.assertNotIn(
            "/TeamB/secret_deleted.txt",
            self.client.nodes,
            "Locally deleted file inside renamed dir remained as a zombie on remote server",
        )
        self.assertIsNone(
            self.state.get("/TeamB/secret_deleted.txt"),
            "Locally deleted file inside renamed dir remained in StateDB",
        )
        self.assertNotIn(
            "/TeamB/old_name.txt",
            self.client.nodes,
            "Locally renamed-away file inside renamed dir remained as a duplicate zombie on remote server",
        )
        self.assertIsNone(self.state.get("/TeamB/old_name.txt"))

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

    def test_bug_local_move_404_masks_concurrent_remote_sibling_edits(self) -> None:
        """
        BUG EXPOSURE (engine.py:1286-1389): When WebDAV MOVE returns HTTP 404 (remote source was
        deleted concurrently by another client, which may also have modified siblings in the same
        folder), `sync_local_paths` does NOT mark `_batch_had_precondition_failure = True` and
        proceeds to call `_refresh_ancestor_etags()`, stamping `/` and `/Docs` with the server's
        new ETags and permanently hiding concurrent remote edits in `/Docs`!
        """
        self.client.server_put_file("/Docs/a.txt", b"original-a")
        self.client.server_put_file("/Docs/sibling.txt", b"old-sibling")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote concurrently deletes /Docs/a.txt AND updates /Docs/sibling.txt + adds /Docs/new_remote.txt
        self.client.server_delete("/Docs/a.txt")
        self.client.server_put_file("/Docs/sibling.txt", b"REMOTE-CONCURRENT-UPDATE")
        self.client.server_put_file("/Docs/new_remote.txt", b"brand-new-remote")

        # Locally rename /Docs/a.txt -> /Docs/b.txt
        os.rename(self.local_dir / "Docs" / "a.txt", self.local_dir / "Docs" / "b.txt")
        with self.assertLogs("owncloud_sync.engine", level="WARNING"):
            self.engine.sync_local_paths([], moves=[("/Docs/a.txt", "/Docs/b.txt")])

        # Next remote sync MUST detect and download the concurrent remote changes in /Docs!
        self.engine.sync_from_remote()
        self.assertEqual(
            (self.local_dir / "Docs" / "sibling.txt").read_bytes(),
            b"REMOTE-CONCURRENT-UPDATE",
            "404 MOVE fallback refreshed ancestor ETags and permanently masked remote edit to sibling.txt",
        )
        self.assertTrue(
            (self.local_dir / "Docs" / "new_remote.txt").exists(),
            "404 MOVE fallback refreshed ancestor ETags and permanently missed new_remote.txt",
        )

    def test_bug_local_dir_move_409_deletes_remote_source_before_failed_mkcol(self) -> None:
        """
        BUG EXPOSURE (engine.py:1286-1389): When remote `/Archive` was deleted while still in
        StateDB and local moves `/TeamA` -> `/Archive/TeamA`, `MOVE` returns 409; fallback puts
        both in `path_set`, sorts by depth so `/TeamA` (depth 1) is DELETED from remote BEFORE
        `/Archive/TeamA` (depth 2) fails `MKCOL` with 409 (swallowed as `file_error`), deleting
        `/TeamA` on the server while failing to upload `/Archive/TeamA`!
        """
        self.client.server_put_file("/TeamA/important.txt", b"critical-data")
        self.client.server_mkdir("/Archive")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote server deletes /Archive while our StateDB still thinks /Archive exists
        self.client.server_delete("/Archive")

        # Locally move /TeamA -> /Archive/TeamA
        os.rename(self.local_dir / "TeamA", self.local_dir / "Archive" / "TeamA")

        # Make fake mkcol behave like a real RFC 4918 WebDAV server (409 when parent collection is missing)
        orig_mkcol = self.client.mkcol

        def strict_mkcol(rel_path: str) -> str:
            norm = SyncConfig.normalize_rel_path(rel_path)
            parent = StateDB.parent_of(norm) or "/"
            if parent not in self.client.nodes:
                raise _http_error(409, "Conflict")
            return orig_mkcol(norm)

        with (
            patch.object(self.client, "mkcol", side_effect=strict_mkcol),
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
        ):
            self.engine.sync_local_paths([], moves=[("/TeamA", "/Archive/TeamA")])

        self.assertIn(
            "/Archive/TeamA/important.txt",
            self.client.nodes,
            "409 dir MOVE fallback deleted /TeamA on remote without recreating /Archive and uploading /Archive/TeamA/important.txt",
        )

    def test_bug_remote_dir_move_does_not_suppress_watchdog_sub_moved_events(self) -> None:
        """
        BUG EXPOSURE (engine.py:597-601, 155-167): When `_try_apply_remote_dir_move` renames a
        directory locally, watchdog's `InotifyEmitter` (and `WindowsApiEmitter`) calls
        `generate_sub_moved_events(src, dst)` to emit `FileMovedEvent` / `DirMovedEvent` for
        every child inside the moved directory. Because `_try_apply_remote_dir_move` only suppresses
        the top-level dir paths and `is_local_path_suppressed()` only checks exact paths, all
        child moved events bypass suppression and flood `watcher._pending_moves`.
        """
        for i in range(5):
            self.client.server_put_file(f"/ProjOld/sub/file_{i}.txt", f"data-{i}".encode())
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        watcher = LocalSyncWatcher(self.engine, debounce_sec=2.0)
        handler = _DebounceHandler(watcher)

        self.client.server_move("/ProjOld", "/ProjNew")
        self.assertTrue(self.engine.sync_from_remote())

        # Simulate watchdog InotifyEmitter emitting DirMovedEvent + generate_sub_moved_events
        src_str = str(self.local_dir / "ProjOld")
        dst_str = str(self.local_dir / "ProjNew")
        handler.on_any_event(DirMovedEvent(src_str, dst_str))
        for sub_ev in generate_sub_moved_events(src_str, dst_str):
            handler.on_any_event(sub_ev)

        self.assertEqual(
            watcher.pending_event_count(),
            0,
            f"Expected 0 pending echo events after remote dir move, got {watcher.pending_event_count()}",
        )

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

    def test_bug_inotify_watch_limit_warning_suppressed_within_60s_of_boot(self) -> None:
        """
        BUG EXPOSURE (watcher.py:97, 164-170): `_LAST_INOTIFY_LIMIT_WARN` is initialized to `0.0`.
        On freshly booted hosts/NAS/containers where `time.monotonic() < 60.0`,
        `now - _LAST_INOTIFY_LIMIT_WARN < 60.0` is True, silently suppressing the very first
        actionable `ENOSPC`/`EMFILE` watch-limit WARNING.
        """
        with (
            patch("owncloud_sync.watcher._LAST_INOTIFY_LIMIT_WARN", _INITIAL_LAST_INOTIFY_LIMIT_WARN),
            patch("owncloud_sync.watcher.time.monotonic", return_value=15.0),
            self.assertLogs("owncloud_sync.watcher", level="WARNING") as cm,
        ):
            LocalSyncWatcher._warn_inotify_watch_limit(OSError(errno.ENOSPC, "No space left on device"))
        self.assertTrue(
            any("fs.inotify.max_user_watches" in line for line in cm.output),
            "First inotify limit warning was silently suppressed when monotonic() < 60s",
        )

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

    # =========================================================================
    # SECTION B: Adversarial Boundary, Concurrency, Security & Regression Tests
    # =========================================================================

    def test_state_db_v1_to_v2_migration_creates_file_id_index_and_preserves_rows(self) -> None:
        v1_path = self.base / "legacy_v1" / "state.db"
        v1_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(v1_path))
        try:
            conn.executescript(
                """
                CREATE TABLE sync_state (
                    rel_path TEXT PRIMARY KEY,
                    parent_path TEXT,
                    is_dir INTEGER NOT NULL,
                    remote_etag TEXT NOT NULL,
                    remote_file_id TEXT,
                    local_mtime REAL NOT NULL DEFAULT 0,
                    local_size INTEGER NOT NULL DEFAULT 0,
                    last_synced_at REAL NOT NULL
                );
                CREATE INDEX idx_sync_state_parent ON sync_state(parent_path);
                INSERT INTO sync_state VALUES ('/', NULL, 1, 'root-e1', 'fid-root', 0, 0, 100.0);
                INSERT INTO sync_state VALUES ('/legacy.txt', '/', 0, 'file-e1', 'fid-legacy', 1700.0, 42, 100.0);
                PRAGMA user_version = 1;
                """
            )
            conn.commit()
        finally:
            conn.close()

        migrated = StateDB(v1_path)
        try:
            self.assertEqual(migrated._conn.execute("PRAGMA user_version;").fetchone()[0], 2)
            idx_names = {r[1] for r in migrated._conn.execute("PRAGMA index_list(sync_state);").fetchall()}
            self.assertIn("idx_sync_state_file_id", idx_names)
            matches = migrated.get_by_file_id("fid-legacy")
            self.assertEqual(len(matches), 1)
            self.assertEqual(matches[0].rel_path, "/legacy.txt")
            self.assertEqual(matches[0].local_size, 42)
            self.assertEqual(migrated.get_by_file_id(""), [])
        finally:
            migrated.close()

    def test_state_db_rename_subtree_validation_and_missing_source_safety(self) -> None:
        self.state.upsert("/existing.txt", is_dir=False, remote_etag="e1")
        for bad_old, bad_new in [
            ("/", "/a"),
            ("/a", "/"),
            ("/a", "/a"),
            ("/a", "/a/child"),
            ("/a/child", "/a"),
        ]:
            with self.assertRaises(ValueError):
                self.state.rename_subtree(bad_old, bad_new)

        # Missing source must return 0 and MUST NOT delete existing target
        self.assertEqual(self.state.rename_subtree("/nonexistent", "/existing.txt"), 0)
        self.assertIsNotNone(self.state.get("/existing.txt"))

    def test_remote_file_move_safety_guards_local_edit_checksum_ambiguous_id_copy_and_symlink(self) -> None:
        self.client.server_put_file("/Docs/edited_locally.txt", b"v1-original")
        self.client.server_put_file("/Docs/etag_changed_same_bytes.txt", b"identical-bytes")
        self.client.server_put_file("/Docs/etag_changed_diff_bytes.txt", b"old-bytes")
        self.client.server_put_file("/Docs/copied.txt", b"copy-source")
        self.client.server_put_file("/Docs/dest_exists.txt", b"move-src-bytes")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # 1. Locally modified file must NOT be silently moved over (preserves local edit via re-upload!)
        local_edited = self.local_dir / "Docs" / "edited_locally.txt"
        local_edited.write_bytes(b"my-unsaved-local-work")
        os.utime(local_edited, (1700500000.0, 1700500000.0))
        self.client.server_move("/Docs/edited_locally.txt", "/Docs/edited_moved.txt")

        # 2. Remote move where server regenerated ETag but checksum still matches -> 0 downloads!
        self.client.server_move("/Docs/etag_changed_same_bytes.txt", "/Docs/same_bytes_moved.txt")
        self.client.nodes["/Docs/same_bytes_moved.txt"].etag = "etag-regenerated-on-move"

        # 3. Remote move where content ALSO changed (ETag + checksum differ) -> MUST download new bytes!
        self.client.server_move("/Docs/etag_changed_diff_bytes.txt", "/Docs/diff_bytes_moved.txt")
        self.client.server_put_file("/Docs/diff_bytes_moved.txt", b"new-bytes-different-length")

        # 4. Server-side copy sharing same oc:id while original STILL exists -> must NOT move/delete original
        orig_fid = self.client.nodes["/Docs/copied.txt"].file_id
        self.client.server_put_file("/Docs/copied_clone.txt", b"copy-source")
        self.client.nodes["/Docs/copied_clone.txt"].file_id = orig_fid

        # 5. Local destination already exists as an unrelated file -> refuse os.rename overwrite!
        (self.local_dir / "Docs" / "dest_taken.txt").write_bytes(b"preexisting-local-file")
        self.client.server_move("/Docs/dest_exists.txt", "/Docs/dest_taken.txt")

        gets_before = self.client.get_requests
        self.engine.sync_from_remote()

        # Verify Case 1: local edit preserved at original path (re-uploaded) and moved version downloaded
        self.assertEqual((self.local_dir / "Docs" / "edited_locally.txt").read_bytes(), b"my-unsaved-local-work")
        self.assertEqual((self.local_dir / "Docs" / "edited_moved.txt").read_bytes(), b"v1-original")
        self.assertIn("/Docs/edited_locally.txt", self.client.nodes)

        # Verify Case 2: moved locally with checksum verification (no download!)
        self.assertFalse((self.local_dir / "Docs" / "etag_changed_same_bytes.txt").exists())
        self.assertEqual((self.local_dir / "Docs" / "same_bytes_moved.txt").read_bytes(), b"identical-bytes")
        self.assertEqual(self.engine.stats.files_moved_locally, 1)

        # Verify Case 3: new bytes downloaded
        self.assertEqual((self.local_dir / "Docs" / "diff_bytes_moved.txt").read_bytes(), b"new-bytes-different-length")
        self.assertFalse((self.local_dir / "Docs" / "etag_changed_diff_bytes.txt").exists())

        # Verify Case 4: original stayed intact
        self.assertTrue((self.local_dir / "Docs" / "copied.txt").exists())
        self.assertTrue((self.local_dir / "Docs" / "copied_clone.txt").exists())

        # Verify Case 5: preexisting local file preserved via keep_both conflict rather than overwritten!
        conflict_copies = list((self.local_dir / "Docs").glob("dest_taken (conflict *).txt"))
        self.assertEqual(len(conflict_copies), 1)
        self.assertEqual(conflict_copies[0].read_bytes(), b"preexisting-local-file")
        self.assertEqual((self.local_dir / "Docs" / "dest_taken.txt").read_bytes(), b"move-src-bytes")

        # Only cases 1, 3, 4, 5 needed GET (case 2 used checksum-verified move -> 0 GET!)
        self.assertEqual(self.client.get_requests - gets_before, 4)

    def test_remote_dir_move_with_modified_child_only_downloads_changed_file_and_handles_unicode_special_chars(
        self,
    ) -> None:
        self.client.server_put_file("/Folder #1/keep 日本語.txt", b"unchanged-large-payload")
        self.client.server_put_file("/Folder #1/change+me %20.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        gets_before = self.client.get_requests
        # Rename folder to Unicode + special chars AND modify only one file inside it
        self.client.server_move("/Folder #1", "/Archive & 日本語 #2")
        self.client.server_put_file("/Archive & 日本語 #2/change+me %20.txt", b"v2-updated")

        self.assertTrue(self.engine.sync_from_remote())
        # Must download ONLY the 1 modified file, NOT the unchanged sibling!
        self.assertEqual(self.client.get_requests - gets_before, 1)
        self.assertEqual(self.engine.stats.files_moved_locally, 1)
        self.assertFalse((self.local_dir / "Folder #1").exists())
        self.assertEqual(
            (self.local_dir / "Archive & 日本語 #2" / "keep 日本語.txt").read_bytes(),
            b"unchanged-large-payload",
        )
        self.assertEqual(
            (self.local_dir / "Archive & 日本語 #2" / "change+me %20.txt").read_bytes(),
            b"v2-updated",
        )

        # Subsequent idle check is strictly zero-churn
        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_local_move_412_destination_exists_preserves_remote_file_via_keep_both(self) -> None:
        self.client.server_put_file("/Docs/src.txt", b"local-renamed-payload")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote user concurrently creates /Archive/dest.txt before our next poll
        self.client.server_put_file("/Archive/dest.txt", b"remote-important-payload")
        (self.local_dir / "Archive").mkdir(exist_ok=True)
        os.rename(self.local_dir / "Docs" / "src.txt", self.local_dir / "Archive" / "dest.txt")

        with self.assertLogs("owncloud_sync.engine", level="WARNING"):
            self.engine.sync_local_paths([], moves=[("/Docs/src.txt", "/Archive/dest.txt")])

        # Remote file at /Archive/dest.txt MUST NOT be overwritten; local copy preserved as conflict copy!
        self.assertEqual(self.client.nodes["/Archive/dest.txt"].content, b"remote-important-payload")
        self.assertEqual((self.local_dir / "Archive" / "dest.txt").read_bytes(), b"remote-important-payload")
        conflict_files = list((self.local_dir / "Archive").glob("dest (conflict *).txt"))
        self.assertEqual(len(conflict_files), 1)
        self.assertEqual(conflict_files[0].read_bytes(), b"local-renamed-payload")
        self.assertNotIn("/Docs/src.txt", self.client.nodes)

    def test_local_move_watcher_roundtrip_ignored_and_transient_retry_requeue(self) -> None:
        self.client.server_put_file("/Docs/roundtrip.txt", b"rt-v1")
        self.client.server_put_file("/Docs/to_trash.txt", b"trash-me")
        self.client.server_put_file("/Docs/retry_move.txt", b"retry-me")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02, retry_initial_backoff_sec=0.04)
        handler = _DebounceHandler(watcher)

        # 1. Roundtrip move A -> B -> A cancels move (0 MOVEs)
        a = self.local_dir / "Docs" / "roundtrip.txt"
        b = self.local_dir / "Docs" / "roundtrip_tmp.txt"
        os.rename(a, b)
        handler.on_any_event(FileMovedEvent(str(a), str(b)))
        os.rename(b, a)
        handler.on_any_event(FileMovedEvent(str(b), str(a)))

        # 2. Move from ignored temp file to normal file -> triggers upload
        tmp_ignored = self.local_dir / "Docs" / "~$draft.tmp"
        real_doc = self.local_dir / "Docs" / "from_ignored.txt"
        tmp_ignored.write_bytes(b"created-via-temp")
        os.rename(tmp_ignored, real_doc)
        handler.on_any_event(FileMovedEvent(str(tmp_ignored), str(real_doc)))

        # 3. Move tracked file into #recycle (ignored) -> triggers remote delete
        recycle_dir = self.local_dir / "#recycle"
        recycle_dir.mkdir(exist_ok=True)
        trash_src = self.local_dir / "Docs" / "to_trash.txt"
        trash_dst = recycle_dir / "to_trash.txt"
        os.rename(trash_src, trash_dst)
        handler.on_any_event(FileMovedEvent(str(trash_src), str(trash_dst)))

        moves_before = self.client.move_requests
        watcher.flush_now()
        self.assertEqual(self.client.move_requests, moves_before)
        self.assertIn("/Docs/from_ignored.txt", self.client.nodes)
        self.assertNotIn("/Docs/to_trash.txt", self.client.nodes)
        self.assertNotIn("/#recycle/to_trash.txt", self.client.nodes)

        # 4. Transient ConnectionError during MOVE in live _debounce_loop re-queues and retries as MOVE!
        rm_src = self.local_dir / "Docs" / "retry_move.txt"
        rm_dst = self.local_dir / "Docs" / "retry_move_done.txt"
        os.rename(rm_src, rm_dst)

        real_move = self.client.move
        attempts = [0]

        def flaky_move(*args, **kwargs):
            attempts[0] += 1
            if attempts[0] == 1:
                raise requests.ConnectionError("transient drop during MOVE")
            return real_move(*args, **kwargs)

        fake_observer = MagicMock()
        fake_observer.is_alive.return_value = True
        puts_before = self.client.put_requests
        dels_before = self.client.delete_requests
        with (
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.client, "move", side_effect=flaky_move),
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
        ):
            watcher.start()
            try:
                watcher.record_fs_move(rm_src, rm_dst)
                deadline = time.monotonic() + 2.0
                while "/Docs/retry_move_done.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                watcher.stop()

        self.assertGreaterEqual(attempts[0], 2)
        self.assertIn("/Docs/retry_move_done.txt", self.client.nodes)
        self.assertNotIn("/Docs/retry_move.txt", self.client.nodes)
        self.assertEqual(self.client.put_requests, puts_before, "Retried move must still use MOVE, not PUT")
        self.assertEqual(self.client.delete_requests, dels_before)

    def test_sync_direction_guards_for_moves_download_only_and_upload_only(self) -> None:
        # 1. download_only: remote moves apply locally (0 downloads), local moves are no-ops
        dl_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.base / "dl_sync",
            state_db_path=self.base / "dl_state" / "state.db",
            sync_direction="download_only",
        )
        dl_state = StateDB(dl_cfg.state_db_path)
        dl_client = FakeOwnCloudWebDAVClient(dl_cfg)
        dl_engine = SyncEngine(dl_cfg, dl_state, dl_client)
        try:
            dl_client.server_put_file("/Docs/one.txt", b"dl-payload")
            dl_engine.sync_from_remote()
            dl_engine._suppressed_paths.clear()

            gets_before = dl_client.get_requests
            dl_client.server_move("/Docs/one.txt", "/Docs/two.txt")
            dl_engine.sync_from_remote()
            self.assertEqual(dl_client.get_requests, gets_before)
            self.assertEqual((dl_cfg.local_dir / "Docs" / "two.txt").read_bytes(), b"dl-payload")

            dl_watcher = LocalSyncWatcher(dl_engine, debounce_sec=0.01)
            os.rename(dl_cfg.local_dir / "Docs" / "two.txt", dl_cfg.local_dir / "Docs" / "local_three.txt")
            dl_watcher.record_fs_move(
                dl_cfg.local_dir / "Docs" / "two.txt",
                dl_cfg.local_dir / "Docs" / "local_three.txt",
            )
            self.assertEqual(dl_watcher.pending_event_count(), 0)
            self.assertEqual(dl_engine.sync_local_paths([], moves=[("/Docs/two.txt", "/Docs/local_three.txt")]), 0)
            self.assertEqual(dl_client.move_requests, 0)
            self.assertIn("/Docs/two.txt", dl_client.nodes)
        finally:
            dl_client.close()
            dl_state.close()

        # 2. upload_only: local move issues WebDAV MOVE without If-Match, 0 GETs, 0 Depth:1 scans
        ul_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.base / "ul_sync",
            state_db_path=self.base / "ul_state" / "state.db",
            sync_direction="upload_only",
        )
        ul_state = StateDB(ul_cfg.state_db_path)
        ul_client = FakeOwnCloudWebDAVClient(ul_cfg)
        ul_engine = SyncEngine(ul_cfg, ul_state, ul_client)
        try:
            (ul_cfg.local_dir / "Notes").mkdir(parents=True, exist_ok=True)
            f_src = ul_cfg.local_dir / "Notes" / "a.txt"
            f_src.write_bytes(b"upload-only-body")
            ul_engine.reconcile_local_untracked()

            # Even if server ETag drifted remotely, upload_only MOVE omits If-Match and succeeds
            ul_client.nodes["/Notes/a.txt"].etag = "drifted-remote-etag"
            f_dst = ul_cfg.local_dir / "Notes" / "b.txt"
            os.rename(f_src, f_dst)
            seen_if_match: list[str | None] = []
            orig_move = ul_client.move

            def spy_move(s, d, *, overwrite=False, if_match=None):
                seen_if_match.append(if_match)
                return orig_move(s, d, overwrite=overwrite, if_match=if_match)

            with patch.object(ul_client, "move", side_effect=spy_move):
                ul_engine.sync_local_paths([], moves=[("/Notes/a.txt", "/Notes/b.txt")])

            self.assertEqual(seen_if_match, [None])
            self.assertIn("/Notes/b.txt", ul_client.nodes)
            self.assertEqual(ul_client.get_requests, 0)
            self.assertEqual(ul_client.depth1_requests, 0)
        finally:
            ul_client.close()
            ul_state.close()

    def test_webdav_move_protocol_errors_weak_oc_etag_and_root_dst_guard(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            with self.assertRaises(ValueError):
                real_client.move("/src", "/")

            # 207 Multi-Status (partial move failure) must raise WebDAVProtocolError
            resp_207 = MagicMock()
            resp_207.status_code = 207
            resp_207.headers = {}
            resp_207.raise_for_status.return_value = None
            with (
                patch.object(real_client.session, "request", return_value=resp_207),
                self.assertRaises(WebDAVProtocolError),
            ):
                real_client.move("/DirA", "/DirB")

            # Weak OC-ETag header should be cleaned properly without extra propfind_depth0
            resp_204 = MagicMock()
            resp_204.status_code = 204
            resp_204.headers = {"OC-ETag": 'W/"weak-etag-99"'}
            resp_204.raise_for_status.return_value = None
            with (
                patch.object(real_client.session, "request", return_value=resp_204),
                patch.object(real_client, "propfind_depth0") as mock_d0,
            ):
                etag = real_client.move("/a.txt", "/b.txt")
            self.assertEqual(etag, "weak-etag-99")
            mock_d0.assert_not_called()
        finally:
            real_client.close()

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

    def test_packaging_runtime_imports_match_pyproject_and_requirements(self) -> None:
        stdlib = sys.stdlib_module_names
        pkg_dir = PROJECT_ROOT / "src" / "owncloud_sync"
        third_party: set[str] = set()
        for py_file in pkg_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in stdlib and top != "owncloud_sync":
                            third_party.add(top)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top != "owncloud_sync":
                        third_party.add(top)

        import_to_dist = {
            "requests": "requests",
            "watchdog": "watchdog",
            "websocket": "websocket-client",
        }
        pyproject_text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        req_text = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
        for mod in third_party:
            self.assertIn(mod, import_to_dist, f"Unexpected third-party import: {mod}")
            dist = import_to_dist[mod]
            self.assertIn(dist, pyproject_text)
            self.assertIn(dist, req_text)

    # =========================================================================
    # SECTION C: Second-Pass Audit (Fix Verification & Remaining Bug Exposure)
    # =========================================================================

    def test_bug_local_dir_move_fallback_deletes_remote_source_when_child_upload_fails(self) -> None:
        """
        BUG EXPOSURE (engine.py:1440-1496, 1652-1660): When a local directory move `/TeamA -> /TeamB`
        falls back from WebDAV MOVE (e.g. HTTP 405/501/412) to upload/delete, `sync_local_paths()`
        calls `_scan_local_subtree("/TeamB")`. Because `_scan_local_subtree()` catches and swallows
        isolatable child file errors (e.g. HTTP 413 Payload Too Large or 403) internally without
        raising, `"/TeamB"` is NOT added to `failed_paths`, and `sync_local_paths()` proceeds to
        DELETE `/TeamA` (including `/TeamA/too_big.bin`) from the remote server — permanently
        destroying the remote copy of a file that failed to upload!
        """
        self.client.server_put_file("/TeamA/keep.txt", b"small-ok")
        self.client.server_put_file("/TeamA/too_big.bin", b"important-large-payload")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()
        self.engine._suppressed_subtrees.clear()

        os.rename(self.local_dir / "TeamA", self.local_dir / "TeamB")

        orig_upload = self.client.upload_file

        def fail_large_child(rel_path: str, local_source: Path, **kwargs):
            if SyncConfig.normalize_rel_path(rel_path) == "/TeamB/too_big.bin":
                raise _http_error(413, "Payload Too Large")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            patch.object(self.client, "move", side_effect=_http_error(405, "Method Not Allowed")),
            patch.object(self.client, "upload_file", side_effect=fail_large_child),
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
        ):
            self.engine.sync_local_paths([], moves=[("/TeamA", "/TeamB")])

        # Remote /TeamA/too_big.bin MUST NOT be deleted when /TeamB/too_big.bin failed to upload!
        self.assertIn(
            "/TeamA/too_big.bin",
            self.client.nodes,
            "Fallback directory move deleted remote /TeamA even though child upload /TeamB/too_big.bin failed!",
        )

    def test_bug_inotify_recursive_simulate_crashes_on_nested_ignored_dir_with_files(self) -> None:
        """
        BUG EXPOSURE (watcher.py:202-239, watchdog/observers/inotify_c.py:276-302):
        When a normal directory `/Album` is created at runtime already containing a nested
        ignored directory with files (e.g. `cp -r` or `mkdir -p Album/@eaDir && touch
        Album/@eaDir/SYNOPHOTO_THUMB_M.jpg`), watchdog 6.x `Inotify.read_events()` adds a watch
        on `/Album` and calls `_recursive_simulate(b".../Album")`. Inside `_recursive_simulate`,
        `self._add_watch(b".../Album/@eaDir", mask)` raises `OSError(EACCES)`, which watchdog
        suppresses WITHOUT removing `@eaDir` from `os.walk`'s `dirnames`. On the next iteration,
        `self._wd_for_path[os.path.dirname(full_path)]` raises an uncaught `KeyError` that
        permanently kills the `InotifyBuffer` thread while `Observer.is_alive()` stays True!
        """
        album_dir = self.local_dir / "Album"
        nested_ea = album_dir / "@eaDir"
        nested_ea.mkdir(parents=True, exist_ok=True)
        (nested_ea / "SYNOPHOTO_THUMB_M.jpg").write_bytes(b"thumb")
        (album_dir / "photo.jpg").write_bytes(b"real-photo")

        fake_mod = types.ModuleType("watchdog.observers.inotify_c")
        fake_mod.os = os  # Mirrors `import os` in watchdog.observers.inotify_c

        class Watchdog6NestedSimulateInotify:
            """Faithful reproduction of watchdog 6.x Inotify.read_events + _recursive_simulate."""

            def __init__(self) -> None:
                self._wd_for_path: dict[bytes, int] = {}
                self._path_for_wd: dict[int, bytes] = {}
                self._event_mask = 0xFFF
                self.is_recursive = True
                self._next_wd = 1

            def _add_watch(self, path: bytes, mask: int) -> int:
                wd = self._next_wd
                self._next_wd += 1
                self._wd_for_path[path] = wd
                self._path_for_wd[wd] = path
                return wd

            def _add_dir_watch(self, path: bytes, mask: int, *, recursive: bool) -> None:
                pass

            def read_events(self, *, event_buffer_size: int = 4096) -> list[tuple[int, bytes]]:
                # Exact watchdog 6.x _recursive_simulate logic (inotify_c.py:276-302)
                def _recursive_simulate(src_path: bytes) -> list[tuple[int, bytes]]:
                    events: list[tuple[int, bytes]] = []
                    for root, dirnames, filenames in fake_mod.os.walk(src_path):
                        for dirname in dirnames:
                            with contextlib.suppress(OSError):
                                full_path = os.path.join(root, dirname)
                                wd_dir = self._add_watch(full_path, self._event_mask)
                                events.append((wd_dir, full_path))
                        for filename in filenames:
                            full_path = os.path.join(root, filename)
                            wd_parent_dir = self._wd_for_path[os.path.dirname(full_path)]
                            events.append((wd_parent_dir, full_path))
                    return events

                event_list: list[tuple[int, bytes]] = []
                src_path = os.fsencode(str(album_dir))
                try:
                    self._add_watch(src_path, self._event_mask)
                except OSError:
                    return event_list
                event_list.extend(_recursive_simulate(src_path))
                return event_list

        fake_mod.Inotify = Watchdog6NestedSimulateInotify  # type: ignore[attr-defined]
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        try:
            with patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_mod}):
                watcher._install_inotify_ignore_pruner()
                inotify = Watchdog6NestedSimulateInotify()
                simulated = inotify.read_events()
            # Must NOT crash with KeyError and must simulate photo.jpg without watching @eaDir
            simulated_paths = [p for _, p in simulated]
            self.assertIn(os.fsencode(str(album_dir / "photo.jpg")), simulated_paths)
            self.assertNotIn(os.fsencode(str(nested_ea)), inotify._wd_for_path)
        finally:
            watcher.stop()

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

    def test_local_dir_move_with_watchdog_sub_moved_events_and_chained_child_moves_zero_extra_calls(self) -> None:
        self.client.server_put_file("/TeamA/keep.txt", b"keep-data")
        self.client.server_put_file("/TeamA/Sub/a.txt", b"sub-data")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()
        self.engine._suppressed_subtrees.clear()

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.01)
        # Step 1: Rename /TeamA/Sub -> /TeamA/Sub2 (with watchdog sub-moved event)
        os.rename(self.local_dir / "TeamA" / "Sub", self.local_dir / "TeamA" / "Sub2")
        watcher.record_fs_move(self.local_dir / "TeamA" / "Sub", self.local_dir / "TeamA" / "Sub2")
        watcher.record_fs_move(
            self.local_dir / "TeamA" / "Sub" / "a.txt",
            self.local_dir / "TeamA" / "Sub2" / "a.txt",
        )
        # Step 2: Rename /TeamA -> /TeamB (with watchdog sub-moved events for all descendants)
        os.rename(self.local_dir / "TeamA", self.local_dir / "TeamB")
        watcher.record_fs_move(self.local_dir / "TeamA", self.local_dir / "TeamB")
        watcher.record_fs_move(self.local_dir / "TeamA" / "keep.txt", self.local_dir / "TeamB" / "keep.txt")
        watcher.record_fs_move(self.local_dir / "TeamA" / "Sub2", self.local_dir / "TeamB" / "Sub2")
        watcher.record_fs_move(
            self.local_dir / "TeamA" / "Sub2" / "a.txt",
            self.local_dir / "TeamB" / "Sub2" / "a.txt",
        )

        puts_before = self.client.put_requests
        dels_before = self.client.delete_requests
        moves_before = self.client.move_requests

        watcher.flush_now()

        # Exactly 2 MOVE calls (/TeamA -> /TeamB, /TeamB/Sub -> /TeamB/Sub2), 0 PUTs, 0 DELETEs!
        self.assertEqual(self.client.move_requests - moves_before, 2)
        self.assertEqual(self.client.put_requests, puts_before)
        self.assertEqual(self.client.delete_requests, dels_before)
        self.assertIn("/TeamB/keep.txt", self.client.nodes)
        self.assertIn("/TeamB/Sub2/a.txt", self.client.nodes)
        self.assertNotIn("/TeamA", self.client.nodes)
        self.assertNotIn("/TeamB/Sub", self.client.nodes)

        # Zero-churn check after flush
        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_watcher_is_alive_detects_dead_emitter_and_inotify_buffer_thread(self) -> None:
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        alive_thread = MagicMock()
        alive_thread.is_alive.return_value = True

        # 1. Observer alive, worker alive, emitter alive, InotifyBuffer dead -> is_alive MUST be False
        dead_buf = MagicMock()
        dead_buf.is_alive.return_value = False
        emitter_dead_buf = MagicMock()
        emitter_dead_buf.is_alive.return_value = True
        emitter_dead_buf._inotify = dead_buf

        obs = MagicMock()
        obs.is_alive.return_value = True
        obs._emitters = {emitter_dead_buf}

        watcher._observer = obs
        watcher._worker_thread = alive_thread
        self.assertFalse(watcher.is_alive)

        # 2. Emitter itself dead -> is_alive MUST be False
        dead_emitter = MagicMock()
        dead_emitter.is_alive.return_value = False
        dead_emitter._inotify = alive_thread
        obs._emitters = {dead_emitter}
        self.assertFalse(watcher.is_alive)

        # 3. All threads alive -> is_alive MUST be True
        healthy_emitter = MagicMock()
        healthy_emitter.is_alive.return_value = True
        healthy_emitter._inotify = alive_thread
        obs._emitters = {healthy_emitter}
        self.assertTrue(watcher.is_alive)

        watcher._observer = None
        watcher._worker_thread = None


if __name__ == "__main__":
    unittest.main()
