from __future__ import annotations

import errno
import os
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import (
    LocalSyncWatcher,
    _DebounceHandler,
    _FilteredOsProxy,
)
from test_sync_engine import FakeOwnCloudWebDAVClient


class WatcherInotifyAdversarialTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"
        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="secret",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            local_debounce_sec=0.02,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()

    def test_filtered_os_proxy_prunes_ignored_roots_and_subdirs_for_str_and_bytes(self) -> None:
        (self.local_dir / "Keep" / "Sub").mkdir(parents=True)
        (self.local_dir / "Keep" / "Sub" / "file.txt").write_bytes(b"ok")
        (self.local_dir / "Keep" / "@eaDir" / "Deep").mkdir(parents=True)
        (self.local_dir / "Keep" / "@eaDir" / "Deep" / "thumb.jpg").write_bytes(b"no")
        (self.local_dir / "#recycle" / "Trash").mkdir(parents=True)

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        fake_mod = types.ModuleType("watchdog.observers.inotify_c")
        try:
            with patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_mod}):
                watcher._install_inotify_ignore_pruner()

            proxy = _FilteredOsProxy(os)
            self.assertIs(proxy.path, os.path)

            # Ignored root yields nothing (both str and bytes)
            self.assertEqual(list(proxy.walk(str(self.local_dir / "#recycle"))), [])
            self.assertEqual(list(proxy.walk(os.fsencode(str(self.local_dir / "#recycle")))), [])

            # Non-ignored root prunes @eaDir and #recycle in-place before descending
            walked_str = [root for root, _dirs, _files in proxy.walk(str(self.local_dir))]
            self.assertFalse(any("@eaDir" in r or "#recycle" in r for r in walked_str))
            self.assertTrue(any(r.endswith("Sub") for r in walked_str))

            walked_bytes = [root for root, _dirs, _files in proxy.walk(os.fsencode(str(self.local_dir)))]
            self.assertFalse(any(b"@eaDir" in r or b"#recycle" in r for r in walked_bytes))
            self.assertTrue(any(r.endswith(b"Sub") for r in walked_bytes))
        finally:
            watcher.stop()

    def test_watchdog6_emfile_stops_walk_while_eperm_continues_and_install_is_idempotent(self) -> None:
        (self.local_dir / "A_Eperm").mkdir()
        (self.local_dir / "B_Good").mkdir()
        (self.local_dir / "C_Emfile").mkdir()
        (self.local_dir / "D_AfterLimit").mkdir()

        watched: list[str] = []

        class DummyInotify:
            def _add_watch(self, path: bytes, mask: int) -> int:
                decoded = os.fsdecode(path)
                if decoded.endswith("A_Eperm"):
                    raise OSError(errno.EPERM, "Operation not permitted")
                if decoded.endswith("C_Emfile"):
                    raise OSError(errno.EMFILE, "Too many open files")
                watched.append(decoded)
                return len(watched)

            def _add_dir_watch(self, path: bytes, mask: int, *, recursive: bool) -> None:
                pass

            @staticmethod
            def _parse_event_buffer(buf: bytes):
                # Multiple IN_Q_OVERFLOW entries in one buffer should warn only once
                yield (-1, 0x00004000, 0, b"")
                yield (1, 0x00000008, 0, b"a.txt")
                yield (-1, 0x00004000, 0, b"")

        fake_mod = types.ModuleType("watchdog.observers.inotify_c")
        fake_mod.Inotify = DummyInotify  # type: ignore[attr-defined]
        fake_mod.os = os  # type: ignore[attr-defined]

        orig_walk = os.walk

        def _sorted_walk(top, *args, **kwargs):
            for root, dirnames, filenames in orig_walk(top, *args, **kwargs):
                dirnames.sort()
                yield root, dirnames, filenames

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        try:
            with (
                patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_mod}),
                patch("owncloud_sync.watcher._LAST_INOTIFY_LIMIT_WARN", float("-inf")),
                patch("owncloud_sync.watcher.os.walk", side_effect=_sorted_walk),
                self.assertLogs("owncloud_sync.watcher", level="WARNING") as cm,
            ):
                watcher._install_inotify_ignore_pruner()
                first_proxy = fake_mod.os
                first_add_watch = DummyInotify._add_watch
                # Second install must be idempotent (no double wrapping)
                watcher._install_inotify_ignore_pruner()
                self.assertIs(fake_mod.os, first_proxy)
                self.assertIs(DummyInotify._add_watch, first_add_watch)

                dummy = DummyInotify()
                dummy._add_dir_watch(os.fsencode(str(self.local_dir)), 0xFFF, recursive=True)
                parsed = list(DummyInotify._parse_event_buffer(b"buf"))
                self.assertEqual(len(parsed), 3)
                self.assertEqual(parsed[1][3], b"a.txt")

            self.assertTrue(any(p.endswith("B_Good") for p in watched))
            self.assertFalse(any(p.endswith("D_AfterLimit") for p in watched))
            overflow_warns = [m for m in cm.output if "IN_Q_OVERFLOW" in m]
            limit_warns = [m for m in cm.output if "fs.inotify.max_user_watches" in m]
            self.assertEqual(len(overflow_warns), 1)
            self.assertEqual(len(limit_warns), 1)
        finally:
            watcher.stop()

    def test_watchdog7_add_all_callbacks_ignored_root_and_non_dir_and_emfile(self) -> None:
        (self.local_dir / "@eaDir" / "child").mkdir(parents=True)
        (self.local_dir / "file.txt").write_bytes(b"hello")
        (self.local_dir / "Dir1").mkdir()
        (self.local_dir / "Dir2_Emfile").mkdir()
        (self.local_dir / "Dir3_SkippedAfterLimit").mkdir()

        callbacks: list[str] = []

        class DummyInotifyFD:
            def add_callback(self, path: bytes, mask: int, callback: object, id_: object) -> int:
                decoded = os.fsdecode(path)
                if decoded.endswith("Dir2_Emfile"):
                    raise OSError(errno.EMFILE, "Too many open files")
                callbacks.append(decoded)
                return len(callbacks)

        fake_inotify_c = types.ModuleType("watchdog.observers.inotify_c")
        fake_inotify_c.InotifyFD = DummyInotifyFD  # type: ignore[attr-defined]

        fake_inotify = types.ModuleType("watchdog.observers.inotify")
        fake_inotify.os = os  # type: ignore[attr-defined]

        class DummyWatchGroup:
            def __init__(self, fd: DummyInotifyFD) -> None:
                self._inotify_fd = fd
                self.is_recursive = True
                self.follow_symlink = False

            def _add_callback(self, path: bytes) -> None:
                self._inotify_fd.add_callback(path, 0xFFF, self, id(self))

            def _add_all_callbacks(self, path: bytes) -> None:
                pass

        fake_inotify.InotifyWatchGroup = DummyWatchGroup  # type: ignore[attr-defined]

        orig_walk = os.walk

        def _sorted_walk(top, *args, **kwargs):
            for root, dirnames, filenames in orig_walk(top, *args, **kwargs):
                dirnames.sort()
                yield root, dirnames, filenames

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
                patch("owncloud_sync.watcher.os.walk", side_effect=_sorted_walk),
                self.assertLogs("owncloud_sync.watcher", level="WARNING") as cm,
            ):
                watcher._install_inotify_ignore_pruner()
                group = DummyWatchGroup(DummyInotifyFD())

                # Ignored root returns immediately without calling add_callback
                group._add_all_callbacks(os.fsencode(str(self.local_dir / "@eaDir")))
                self.assertEqual(callbacks, [])

                # Non-directory file calls _add_callback once
                group._add_all_callbacks(os.fsencode(str(self.local_dir / "file.txt")))
                self.assertEqual(len(callbacks), 1)
                self.assertTrue(callbacks[0].endswith("file.txt"))

                # Recursive dir stops on EMFILE
                callbacks.clear()
                group._add_all_callbacks(os.fsencode(str(self.local_dir)))
                self.assertTrue(any(p.endswith("Dir1") for p in callbacks))
                self.assertFalse(any(p.endswith("Dir3_SkippedAfterLimit") for p in callbacks))

            self.assertEqual(len([m for m in cm.output if "fs.inotify.max_user_watches" in m]), 1)
        finally:
            watcher.stop()

    def test_debounce_handler_ignores_opened_closed_no_write_and_respects_download_only_on_events_lost(
        self,
    ) -> None:
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        handler = _DebounceHandler(watcher)
        handler.on_any_event(types.SimpleNamespace(event_type="opened", src_path=str(self.local_dir / "a.txt")))  # type: ignore[arg-type]
        handler.on_any_event(types.SimpleNamespace(event_type="closed_no_write", src_path=str(self.local_dir / "a.txt")))  # type: ignore[arg-type]
        self.assertFalse(watcher.has_pending_events())

        dl_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            sync_direction="download_only",
        )
        dl_engine = SyncEngine(dl_cfg, self.state, self.client)
        dl_watcher = LocalSyncWatcher(dl_engine, debounce_sec=0.02)
        dl_handler = _DebounceHandler(dl_watcher)
        dl_handler.on_any_event(types.SimpleNamespace(event_type="events_lost", src_path=str(self.local_dir)))  # type: ignore[arg-type]
        self.assertFalse(dl_watcher.has_pending_events())

    def test_is_alive_checks_all_emitter_and_inotify_fd_layers(self) -> None:
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.02)
        watcher._worker_thread = MagicMock()
        watcher._worker_thread.is_alive.return_value = True

        obs = MagicMock()
        obs.is_alive.return_value = True
        emitter = MagicMock()
        emitter.is_alive.return_value = True
        inotify_buf = MagicMock()
        inotify_buf.is_alive.return_value = True
        buf_fd = MagicMock()
        buf_fd.is_alive.return_value = True
        emitter_fd = MagicMock()
        emitter_fd.is_alive.return_value = True

        inotify_buf._inotify_fd = buf_fd
        emitter._inotify = inotify_buf
        emitter._inotify_fd = emitter_fd
        obs._emitters = {emitter}
        watcher._observer = obs

        self.assertTrue(watcher.is_alive)

        emitter_fd.is_alive.return_value = False
        self.assertFalse(watcher.is_alive)
        emitter_fd.is_alive.return_value = True

        inotify_buf.is_alive.return_value = False
        self.assertFalse(watcher.is_alive)
        inotify_buf.is_alive.return_value = True

        emitter.is_alive.return_value = False
        self.assertFalse(watcher.is_alive)
        emitter.is_alive.return_value = True

        watcher._stop_event.set()
        self.assertFalse(watcher.is_alive)


if __name__ == "__main__":
    unittest.main()
