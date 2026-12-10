from __future__ import annotations

import contextlib
import errno
import os
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import owncloud_sync.watcher as watcher_mod
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.watcher import (
    _ACTIVE_ENGINE_REF,
    _ACTIVE_WATCHERS,
    WATCHED_EVENT_TYPES,
    LocalSyncWatcher,
    _DebounceHandler,
    _FilteredOsProxy,
)
from tests._fixtures import DaemonResilienceTestCase, SeededEngineTestCase, SyncEngineTestCase

_INITIAL_LAST_INOTIFY_LIMIT_WARN = watcher_mod._LAST_INOTIFY_LIMIT_WARN


class InotifyAndFilteringEngineTest(SyncEngineTestCase):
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


class InotifyAndFilteringSeededTest(SeededEngineTestCase):
    def test_watcher_schedules_with_watched_event_types_excluding_open_and_close_nowrite(self) -> None:
        """
        Verify WATCHED_EVENT_TYPES excludes FileOpenedEvent and FileClosedNoWriteEvent,
        and LocalSyncWatcher.start() passes event_filter=WATCHED_EVENT_TYPES to Observer.schedule().
        """
        self.assertIsNotNone(WATCHED_EVENT_TYPES)
        assert WATCHED_EVENT_TYPES is not None
        event_names = {cls.__name__ for cls in WATCHED_EVENT_TYPES}
        self.assertNotIn("FileOpenedEvent", event_names)
        self.assertNotIn("FileClosedNoWriteEvent", event_names)
        self.assertIn("FileCreatedEvent", event_names)
        self.assertIn("FileModifiedEvent", event_names)
        self.assertIn("FileClosedEvent", event_names)

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)
        fake_observer = MagicMock()
        with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
            watcher.start()
            try:
                fake_observer.schedule.assert_called_once()
                _, kwargs = fake_observer.schedule.call_args
                self.assertEqual(kwargs.get("event_filter"), WATCHED_EVENT_TYPES)
                self.assertTrue(kwargs.get("recursive"))
            finally:
                watcher.stop()

    def test_install_inotify_ignore_pruner_skips_synology_eadir_recycle_and_ocis_space_dirs(self) -> None:
        """
        Verify LocalSyncWatcher._install_inotify_ignore_pruner() patches Inotify._add_dir_watch
        so recursive os.walk prunes @eaDir, #recycle, @tmp, and .space directories instead of
        registering kernel inotify watches on them or their subdirectories.
        """
        # Create valid directories and ignored Synology/oCIS directories
        (self.local_dir / "Engineering" / "Backend").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "@eaDir" / "SYNO@thumb" / "nested").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "#recycle" / "trashed_dir").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "@tmp" / "scratch").mkdir(parents=True, exist_ok=True)
        (self.local_dir / ".space" / "meta").mkdir(parents=True, exist_ok=True)

        watched_paths: list[str] = []

        class DummyInotify:
            def _add_watch(self, path: bytes, mask: int) -> int:
                watched_paths.append(os.fsdecode(path))
                return len(watched_paths)

            def _add_dir_watch(self, path: bytes, mask: int, *, recursive: bool) -> None:
                pass

        fake_inotify_c = types.ModuleType("watchdog.observers.inotify_c")
        fake_inotify_c.Inotify = DummyInotify  # type: ignore[attr-defined]

        watcher = LocalSyncWatcher(self.engine)
        try:
            with patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_inotify_c}):
                watcher._install_inotify_ignore_pruner()
                dummy = DummyInotify()
                dummy._add_dir_watch(os.fsencode(str(self.local_dir)), 0xFFF, recursive=True)
        finally:
            watcher.stop()

        watched_rels = {
            self.engine.rel_path_for(Path(p))
            for p in watched_paths
        }
        self.assertIn("/", watched_rels)
        self.assertIn("/Engineering", watched_rels)
        self.assertIn("/Engineering/Backend", watched_rels)
        # Verify none of the ignored directories or their nested subdirectories were watched
        for rel in watched_rels:
            assert rel is not None
            self.assertFalse(rel.startswith("/@eaDir"), f"Should not watch @eaDir path: {rel}")
            self.assertFalse(rel.startswith("/#recycle"), f"Should not watch #recycle path: {rel}")
            self.assertFalse(rel.startswith("/@tmp"), f"Should not watch @tmp path: {rel}")
            self.assertFalse(rel.startswith("/.space"), f"Should not watch .space path: {rel}")


class InotifyAndFilteringDaemonResilienceTest(DaemonResilienceTestCase):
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


if __name__ == "__main__":
    unittest.main()
