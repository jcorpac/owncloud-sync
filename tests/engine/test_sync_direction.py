from __future__ import annotations

import json
import logging
import os
import shutil
import sqlite3
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

try:
    from watchdog.events import FileCreatedEvent, FileDeletedEvent, FileModifiedEvent
except ImportError:  # pragma: no cover
    FileCreatedEvent = None  # type: ignore[assignment,misc]
    FileDeletedEvent = None  # type: ignore[assignment,misc]
    FileModifiedEvent = None  # type: ignore[assignment,misc]

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher, _DebounceHandler
from owncloud_sync.webdav import ServerCapabilities
from tests._fakes import FakeOwnCloudWebDAVClient
from tests._fixtures import SeededEngineTestCase, TempDirTestCase
from tests._helpers import urlopen_local


class SyncDirectionSeededTest(SeededEngineTestCase):
    def test_sync_direction_download_only_behavior(self) -> None:
        """
        Verify download_only mode pulls remote creations/updates/deletions, never pushes
        local changes or conflict copies to remote, preserves locally modified files on
        remote deletion, disables local watcher in SyncDaemon, and reports sync_direction in /stats.
        """
        local_dir = Path(self.tmp_dir.name) / "dl_only_sync"
        state_path = Path(self.tmp_dir.name) / "dl_only_state" / "state.db"
        cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=local_dir,
            state_db_path=state_path,
            sync_direction="download_only",
            conflict_policy="keep_both",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        state = StateDB(state_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/Docs/readme.txt", b"remote-v1", mtime=1700000100.0)
        client.server_put_file("/Docs/delete_me.txt", b"bye", mtime=1700000100.0)
        client.server_put_file("/OldDir/item.txt", b"old-item", mtime=1700000100.0)
        engine = SyncEngine(cfg, state, client)

        try:
            self.assertTrue(engine.sync_from_remote())
            self.assertEqual((local_dir / "Docs" / "readme.txt").read_bytes(), b"remote-v1")
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.mkcol_requests, 0)
            self.assertEqual(client.delete_requests, 0)

            # Local-only additions, edits, and deletions must NOT push to remote
            (local_dir / "Docs" / "local_only.txt").write_bytes(b"stay-local")
            (local_dir / "Docs" / "delete_me.txt").unlink()
            watcher = LocalSyncWatcher(engine, debounce_sec=0.05)
            watcher.record_fs_path(local_dir / "Docs" / "local_only.txt")
            watcher.record_overflow()
            self.assertEqual(watcher.flush_now(), 0)
            self.assertEqual(engine.reconcile_local_untracked(), 0)
            self.assertEqual(engine.sync_local_paths(["/Docs/local_only.txt", "/Docs/delete_me.txt"]), 0)
            self.assertNotIn("/Docs/local_only.txt", client.nodes)
            self.assertIn("/Docs/delete_me.txt", client.nodes)

            # Conflict on keep_both: remote overwrites original path and conflict copy stays local-only
            (local_dir / "Docs" / "readme.txt").write_bytes(b"local-conflict-edit")
            client.server_put_file("/Docs/readme.txt", b"remote-v2", mtime=1700000200.0)
            self.assertTrue(engine.sync_from_remote())
            self.assertEqual((local_dir / "Docs" / "readme.txt").read_bytes(), b"remote-v2")
            conflict_copies = list((local_dir / "Docs").glob("readme (conflict *).txt"))
            self.assertEqual(len(conflict_copies), 1)
            self.assertEqual(client.put_requests, 0)

            # Remote deletion of modified local file/dir preserves modified/untracked files without re-uploading
            (local_dir / "Docs" / "readme.txt").write_bytes(b"keep-after-remote-delete")
            (local_dir / "OldDir" / "untracked.txt").write_bytes(b"keep-untracked")
            client.server_delete("/Docs/readme.txt")
            client.server_delete("/OldDir")
            self.assertTrue(engine.sync_from_remote())
            self.assertTrue((local_dir / "Docs" / "readme.txt").exists())
            self.assertTrue((local_dir / "OldDir" / "untracked.txt").exists())
            self.assertNotIn("/Docs/readme.txt", client.nodes)
            self.assertNotIn("/OldDir/untracked.txt", client.nodes)
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.mkcol_requests, 0)
            self.assertEqual(client.delete_requests, 0)
        finally:
            state.close()

        # SyncDaemon check for download_only
        daemon_state_path = Path(self.tmp_dir.name) / "dl_daemon_state" / "state.db"
        daemon_cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=Path(self.tmp_dir.name) / "dl_daemon_sync",
            state_db_path=daemon_state_path,
            sync_direction="download_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        daemon_cfg.local_dir.mkdir(parents=True, exist_ok=True)
        (daemon_cfg.local_dir / "should_not_upload.txt").write_bytes(b"local-only")
        daemon = SyncDaemon(daemon_cfg)
        fake_client = FakeOwnCloudWebDAVClient(daemon_cfg)
        fake_client.server_put_file("/remote.txt", b"from-remote")
        daemon.client = fake_client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, fake_client)
        daemon.watcher = LocalSyncWatcher(daemon.engine, debounce_sec=0.05)

        fake_caps = ServerCapabilities(server_product="ownCloud Infinite Scale", version_string="5.0")
        stats_payload: dict[str, object] = {}

        def poll_and_stop() -> None:
            deadline = time.monotonic() + 3.0
            while daemon._http_server is None or daemon._http_server._server is None:
                if time.monotonic() > deadline:
                    return
                time.sleep(0.01)
            port = daemon._http_server._server.server_address[1]
            while time.monotonic() < deadline:
                if daemon.engine.stats.root_etag_checks >= 2:
                    with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=2) as resp:
                        stats_payload.update(json.loads(resp.read().decode("utf-8")))
                    daemon.stop()
                    return
                time.sleep(0.02)
            daemon.stop()

        import threading as _threading
        t = _threading.Thread(target=poll_and_stop, daemon=True)
        t.start()
        with (
            patch.object(fake_client, "discover_endpoints", return_value=fake_caps),
            patch.object(daemon.watcher, "start") as mock_watcher_start,
            patch("owncloud_sync.main.ServerPushListener") as mock_push_cls,
        ):
            daemon.run()
        t.join(timeout=3)
        self.assertEqual(mock_watcher_start.call_count, 0)
        self.assertEqual(mock_push_cls.call_count, 1)
        self.assertEqual(stats_payload.get("sync_direction"), "download_only")
        self.assertTrue((daemon_cfg.local_dir / "remote.txt").exists())
        self.assertNotIn("/should_not_upload.txt", fake_client.nodes)

    def test_sync_direction_upload_only_behavior(self) -> None:
        """
        Verify upload_only mode pushes local creations/edits/deletions to remote,
        never downloads remote files or applies remote deletions locally (0 GET / Depth:1 requests),
        disables ServerPushListener in SyncDaemon, and reports sync_direction in /stats.
        """
        local_dir = Path(self.tmp_dir.name) / "ul_only_sync"
        local_dir.mkdir(parents=True, exist_ok=True)
        state_path = Path(self.tmp_dir.name) / "ul_only_state" / "state.db"
        cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=local_dir,
            state_db_path=state_path,
            sync_direction="upload_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        state = StateDB(state_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/RemoteOnly/secret.txt", b"remote-only", mtime=1700000100.0)
        engine = SyncEngine(cfg, state, client)

        try:
            # Local file created before startup
            (local_dir / "NasDocs").mkdir(parents=True, exist_ok=True)
            (local_dir / "NasDocs" / "report.txt").write_bytes(b"v1-nas")

            # sync_from_remote returns False without downloading remote files or scanning subdirs
            self.assertFalse(engine.sync_from_remote())
            self.assertEqual(client.get_requests, 0)
            self.assertEqual(client.depth1_requests, 0)
            self.assertFalse((local_dir / "RemoteOnly" / "secret.txt").exists())

            # reconcile_local_untracked pushes local file to remote
            actions = engine.reconcile_local_untracked()
            self.assertGreaterEqual(actions, 1)
            self.assertEqual(client.nodes["/NasDocs/report.txt"].content, b"v1-nas")
            self.assertEqual(client.get_requests, 0)

            # Edit locally -> sync_local_paths uploads update
            (local_dir / "NasDocs" / "report.txt").write_bytes(b"v2-nas-updated")
            pushed = engine.sync_local_paths(["/NasDocs/report.txt"])
            self.assertEqual(pushed, 1)
            self.assertEqual(client.nodes["/NasDocs/report.txt"].content, b"v2-nas-updated")

            # Remote deletion of /NasDocs/report.txt must NOT delete local file in upload_only mode
            client.server_delete("/NasDocs/report.txt")
            self.assertFalse(engine.sync_from_remote())
            self.assertTrue((local_dir / "NasDocs" / "report.txt").exists())
            self.assertEqual(client.get_requests, 0)
            self.assertEqual(client.depth1_requests, 0)
        finally:
            state.close()

        # SyncDaemon check for upload_only
        daemon_state_path = Path(self.tmp_dir.name) / "ul_daemon_state" / "state.db"
        daemon_cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=Path(self.tmp_dir.name) / "ul_daemon_sync",
            state_db_path=daemon_state_path,
            sync_direction="upload_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        daemon_cfg.local_dir.mkdir(parents=True, exist_ok=True)
        (daemon_cfg.local_dir / "nas_created.txt").write_bytes(b"hello-remote")
        daemon = SyncDaemon(daemon_cfg)
        fake_client = FakeOwnCloudWebDAVClient(daemon_cfg)
        fake_client.server_put_file("/other_remote.txt", b"should-not-download")
        daemon.client = fake_client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, fake_client)
        daemon.watcher = LocalSyncWatcher(daemon.engine, debounce_sec=0.05)

        fake_caps = ServerCapabilities(server_product="ownCloud Infinite Scale", version_string="5.0")
        stats_payload: dict[str, object] = {}

        import threading as _threading
        def poll_and_stop() -> None:
            deadline = time.monotonic() + 3.0
            while daemon._http_server is None or daemon._http_server._server is None:
                if time.monotonic() > deadline:
                    return
                time.sleep(0.01)
            port = daemon._http_server._server.server_address[1]
            while time.monotonic() < deadline:
                if daemon.engine.stats.root_etag_checks >= 2:
                    with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=2) as resp:
                        stats_payload.update(json.loads(resp.read().decode("utf-8")))
                    daemon.stop()
                    return
                time.sleep(0.02)
            daemon.stop()

        t = _threading.Thread(target=poll_and_stop, daemon=True)
        t.start()
        with (
            patch.object(fake_client, "discover_endpoints", return_value=fake_caps),
            patch.object(daemon.watcher, "start") as mock_watcher_start,
            patch("owncloud_sync.main.ServerPushListener") as mock_push_cls,
        ):
            daemon.run()
        t.join(timeout=3)
        self.assertEqual(mock_watcher_start.call_count, 1)
        self.assertEqual(mock_push_cls.call_count, 0)
        self.assertEqual(stats_payload.get("sync_direction"), "upload_only")
        self.assertIn("/nas_created.txt", fake_client.nodes)
        self.assertFalse((daemon_cfg.local_dir / "other_remote.txt").exists())
        self.assertEqual(fake_client.get_requests, 0)


class SyncDirectionTempDirTest(TempDirTestCase):
    def test_download_only_zero_churn_after_all_conflict_policies_and_remote_deletes(self) -> None:
        for policy in ("keep_both", "local_wins", "remote_wins"):
            with self.subTest(conflict_policy=policy):
                cfg = self._make_config(
                    sync_direction="download_only",
                    conflict_policy=policy,
                    subdir=f"dl_conflict_{policy}",
                )
                state = StateDB(cfg.state_db_path)
                client = FakeOwnCloudWebDAVClient(cfg)
                client.server_put_file("/Docs/spec.txt", b"remote-v1", mtime=1700000100.0)
                client.server_put_file("/Docs/sibling.txt", b"sibling-v1", mtime=1700000100.0)
                engine = SyncEngine(cfg, state, client)

                try:
                    self.assertTrue(engine.sync_from_remote())

                    # Simultaneous local + remote edit on /Docs/spec.txt
                    spec_local = cfg.local_dir / "Docs" / "spec.txt"
                    spec_local.write_bytes(b"local-conflict-edit")
                    client.server_put_file("/Docs/spec.txt", b"remote-v2", mtime=1700000200.0)

                    self.assertTrue(engine.sync_from_remote())
                    self.assertEqual(engine.stats.conflicts_resolved, 1)
                    self.assertEqual(client.put_requests, 0)
                    self.assertEqual(client.mkcol_requests, 0)
                    self.assertEqual(client.delete_requests, 0)

                    if policy == "keep_both":
                        self.assertEqual(spec_local.read_bytes(), b"remote-v2")
                        copies = list((cfg.local_dir / "Docs").glob("spec (conflict *).txt"))
                        self.assertEqual(len(copies), 1)
                        self.assertEqual(copies[0].read_bytes(), b"local-conflict-edit")
                    elif policy == "local_wins":
                        self.assertEqual(spec_local.read_bytes(), b"local-conflict-edit")
                        # Remote must still have remote-v2 (never uploaded in download_only)
                        self.assertEqual(client.nodes["/Docs/spec.txt"].content, b"remote-v2")
                    elif policy == "remote_wins":
                        self.assertEqual(spec_local.read_bytes(), b"remote-v2")
                        self.assertEqual(list((cfg.local_dir / "Docs").glob("*conflict*")), [])

                    # Zero-churn invariant: immediate next check must do 1 Depth:0 and 0 Depth:1 scans
                    before_d0 = client.depth0_requests
                    before_d1 = client.depth1_requests
                    self.assertFalse(engine.sync_from_remote())
                    self.assertEqual(client.depth0_requests, before_d0 + 1)
                    self.assertEqual(client.depth1_requests, before_d1)

                    # Even if force_full_tree=True runs, local_wins must NOT re-trigger conflict
                    if policy == "local_wins":
                        before_conflicts = engine.stats.conflicts_resolved
                        self.assertTrue(engine.sync_from_remote(force_full_tree=True))
                        self.assertEqual(engine.stats.conflicts_resolved, before_conflicts)
                        self.assertEqual(spec_local.read_bytes(), b"local-conflict-edit")
                        self.assertEqual(client.put_requests, 0)
                finally:
                    state.close()

        # Also check zero-churn + local preservation on remote deletions in download_only
        cfg_del = self._make_config(sync_direction="download_only", subdir="dl_del_zero_churn")
        state_del = StateDB(cfg_del.state_db_path)
        client_del = FakeOwnCloudWebDAVClient(cfg_del)
        client_del.server_put_file("/Keep/mod.txt", b"orig", mtime=1700000100.0)
        client_del.server_put_file("/Keep/unchanged.txt", b"same", mtime=1700000100.0)
        client_del.server_put_file("/DirDel/tracked.txt", b"tracked", mtime=1700000100.0)
        engine_del = SyncEngine(cfg_del, state_del, client_del)
        try:
            engine_del.sync_from_remote()

            # Modify /Keep/mod.txt locally while /Keep/unchanged.txt stays untouched;
            # Remote modifies /Keep/unchanged.txt -> triggers scan of /Keep -> /Keep/mod.txt must NOT upload
            (cfg_del.local_dir / "Keep" / "mod.txt").write_bytes(b"local-only-edit")
            client_del.server_put_file("/Keep/unchanged.txt", b"remote-updated", mtime=1700000200.0)
            engine_del.sync_from_remote()
            self.assertEqual((cfg_del.local_dir / "Keep" / "mod.txt").read_bytes(), b"local-only-edit")
            self.assertEqual((cfg_del.local_dir / "Keep" / "unchanged.txt").read_bytes(), b"remote-updated")
            self.assertEqual(client_del.put_requests, 0)

            # Remote deletes /Keep/mod.txt and /DirDel (which has an untracked local file)
            (cfg_del.local_dir / "DirDel" / "local_untracked.txt").write_bytes(b"preserve-me")
            client_del.server_delete("/Keep/mod.txt")
            client_del.server_delete("/DirDel")
            self.assertTrue(engine_del.sync_from_remote())

            self.assertTrue((cfg_del.local_dir / "Keep" / "mod.txt").exists())
            self.assertFalse((cfg_del.local_dir / "DirDel" / "tracked.txt").exists())
            self.assertTrue((cfg_del.local_dir / "DirDel" / "local_untracked.txt").exists())
            self.assertEqual(client_del.put_requests, 0)
            self.assertEqual(client_del.mkcol_requests, 0)
            self.assertEqual(client_del.delete_requests, 0)

            # Zero-churn check after remote deletion with preserved local files
            before_d0 = client_del.depth0_requests
            before_d1 = client_del.depth1_requests
            self.assertFalse(engine_del.sync_from_remote())
            self.assertEqual(client_del.depth0_requests, before_d0 + 1)
            self.assertEqual(client_del.depth1_requests, before_d1)
        finally:
            state_del.close()

    def test_download_only_reconnect_checksum_linking_and_type_replacement(self) -> None:
        cfg = self._make_config(sync_direction="download_only", subdir="dl_reconnect")
        state = StateDB(cfg.state_db_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/Docs/linked.txt", b"identical-payload", mtime=1700000100.0)
        client.server_put_file("/Docs/replace_me.txt", b"file-content", mtime=1700000100.0)
        engine = SyncEngine(cfg, state, client)
        try:
            # Pre-populate identical file with drifted mtime + a local-only file
            linked_local = cfg.local_dir / "Docs" / "linked.txt"
            linked_local.parent.mkdir(parents=True, exist_ok=True)
            linked_local.write_bytes(b"identical-payload")
            os.utime(linked_local, (1700005000.0, 1700005000.0))

            local_only = cfg.local_dir / "LocalExtras" / "extra.txt"
            local_only.parent.mkdir(parents=True, exist_ok=True)
            local_only.write_bytes(b"stay-local")

            self.assertTrue(engine.sync_from_remote())
            self.assertEqual(engine.stats.files_linked_existing, 1)
            self.assertEqual(engine.stats.files_downloaded, 1)  # only replace_me.txt
            self.assertEqual(client.put_requests, 0)
            self.assertNotIn("/LocalExtras/extra.txt", client.nodes)

            # Replace remote file with directory, and back to file, in download_only
            client.server_delete("/Docs/replace_me.txt")
            client.server_put_file("/Docs/replace_me.txt/inner.txt", b"nested-in-dir")
            self.assertTrue(engine.sync_from_remote())
            self.assertTrue((cfg.local_dir / "Docs" / "replace_me.txt").is_dir())
            self.assertEqual(
                (cfg.local_dir / "Docs" / "replace_me.txt" / "inner.txt").read_bytes(),
                b"nested-in-dir",
            )

            client.server_delete("/Docs/replace_me.txt")
            client.server_put_file("/Docs/replace_me.txt", b"back-to-file")
            self.assertTrue(engine.sync_from_remote())
            self.assertTrue((cfg.local_dir / "Docs" / "replace_me.txt").is_file())
            self.assertEqual((cfg.local_dir / "Docs" / "replace_me.txt").read_bytes(), b"back-to-file")
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.delete_requests, 0)

            before_d1 = client.depth1_requests
            self.assertFalse(engine.sync_from_remote())
            self.assertEqual(client.depth1_requests, before_d1)
        finally:
            state.close()

    def test_download_only_watcher_defense_in_depth_and_webhook_auth(self) -> None:
        cfg = self._make_config(
            sync_direction="download_only",
            webhook_secret="dl_hook_secret_123",
            subdir="dl_watcher_webhook",
        )
        state = StateDB(cfg.state_db_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/remote.txt", b"v1")
        engine = SyncEngine(cfg, state, client)
        watcher = LocalSyncWatcher(engine, debounce_sec=0.05)

        try:
            engine.sync_from_remote()
            handler = _DebounceHandler(watcher)
            local_new = cfg.local_dir / "created_locally.txt"
            local_new.write_bytes(b"should-never-upload")

            fake_observer = MagicMock()
            with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
                watcher.start()
                try:
                    if FileCreatedEvent is not None:
                        handler.on_any_event(FileCreatedEvent(str(local_new)))
                        handler.on_any_event(FileModifiedEvent(str(local_new)))
                        handler.on_any_event(FileDeletedEvent(str(cfg.local_dir / "remote.txt")))
                    watcher.record_fs_path(local_new)
                    logging.getLogger("watchdog.observers").warning(
                        "Inotify queue overflowed; filesystem events were lost."
                    )
                    time.sleep(0.15)
                    self.assertEqual(watcher.flush_now(), 0)
                finally:
                    watcher.stop()

            self.assertEqual(watcher._pending, {})
            self.assertIsNone(watcher._overflow_last_seen)
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.delete_requests, 0)
            self.assertEqual(engine.stats.inotify_overflow_recoveries, 0)

            # WebhookAndHealthServer checks
            triggers: list[str] = []
            server = WebhookAndHealthServer(cfg, engine, on_trigger=triggers.append)
            server.start()
            try:
                assert server._server is not None
                base_url = f"http://127.0.0.1:{server._server.server_port}"

                with urlopen_local(f"{base_url}/stats", timeout=5) as resp:
                    raw = resp.read().decode("utf-8")
                    self.assertNotIn("super_secret_pw_123", raw)
                    self.assertNotIn("dl_hook_secret_123", raw)
                    stats_data = json.loads(raw)
                    self.assertEqual(stats_data["sync_direction"], "download_only")

                with self.assertRaises(urllib.error.HTTPError) as unauth_err:
                    urlopen_local(
                        urllib.request.Request(f"{base_url}/notify", method="POST"),
                        timeout=5,
                    )
                self.assertEqual(unauth_err.exception.code, 401)

                req_ok = urllib.request.Request(
                    f"{base_url}/notify",
                    method="POST",
                    headers={"Authorization": "Bearer dl_hook_secret_123"},
                )
                with urlopen_local(req_ok, timeout=5) as resp:
                    self.assertEqual(resp.status, 202)
                self.assertEqual(triggers, ["webhook"])
            finally:
                server.stop()
        finally:
            state.close()

    def test_upload_only_local_deletions_empty_dirs_special_chars_and_force_full_tree(self) -> None:
        cfg = self._make_config(sync_direction="upload_only", subdir="ul_full")
        state = StateDB(cfg.state_db_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/RemoteOnly/untouched.txt", b"remote-data")
        engine = SyncEngine(cfg, state, client)

        try:
            # 1. Even force_full_tree=True in upload_only must do 0 Depth:1 scans and 0 GETs
            self.assertFalse(engine.sync_from_remote(force_full_tree=True))
            self.assertEqual(client.depth1_requests, 0)
            self.assertEqual(client.get_requests, 0)
            self.assertIsNotNone(state.get("/"))

            # 2. Local empty nested dir + special-char file + Synology ignored files
            empty_dir = cfg.local_dir / "NAS Empty & #1" / "café 日本語"
            empty_dir.mkdir(parents=True, exist_ok=True)
            special_file = cfg.local_dir / "Docs + Notes" / "100% #1 & 2.txt"
            special_file.parent.mkdir(parents=True, exist_ok=True)
            special_file.write_bytes(b"special-content")

            ignored_file = cfg.local_dir / "@eaDir" / "thumb.jpg"
            ignored_file.parent.mkdir(parents=True, exist_ok=True)
            ignored_file.write_bytes(b"ignored-thumb")

            actions = engine.reconcile_local_untracked()
            self.assertGreaterEqual(actions, 3)
            self.assertIn("/NAS Empty & #1/café 日本語", client.nodes)
            self.assertTrue(client.nodes["/NAS Empty & #1/café 日本語"].is_dir)
            self.assertEqual(client.nodes["/Docs + Notes/100% #1 & 2.txt"].content, b"special-content")
            self.assertNotIn("/@eaDir/thumb.jpg", client.nodes)
            self.assertEqual(client.depth1_requests, 0)
            self.assertEqual(client.get_requests, 0)

            # 3. Online local deletion via LocalSyncWatcher debounce loop -> DELETE on remote
            watcher = LocalSyncWatcher(engine, debounce_sec=0.05)
            fake_observer = MagicMock()
            with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
                watcher.start()
                try:
                    special_file.unlink()
                    watcher.record_fs_path(special_file)
                    deadline = time.monotonic() + 3.0
                    while "/Docs + Notes/100% #1 & 2.txt" in client.nodes and time.monotonic() < deadline:
                        time.sleep(0.05)
                finally:
                    watcher.stop()

            self.assertNotIn("/Docs + Notes/100% #1 & 2.txt", client.nodes)
            self.assertIsNone(state.get("/Docs + Notes/100% #1 & 2.txt"))
            self.assertEqual(engine.stats.local_deletes_pushed_remotely, 1)

            # 3b. Local rename / move via sync_local_paths uploads new path and deletes old path
            src_move = cfg.local_dir / "Docs + Notes" / "before_move.txt"
            src_move.write_bytes(b"move-payload")
            self.assertEqual(engine.sync_local_paths(["/Docs + Notes/before_move.txt"]), 1)
            dst_move = cfg.local_dir / "Docs + Notes" / "after_move.txt"
            src_move.rename(dst_move)
            self.assertEqual(
                engine.sync_local_paths(["/Docs + Notes/before_move.txt", "/Docs + Notes/after_move.txt"]),
                2,
            )
            self.assertNotIn("/Docs + Notes/before_move.txt", client.nodes)
            self.assertEqual(client.nodes["/Docs + Notes/after_move.txt"].content, b"move-payload")

            # 4. Offline directory tree deletion reconciled via reconcile_local_untracked()
            shutil.rmtree(cfg.local_dir / "NAS Empty & #1")
            before_deletes = client.delete_requests
            del_actions = engine.reconcile_local_untracked()
            self.assertEqual(del_actions, 1)
            self.assertEqual(client.delete_requests - before_deletes, 1)
            self.assertNotIn("/NAS Empty & #1", client.nodes)
            self.assertNotIn("/NAS Empty & #1/café 日本語", client.nodes)
            self.assertIn("/RemoteOnly/untouched.txt", client.nodes)

            # 5. State DB hygiene: no passwords or secrets stored
            conn = sqlite3.connect(str(cfg.state_db_path))
            try:
                rows = conn.execute("SELECT * FROM sync_state").fetchall()
            finally:
                conn.close()
            serialized = repr(rows)
            self.assertNotIn("super_secret_pw_123", serialized)
            self.assertNotIn("secret_webhook_token_789", serialized)
        finally:
            state.close()

    def test_upload_only_handles_remote_root_404_then_seeds_when_available(self) -> None:
        cfg = self._make_config(sync_direction="upload_only", subdir="ul_404")
        state = StateDB(cfg.state_db_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.nodes.clear()  # Simulate 404 on remote root '/'
        engine = SyncEngine(cfg, state, client)

        try:
            local_file = cfg.local_dir / "Folder" / "draft.txt"
            local_file.parent.mkdir(parents=True, exist_ok=True)
            local_file.write_bytes(b"wait-for-root")

            self.assertFalse(engine.sync_from_remote())
            self.assertIsNone(state.get("/"))
            self.assertEqual(engine.reconcile_local_untracked(), 0)
            self.assertEqual(engine.sync_local_paths(["/Folder/draft.txt"]), 0)
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.mkcol_requests, 0)

            # Remote root now becomes available
            from tests._fakes import FakeNode

            client.nodes["/"] = FakeNode(rel_path="/", is_dir=True, etag="etag-root-new")
            self.assertFalse(engine.sync_from_remote())
            self.assertIsNotNone(state.get("/"))
            self.assertGreaterEqual(engine.reconcile_local_untracked(), 1)
            self.assertEqual(client.nodes["/Folder/draft.txt"].content, b"wait-for-root")
            self.assertEqual(client.get_requests, 0)
            self.assertEqual(client.depth1_requests, 0)
        finally:
            state.close()

    def test_upload_only_daemon_deferred_initial_sync_recovery_and_no_push_listener_even_with_ws_cap(self) -> None:
        """
        In upload_only mode:
        - Even if server advertises a websocket_push_url, ServerPushListener must NOT be created/started.
        - If initial sync_from_remote() raises HTTP 503, deferred reconcile_local_untracked() must
          recover and upload offline files once the coordinator loop reconnects.
        - 0 GET and 0 Depth:1 requests must ever be sent.
        """
        cfg = self._make_config(sync_direction="upload_only", subdir="ul_daemon_recover")
        cfg.local_dir.mkdir(parents=True, exist_ok=True)
        offline_file = cfg.local_dir / "Offline" / "backup.bin"
        offline_file.parent.mkdir(parents=True, exist_ok=True)
        offline_file.write_bytes(b"offline-payload")

        daemon = SyncDaemon(cfg)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/RemotePreexisting/doc.txt", b"remote-never-downloaded")
        daemon.client = client
        daemon.engine = SyncEngine(cfg, daemon.state, client)
        daemon.watcher = LocalSyncWatcher(daemon.engine, debounce_sec=0.05)

        err_503 = self._make_http_503()
        orig_sync = daemon.engine.sync_from_remote
        calls = 0

        def fail_first_sync_then_succeed() -> bool:
            nonlocal calls
            calls += 1
            daemon._remote_wake_event.set()
            if calls == 1:
                raise err_503
            if calls == 2:
                return orig_sync()
            daemon._stop_event.set()
            return False

        caps_with_push = ServerCapabilities(
            server_product="ownCloud Infinite Scale",
            version_string="5.0",
            websocket_push_url="wss://ocis.example.com/push/ws",
        )
        fake_observer = MagicMock()
        stats_seen: list[dict] = []

        orig_reconcile = daemon.engine.reconcile_local_untracked

        def capture_stats_after_reconcile() -> int:
            res = orig_reconcile()
            assert daemon._http_server is not None and daemon._http_server._server is not None
            port = daemon._http_server._server.server_port
            with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=2) as resp:
                stats_seen.append(json.loads(resp.read().decode("utf-8")))
            return res

        with (
            self.assertLogs("owncloud_sync.main", level="INFO") as log_ctx,
            patch.object(client, "discover_endpoints", return_value=caps_with_push),
            patch.object(daemon.engine, "sync_from_remote", side_effect=fail_first_sync_then_succeed),
            patch.object(daemon.engine, "reconcile_local_untracked", side_effect=capture_stats_after_reconcile),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch("owncloud_sync.main.ServerPushListener") as mock_push_cls,
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.watcher.stop()
                daemon.state.close()

        self.assertEqual(mock_push_cls.call_count, 0)
        fake_observer.start.assert_called_once()
        self.assertIn("/Offline/backup.bin", client.nodes)
        self.assertEqual(client.nodes["/Offline/backup.bin"].content, b"offline-payload")
        self.assertFalse((cfg.local_dir / "RemotePreexisting" / "doc.txt").exists())
        self.assertEqual(client.get_requests, 0)
        self.assertEqual(client.depth1_requests, 0)
        self.assertEqual(len(stats_seen), 1)
        self.assertEqual(stats_seen[0]["sync_direction"], "upload_only")

        all_logs = "\n".join(r.getMessage() for r in log_ctx.records)
        self.assertIn("Sync direction       : upload_only", all_logs)
        self.assertIn("Remote server push listener disabled (sync_direction=upload_only).", all_logs)
        self.assertIn("Reconnected successfully to ownCloud server.", all_logs)
        self.assertNotIn("super_secret_pw_123", all_logs)
        self.assertNotIn("secret_webhook_token_789", all_logs)
        self.assertNotIn("11111111-secret-space", all_logs)

    def test_mode_switch_two_way_to_upload_only_preserves_local_on_remote_delete(self) -> None:
        cfg_two_way = self._make_config(sync_direction="two_way", subdir="mode_switch")
        state1 = StateDB(cfg_two_way.state_db_path)
        client1 = FakeOwnCloudWebDAVClient(cfg_two_way)
        client1.server_put_file("/Shared/doc.txt", b"v1")
        engine1 = SyncEngine(cfg_two_way, state1, client1)
        try:
            self.assertTrue(engine1.sync_from_remote())
        finally:
            state1.close()

        # Re-open same state.db in upload_only mode
        cfg_ul = SyncConfig(
            owncloud_url=cfg_two_way.owncloud_url,
            username=cfg_two_way.username,
            password=cfg_two_way.password,
            local_dir=cfg_two_way.local_dir,
            state_db_path=cfg_two_way.state_db_path,
            sync_direction="upload_only",
        )
        state2 = StateDB(cfg_ul.state_db_path)
        client2 = FakeOwnCloudWebDAVClient(cfg_ul)
        client2.nodes = client1.nodes
        client2._etag_counter = client1._etag_counter
        client2.server_delete("/Shared/doc.txt")
        engine2 = SyncEngine(cfg_ul, state2, client2)
        try:
            self.assertFalse(engine2.sync_from_remote())
            local_doc = cfg_ul.local_dir / "Shared" / "doc.txt"
            self.assertTrue(local_doc.exists())
            self.assertEqual(client2.depth1_requests, 0)
            self.assertEqual(client2.get_requests, 0)

            # Local modification pushes and recreates file on remote
            local_doc.write_bytes(b"v2-from-nas")
            pushed = engine2.sync_local_paths(["/Shared/doc.txt"])
            self.assertEqual(pushed, 1)
            self.assertEqual(client2.nodes["/Shared/doc.txt"].content, b"v2-from-nas")
        finally:
            state2.close()


if __name__ == "__main__":
    unittest.main()
