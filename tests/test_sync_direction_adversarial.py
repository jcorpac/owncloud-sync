from __future__ import annotations

import ast
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import time
try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon, main
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher, _DebounceHandler
from owncloud_sync.webdav import ServerCapabilities
from _helpers import urlopen_local
from test_sync_engine import FakeOwnCloudWebDAVClient

try:
    from watchdog.events import FileCreatedEvent, FileDeletedEvent, FileModifiedEvent
except ImportError:  # pragma: no cover
    FileCreatedEvent = None  # type: ignore[assignment,misc]
    FileDeletedEvent = None  # type: ignore[assignment,misc]
    FileModifiedEvent = None  # type: ignore[assignment,misc]


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class SyncDirectionAdversarialTest(unittest.TestCase):
    """Independent verification and adversarial edge-case tests for sync_direction support."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.state_db_path = self.base / "state" / "state.db"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _make_config(
        self,
        *,
        sync_direction: str = "two_way",
        conflict_policy: str = "keep_both",
        webhook_secret: str | None = "secret_webhook_token_789",
        subdir: str = "default",
    ) -> SyncConfig:
        return SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="super_secret_pw_123",
            local_dir=self.base / f"sync_{subdir}",
            state_db_path=self.base / f"state_{subdir}" / "state.db",
            sync_direction=sync_direction,
            conflict_policy=conflict_policy,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret=webhook_secret,
            root_check_interval_sec=0.02,
            local_debounce_sec=0.05,
        )

    @staticmethod
    def _make_http_503(
        url: str = "https://ocis.example.com/dav/spaces/11111111-secret-space/",
    ) -> requests.HTTPError:
        resp = requests.Response()
        resp.status_code = 503
        resp.reason = "Service Unavailable"
        resp.url = url
        return requests.HTTPError(
            f"503 Server Error: Service Unavailable for url: {url}",
            response=resp,
        )

    # =========================================================================
    # 1. SyncConfig Normalization, Precedence & Invalid Config Handling
    # =========================================================================

    def test_sync_config_post_init_normalizes_all_aliases_and_rejects_invalid(self) -> None:
        alias_expectations = [
            ("", "two_way", True, True),
            ("   ", "two_way", True, True),
            ("two_way", "two_way", True, True),
            ("two-way", "two_way", True, True),
            ("twoway", "two_way", True, True),
            ("2way", "two_way", True, True),
            ("2-way", "two_way", True, True),
            ("bidirectional", "two_way", True, True),
            ("BI-DIRECTIONAL", "two_way", True, True),
            ("both", "two_way", True, True),
            ("download_only", "download_only", True, False),
            ("download-only", "download_only", True, False),
            ("download", "download_only", True, False),
            ("one_way", "download_only", True, False),
            ("one-way", "download_only", True, False),
            ("oneway", "download_only", True, False),
            ("1way", "download_only", True, False),
            ("1-way", "download_only", True, False),
            ("one_way_download", "download_only", True, False),
            ("one-way-download", "download_only", True, False),
            ("remote_to_local", "download_only", True, False),
            ("remote-to-local", "download_only", True, False),
            ("pull", "download_only", True, False),
            ("pull_only", "download_only", True, False),
            ("pull-only", "download_only", True, False),
            ("upload_only", "upload_only", False, True),
            ("upload-only", "upload_only", False, True),
            ("upload", "upload_only", False, True),
            ("one_way_upload", "upload_only", False, True),
            ("one-way-upload", "upload_only", False, True),
            ("local_to_remote", "upload_only", False, True),
            ("  LOCAL-TO-REMOTE  ", "upload_only", False, True),
            ("push", "upload_only", False, True),
            ("push_only", "upload_only", False, True),
            ("push-only", "upload_only", False, True),
        ]
        for raw, expected, allow_down, allow_up in alias_expectations:
            with self.subTest(raw=raw):
                cfg = SyncConfig(
                    owncloud_url="https://ocis.example.com",
                    username="nasuser",
                    password="pw",
                    local_dir=self.local_dir,
                    state_db_path=self.state_db_path,
                    sync_direction=raw,
                )
                self.assertEqual(cfg.sync_direction, expected)
                self.assertEqual(cfg.allows_remote_to_local, allow_down)
                self.assertEqual(cfg.allows_local_to_remote, allow_up)

        for bad_value in ("mirror", "read_only", "two way", "none"):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    SyncConfig(
                        owncloud_url="https://ocis.example.com",
                        username="nasuser",
                        password="pw",
                        local_dir=self.local_dir,
                        state_db_path=self.state_db_path,
                        sync_direction=bad_value,
                    )

    def test_from_env_dotenv_and_os_environ_precedence_for_sync_direction_and_mode(self) -> None:
        empty_dotenv = self.base / "empty.env"
        empty_dotenv.write_text("", encoding="utf-8")

        base_env = {
            "OWNCLOUD_URL": "https://ocis.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
            "SYNC_DOTENV_PATH": str(empty_dotenv),
        }

        # Empty SYNC_DIRECTION in os.environ falls back to SYNC_MODE
        with patch.dict(
            os.environ,
            {**base_env, "SYNC_DIRECTION": "   ", "SYNC_MODE": "upload_only"},
            clear=True,
        ):
            cfg = SyncConfig.from_env()
            self.assertEqual(cfg.sync_direction, "upload_only")

        # os.environ SYNC_DIRECTION overrides .env SYNC_DIRECTION and .env SYNC_MODE
        dotenv_dl = self.base / "dl.env"
        dotenv_dl.write_text(
            "OWNCLOUD_URL='https://ocis.example.com'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='pw'\n"
            "SYNC_DIRECTION='download_only'\n"
            "SYNC_MODE='two_way'\n",
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {"SYNC_DIRECTION": "local_to_remote"},
            clear=True,
        ):
            cfg_override = SyncConfig.from_env(dotenv_path=dotenv_dl)
            self.assertEqual(cfg_override.sync_direction, "upload_only")

        # .env SYNC_DIRECTION takes precedence over os.environ SYNC_MODE when os.environ SYNC_DIRECTION unset
        with patch.dict(
            os.environ,
            {"SYNC_MODE": "upload_only"},
            clear=True,
        ):
            cfg_dotenv_dir = SyncConfig.from_env(dotenv_path=dotenv_dl)
            self.assertEqual(cfg_dotenv_dir.sync_direction, "download_only")

        # .env SYNC_MODE fallback works when SYNC_DIRECTION is omitted in both .env and os.environ
        dotenv_mode_only = self.base / "mode_only.env"
        dotenv_mode_only.write_text(
            "OWNCLOUD_URL='https://ocis.example.com'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='pw'\n"
            "SYNC_MODE='upload_only'\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg_dotenv_mode = SyncConfig.from_env(dotenv_path=dotenv_mode_only)
            self.assertEqual(cfg_dotenv_mode.sync_direction, "upload_only")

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

    # =========================================================================
    # 2. download_only Zero-Churn, Conflict Policies & Data-Loss Prevention
    # =========================================================================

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

    # =========================================================================
    # 3. upload_only Deletions, Special Chars, Watcher, 404 & Daemon Recovery
    # =========================================================================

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
            from test_sync_engine import FakeNode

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

    # =========================================================================
    # 4. Mode Transition & Skill Audits (Credentials & Dependencies)
    # =========================================================================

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

    def test_all_third_party_imports_in_src_are_declared_in_pyproject_and_requirements(self) -> None:
        pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        declared = {
            dep.split(">=")[0].split("==")[0].split("<")[0].strip().lower()
            for dep in pyproject["project"]["dependencies"]
        }
        req_declared = {
            line.split("#", 1)[0].split(">=")[0].split("==")[0].split("<")[0].strip().lower()
            for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        }
        self.assertEqual(declared, req_declared)

        import_to_dist = {
            "requests": "requests",
            "watchdog": "watchdog",
            "websocket": "websocket-client",
        }
        import sys as _sys

        stdlib_names = getattr(_sys, "stdlib_module_names", set())
        third_party_imports: set[str] = set()
        for py_file in (PROJECT_ROOT / "src" / "owncloud_sync").glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top not in stdlib_names and top != "owncloud_sync":
                            third_party_imports.add(top)
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".", 1)[0]
                        if top not in stdlib_names and top != "owncloud_sync":
                            third_party_imports.add(top)

        for mod in third_party_imports:
            self.assertIn(
                mod,
                import_to_dist,
                f"Unexpected third-party import {mod!r} in src/owncloud_sync/",
            )
            self.assertIn(import_to_dist[mod], declared)


if __name__ == "__main__":
    unittest.main()
