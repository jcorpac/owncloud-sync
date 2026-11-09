from __future__ import annotations

import json
import os
import shutil
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from test_sync_engine import FakeOwnCloudWebDAVClient


class AdversarialSyncEngineTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        base = Path(self.tmp_dir.name)
        self.local_dir = base / "nas_sync"
        self.state_db_path = base / "state" / "state.db"

        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="secret",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

        self.client.server_put_file("/Engineering/Backend/api.py", b"print('v1')")
        self.client.server_put_file("/Engineering/Frontend/app.ts", b"console.log('v1')")
        self.client.server_put_file("/Marketing/2026/Q4/deck.pptx", b"slides-v1")
        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"numbers-v1")

    def tearDown(self) -> None:
        self.state.close()
        self.tmp_dir.cleanup()

    def test_zero_churn_after_conflict_keep_both_upload(self) -> None:
        """
        After resolving a conflict with keep_both (which uploads a conflict copy during
        sync_from_remote), ancestor ETags in state.db must reflect the post-upload ETags
        so the very next sync_from_remote() performs 0 Depth:1 scans.
        """
        self.engine.sync_from_remote()

        # Trigger simultaneous remote and local edits
        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"remote-v2")
        local_xlsx = self.local_dir / "Finance" / "Reports" / "annual.xlsx"
        local_xlsx.write_bytes(b"local-v2-modified")

        self.engine.sync_from_remote()
        self.assertEqual(self.engine.stats.conflicts_resolved, 1)

        # Next remote check must NOT re-scan the tree!
        before_depth1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(
            changed,
            "Root ETag was not refreshed after conflict upload during sync_from_remote()!",
        )
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_zero_churn_after_conflict_local_wins_upload(self) -> None:
        """
        When conflict_policy='local_wins', uploading the local winner during sync_from_remote()
        must refresh ancestor ETags so the subsequent sync_from_remote() performs 0 Depth:1 scans.
        """
        self.config.conflict_policy = "local_wins"
        self.engine.sync_from_remote()

        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"remote-v2")
        local_xlsx = self.local_dir / "Finance" / "Reports" / "annual.xlsx"
        local_xlsx.write_bytes(b"local-wins-content")

        self.engine.sync_from_remote()
        self.assertEqual(self.engine.stats.conflicts_resolved, 1)
        self.assertEqual(self.client.nodes["/Finance/Reports/annual.xlsx"].content, b"local-wins-content")

        before_depth1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(
            changed,
            "Root ETag was not refreshed after local_wins upload during sync_from_remote()!",
        )
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_zero_churn_after_reupload_of_remotely_deleted_locally_modified_file(self) -> None:
        """
        When a file is deleted remotely but modified locally, _handle_remote_deletion
        re-uploads the local copy. Subsequent sync_from_remote() must perform 0 Depth:1 scans.
        """
        self.engine.sync_from_remote()

        # Delete remotely, but modify locally
        self.client.server_delete("/Engineering/Backend/api.py")
        local_api = self.local_dir / "Engineering" / "Backend" / "api.py"
        local_api.write_bytes(b"print('locally modified before remote delete')")

        self.engine.sync_from_remote()
        self.assertIn("/Engineering/Backend/api.py", self.client.nodes)

        before_depth1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(
            changed,
            "Root ETag was not refreshed after re-uploading locally modified deleted file!",
        )
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_zero_churn_after_local_mod_uploaded_during_dirty_dir_scan(self) -> None:
        """
        When a directory is scanned because sibling A changed remotely, and sibling B
        was modified locally (with unchanged remote ETag), _reconcile_remote_file uploads B.
        Subsequent sync_from_remote() must perform 0 Depth:1 scans.
        """
        self.client.server_put_file("/Engineering/Backend/helper.py", b"v1")
        self.engine.sync_from_remote()

        # Remote changes api.py, while local modifies helper.py
        self.client.server_put_file("/Engineering/Backend/api.py", b"print('v2')")
        local_helper = self.local_dir / "Engineering" / "Backend" / "helper.py"
        local_helper.write_bytes(b"v2-from-local")

        self.engine.sync_from_remote()
        self.assertEqual(self.client.nodes["/Engineering/Backend/helper.py"].content, b"v2-from-local")

        before_depth1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(
            changed,
            "Root ETag was not refreshed after uploading locally modified file during dirty dir scan!",
        )
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_state_db_remove_subtree_escapes_sqlite_like_wildcards(self) -> None:
        """
        Directory names containing '_' or '%' must not act as SQLite LIKE wildcards
        when remove_subtree() deletes a folder's descendants.
        """
        self.state.upsert("/Project_1", is_dir=True, remote_etag="e1")
        self.state.upsert("/Project_1/doc.txt", is_dir=False, remote_etag="e2")
        self.state.upsert("/ProjectA1", is_dir=True, remote_etag="e3")
        self.state.upsert("/ProjectA1/doc.txt", is_dir=False, remote_etag="e4")
        self.state.upsert("/100%_Done", is_dir=True, remote_etag="e5")
        self.state.upsert("/100%_Done/report.txt", is_dir=False, remote_etag="e6")
        self.state.upsert("/100X_Done", is_dir=True, remote_etag="e7")
        self.state.upsert("/100X_Done/report.txt", is_dir=False, remote_etag="e8")

        self.state.remove_subtree("/Project_1")
        self.assertIsNone(self.state.get("/Project_1"))
        self.assertIsNone(self.state.get("/Project_1/doc.txt"))
        self.assertIsNotNone(
            self.state.get("/ProjectA1/doc.txt"),
            "SQLite LIKE '_' wildcard in remove_subtree deleted unrelated path /ProjectA1/doc.txt!",
        )

        self.state.remove_subtree("/100%_Done")
        self.assertIsNone(self.state.get("/100%_Done/report.txt"))
        self.assertIsNotNone(
            self.state.get("/100X_Done/report.txt"),
            "SQLite LIKE '%' wildcard in remove_subtree deleted unrelated path /100X_Done/report.txt!",
        )

    def test_reconcile_local_untracked_offline_directory_deletion(self) -> None:
        """
        If an entire directory tree (/Engineering) is deleted locally while offline,
        reconcile_local_untracked() should delete /Engineering cleanly without issuing
        redundant DELETEs or Depth:0 PROPFINDs on deleted child folders, and leave
        ancestor ETags consistent so the next sync_from_remote() does 0 Depth:1 scans.
        """
        self.engine.sync_from_remote()

        shutil.rmtree(self.local_dir / "Engineering")

        before_deletes = self.client.delete_requests
        actions = self.engine.reconcile_local_untracked()
        self.assertGreaterEqual(actions, 1)
        self.assertNotIn("/Engineering", self.client.nodes)
        self.assertNotIn("/Engineering/Backend/api.py", self.client.nodes)

        # Only /Engineering top-level folder needs to be deleted on WebDAV
        self.assertEqual(
            self.client.delete_requests - before_deletes,
            1,
            "reconcile_local_untracked issued redundant DELETE requests for children of deleted directory!",
        )

        # And next remote sync must be a 0-scan no-op
        before_depth1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(changed)
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_remote_file_replaced_by_directory_and_vice_versa(self) -> None:
        """
        If a file on the remote server is replaced by a directory of the same name
        (or a directory is replaced by a file), sync_from_remote() must cleanly replace
        the local path without raising FileExistsError or IsADirectoryError.
        """
        self.engine.sync_from_remote()

        # 1. Replace remote file /Finance/Reports/annual.xlsx with a directory containing sheet1.csv
        self.client.server_delete("/Finance/Reports/annual.xlsx")
        self.client.server_put_file("/Finance/Reports/annual.xlsx/sheet1.csv", b"col1,col2")

        changed = self.engine.sync_from_remote()
        self.assertTrue(changed)
        self.assertTrue((self.local_dir / "Finance" / "Reports" / "annual.xlsx").is_dir())
        self.assertEqual(
            (self.local_dir / "Finance" / "Reports" / "annual.xlsx" / "sheet1.csv").read_bytes(),
            b"col1,col2",
        )

        # 2. Now replace remote directory /Finance/Reports/annual.xlsx back with a single file
        self.client.server_delete("/Finance/Reports/annual.xlsx")
        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"restored-single-file")

        changed = self.engine.sync_from_remote()
        self.assertTrue(changed)
        self.assertTrue((self.local_dir / "Finance" / "Reports" / "annual.xlsx").is_file())
        self.assertEqual(
            (self.local_dir / "Finance" / "Reports" / "annual.xlsx").read_bytes(),
            b"restored-single-file",
        )

    def test_missing_local_directory_is_not_pruned_when_parent_scanned(self) -> None:
        """
        If a local directory was accidentally deleted on disk while tracked in state.db,
        scanning its parent must NOT prune it even if its remote ETag is unchanged.
        """
        self.engine.sync_from_remote()
        shutil.rmtree(self.local_dir / "Finance")

        # Force a root scan (or trigger a sibling change at root)
        self.engine.sync_from_remote(force_full_tree=True)
        self.assertTrue((self.local_dir / "Finance" / "Reports" / "annual.xlsx").is_file())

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

    def test_webdav_url_encoding_and_href_decoding_special_chars(self) -> None:
        from owncloud_sync.webdav import OwnCloudWebDAVClient

        real_client = OwnCloudWebDAVClient(self.config)
        encoded_url = real_client._url_for("/Marketing/2026/Q4 & Q1/100% #1.pdf")
        self.assertEqual(
            encoded_url,
            "https://owncloud.example.com/remote.php/dav/files/nasuser/Marketing/2026/Q4%20%26%20Q1/100%25%20%231.pdf",
        )
        decoded_rel = real_client._href_to_rel_path(
            "/remote.php/dav/files/nasuser/Marketing/2026/Q4%20%26%20Q1/100%25%20%231.pdf",
            requested_rel_path="/Marketing/2026/Q4 & Q1",
        )
        self.assertEqual(decoded_rel, "/Marketing/2026/Q4 & Q1/100% #1.pdf")

    def test_config_from_env_and_url_helpers(self) -> None:
        env = {
            "OWNCLOUD_URL": "https://cloud.example.com/remote.php/dav/files/alice/",
            "OWNCLOUD_USERNAME": "alice",
            "OWNCLOUD_PASSWORD": "pw",
            "OWNCLOUD_REMOTE_PATH": "Backups\\NAS/",
            "SYNC_CONFLICT_POLICY": "remote_wins",
            "SYNC_IGNORE_PATTERNS": "*.bak, temp_*",
        }
        with patch.dict(os.environ, env, clear=True):
            cfg = SyncConfig.from_env()
            self.assertEqual(cfg.server_base_url(), "https://cloud.example.com")
            self.assertEqual(
                cfg.webdav_root_url(),
                "https://cloud.example.com/remote.php/dav/files/alice/Backups/NAS",
            )
            self.assertEqual(cfg.conflict_policy, "remote_wins")
            self.assertTrue(cfg.is_ignored("/folder/file.bak"))
            self.assertTrue(cfg.is_ignored("/temp_dir/a.txt"))


if __name__ == "__main__":
    unittest.main()
