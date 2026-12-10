from __future__ import annotations

import datetime as dt
import hashlib
import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.state import StateDB
from owncloud_sync.webdav import WebDAVProtocolError
from tests._fakes import FakeOwnCloudWebDAVClient
from tests._fixtures import DaemonResilienceTestCase, SeededEngineTestCase, SyncEngineTestCase


class ConflictsAndGuardrailsSeededTest(SeededEngineTestCase):
    def test_conflict_keep_both_preserves_local_and_remote(self) -> None:
        self.engine.sync_from_remote()

        # Modify file both remotely and locally before next sync
        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"remote-version")
        local_xlsx = self.local_dir / "Finance" / "Reports" / "annual.xlsx"
        local_xlsx.write_bytes(b"local-nas-version-with-extra-bytes")

        self.engine.sync_from_remote()

        self.assertEqual(self.engine.stats.conflicts_resolved, 1)
        self.assertEqual(local_xlsx.read_bytes(), b"remote-version")
        conflict_files = list((self.local_dir / "Finance" / "Reports").glob("annual (conflict *).xlsx"))
        self.assertEqual(len(conflict_files), 1)
        self.assertEqual(conflict_files[0].read_bytes(), b"local-nas-version-with-extra-bytes")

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

    def test_reconnect_non_empty_folder_links_identical_files_and_handles_conflicts_and_extras(self) -> None:
        """
        Verify reconnecting a fresh StateDB to a non-empty, previously synced local folder:
        1. Identical content with drifted mtime (/Engineering/Backend/api.py) is linked via
           remote checksum without downloading or uploading, and its local mtime is normalized.
        2. Same size + same mtime but DIFFERENT content (/Engineering/Frontend/app.ts) is
           detected via checksum mismatch and resolved as a conflict (preserving both copies).
        3. Identical content + identical mtime (/Finance/Reports/annual.xlsx) is linked without
           downloading or uploading.
        4. Remote-only file (/Marketing/2026/Q4/deck.pptx) is downloaded.
        5. Local-only file (/LocalOnly/notes.txt) is uploaded during reconcile_local_untracked().
        6. Leftover desktop client journals (.sync_*.db*) are ignored and never uploaded.
        7. Subsequent sync_from_remote() performs 1 Depth:0 check and 0 Depth:1 scans.
        """
        # 1. Pre-populate /Engineering/Backend/api.py with identical content but drifted mtime (+3600s)
        api_local = self.local_dir / "Engineering" / "Backend" / "api.py"
        api_local.parent.mkdir(parents=True, exist_ok=True)
        api_local.write_bytes(b"print('v1')")
        remote_api_mtime = self.client.nodes["/Engineering/Backend/api.py"].mtime
        os.utime(api_local, (remote_api_mtime + 3600.0, remote_api_mtime + 3600.0))

        # 2. Pre-populate /Engineering/Frontend/app.ts with SAME size (17B) & SAME mtime, but DIFFERENT content
        app_local = self.local_dir / "Engineering" / "Frontend" / "app.ts"
        app_local.parent.mkdir(parents=True, exist_ok=True)
        app_local.write_bytes(b"console.log('v2')")
        remote_app_mtime = self.client.nodes["/Engineering/Frontend/app.ts"].mtime
        os.utime(app_local, (remote_app_mtime, remote_app_mtime))

        # 3. Pre-populate /Finance/Reports/annual.xlsx with identical content & identical mtime
        annual_local = self.local_dir / "Finance" / "Reports" / "annual.xlsx"
        annual_local.parent.mkdir(parents=True, exist_ok=True)
        annual_local.write_bytes(b"numbers-v1")
        remote_annual_mtime = self.client.nodes["/Finance/Reports/annual.xlsx"].mtime
        os.utime(annual_local, (remote_annual_mtime, remote_annual_mtime))

        # 4. Pre-populate a local-only file (/LocalOnly/notes.txt)
        notes_local = self.local_dir / "LocalOnly" / "notes.txt"
        notes_local.parent.mkdir(parents=True, exist_ok=True)
        notes_local.write_bytes(b"offline local notes")

        # 5. Pre-populate leftover ownCloud desktop client sync journal files (.sync_*.db*)
        (self.local_dir / ".sync_abcd1234.db").write_bytes(b"sqlite-journal")
        (self.local_dir / ".sync_abcd1234.db-shm").write_bytes(b"sqlite-shm")
        (self.local_dir / ".sync_abcd1234.db-wal").write_bytes(b"sqlite-wal")

        # Run initial remote reconciliation followed by untracked local reconciliation
        self.engine.sync_from_remote()
        self.engine.reconcile_local_untracked()

        # Verify api.py and annual.xlsx were linked in-place without downloading or uploading
        self.assertEqual(self.engine.stats.files_linked_existing, 2)
        self.assertAlmostEqual(api_local.stat().st_mtime, remote_api_mtime, delta=1.0)

        # Verify app.ts checksum mismatch triggered conflict resolution (keep_both)
        self.assertEqual(self.engine.stats.conflicts_resolved, 1)
        self.assertEqual(app_local.read_bytes(), b"console.log('v1')")
        conflict_files = list(app_local.parent.glob("app (conflict *).ts"))
        self.assertEqual(len(conflict_files), 1)
        self.assertEqual(conflict_files[0].read_bytes(), b"console.log('v2')")

        # Verify deck.pptx (remote-only) and app.ts (conflict winner) were the only 2 downloads
        self.assertEqual(self.engine.stats.files_downloaded, 2)
        self.assertEqual(
            (self.local_dir / "Marketing" / "2026" / "Q4" / "deck.pptx").read_bytes(),
            b"slides-v1",
        )

        # Verify LocalOnly/notes.txt and the conflict copy were uploaded, while .sync_*.db* were ignored
        self.assertIn("/LocalOnly/notes.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/LocalOnly/notes.txt"].content, b"offline local notes")
        self.assertNotIn("/.sync_abcd1234.db", self.client.nodes)
        self.assertNotIn("/.sync_abcd1234.db-shm", self.client.nodes)
        self.assertNotIn("/.sync_abcd1234.db-wal", self.client.nodes)

        # Verify zero-churn invariant on the next remote check
        before_d0 = self.client.depth0_requests
        before_d1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(changed)
        self.assertEqual(self.client.depth0_requests, before_d0 + 1)
        self.assertEqual(self.client.depth1_requests, before_d1)


class ConflictsAndGuardrailsDaemonResilienceTest(DaemonResilienceTestCase):
    def test_conflict_remote_wins_overwrites_local_and_maintains_zero_churn(self) -> None:
        """conflict_policy='remote_wins' overwrites local changes without creating conflict copies and preserves zero churn."""
        self.config.conflict_policy = "remote_wins"
        self.engine.sync_from_remote()

        self.client.server_put_file("/Finance/Reports/annual.xlsx", b"authoritative-remote")
        local_xlsx = self.local_dir / "Finance" / "Reports" / "annual.xlsx"
        local_xlsx.write_bytes(b"discarded-local-edit")

        self.engine.sync_from_remote()
        self.assertEqual(self.engine.stats.conflicts_resolved, 1)
        self.assertEqual(local_xlsx.read_bytes(), b"authoritative-remote")
        self.assertEqual(list((self.local_dir / "Finance" / "Reports").glob("*conflict*")), [])

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)


class ConflictsAndGuardrailsEngineTest(SyncEngineTestCase):
    def test_empty_remote_etag_is_never_treated_as_unchanged(self) -> None:
        self.client.server_put_file("/Sub/file.txt", b"v1")
        self.engine.sync_from_remote()

        # Corrupt stored and remote root ETags to empty strings -> must NOT short-circuit
        self.state.update_etag("/", "")
        self.client.nodes["/"].etag = ""
        d1_before = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertTrue(changed)
        self.assertGreater(self.client.depth1_requests, d1_before)

    def test_mass_deletion_circuit_breaker_blocks_wipe_and_preserves_state(self) -> None:
        # Seed 20 files across two directories (10 in /DirA, 10 in /DirB)
        for i in range(10):
            self.client.server_put_file(f"/DirA/a{i}.txt", f"a-{i}".encode())
            self.client.server_put_file(f"/DirB/b{i}.txt", f"b-{i}".encode())
        self.engine.sync_from_remote()
        self.assertEqual(self.state.count_entries()[1], 20)
        root_etag_before = self.state.get("/").remote_etag

        # Delete 5 files in /DirA and 5 files in /DirB = 10/20 (50.0% >= default 50% threshold)
        for i in range(5):
            self.client.server_delete(f"/DirA/a{i}.txt")
            self.client.server_delete(f"/DirB/b{i}.txt")

        with self.assertRaisesRegex(WebDAVProtocolError, "circuit breaker"):
            self.engine.sync_from_remote()

        # ZERO local files may be deleted, and root ETag must remain unchanged
        for i in range(10):
            self.assertTrue((self.local_dir / "DirA" / f"a{i}.txt").is_file())
            self.assertTrue((self.local_dir / "DirB" / f"b{i}.txt").is_file())
        self.assertEqual(self.state.get("/").remote_etag, root_etag_before)
        self.assertEqual(self.state.count_entries()[1], 20)

    def test_mass_deletion_circuit_breaker_counts_nested_subtree_files(self) -> None:
        for i in range(12):
            self.client.server_put_file(f"/Photos/img{i}.jpg", f"img-{i}".encode())
        for i in range(8):
            self.client.server_put_file(f"/Docs/doc{i}.txt", f"doc-{i}".encode())
        self.engine.sync_from_remote()

        # Entire /Photos folder disappears (12/20 = 60% >= 50%)
        self.client.server_delete("/Photos")
        with self.assertRaisesRegex(WebDAVProtocolError, "circuit breaker"):
            self.engine.sync_from_remote()

        for i in range(12):
            self.assertTrue((self.local_dir / "Photos" / f"img{i}.jpg").is_file())

    def test_mass_deletion_circuit_breaker_allows_below_threshold_or_disabled(self) -> None:
        for i in range(20):
            self.client.server_put_file(f"/Items/f{i}.txt", f"d-{i}".encode())
        self.engine.sync_from_remote()

        # Delete 9/20 = 45% < 50% -> allowed cleanly with zero-churn afterward
        for i in range(9):
            self.client.server_delete(f"/Items/f{i}.txt")
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.state.count_entries()[1], 11)
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, d1_before)

        # Disabling guard (ratio=0.0) allows deleting all remaining files
        self.config.max_remote_delete_ratio = 0.0
        self.config.min_tracked_files_for_delete_guard = 5
        self.client.server_delete("/Items")
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.state.count_entries()[1], 0)

    def test_two_way_if_match_prevents_lost_update_and_preserves_sibling_changes(self) -> None:
        self.client.server_put_file("/Docs/shared.txt", b"v1")
        self.client.server_put_file("/Docs/sibling.txt", b"sib-v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote edits BOTH shared.txt and sibling.txt before NAS notices
        self.client.server_put_file("/Docs/shared.txt", b"remote-v2")
        self.client.server_put_file("/Docs/sibling.txt", b"sib-remote-v2")

        # NAS edits shared.txt locally and tries to push via inotify
        local_shared = self.local_dir / "Docs" / "shared.txt"
        local_shared.write_bytes(b"local-v2-must-not-overwrite-remote")
        os.utime(local_shared, (time_now := 1700005000.0, time_now))

        self.engine.sync_local_paths(["/Docs/shared.txt"])

        # Remote v2 must NOT have been overwritten; local v2 must be preserved as a conflict copy!
        self.assertEqual(local_shared.read_bytes(), b"remote-v2")
        self.assertEqual(self.client.nodes["/Docs/shared.txt"].content, b"remote-v2")
        conflict_files = [
            p for p in (self.local_dir / "Docs").iterdir() if "(conflict " in p.name
        ]
        self.assertEqual(len(conflict_files), 1)
        self.assertEqual(conflict_files[0].read_bytes(), b"local-v2-must-not-overwrite-remote")
        self.assertEqual(self.engine.stats.conflicts_resolved, 1)

        # CRITICAL sibling invariant: next sync_from_remote() MUST still pull /Docs/sibling.txt!
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual((self.local_dir / "Docs" / "sibling.txt").read_bytes(), b"sib-remote-v2")

    def test_two_way_if_none_match_prevents_overwriting_concurrent_new_remote_file(self) -> None:
        self.engine.sync_from_remote()

        # Remote creates /New/notes.txt while NAS also creates /New/notes.txt independently
        self.client.server_put_file("/New/notes.txt", b"remote-brand-new")
        local_new = self.local_dir / "New" / "notes.txt"
        local_new.parent.mkdir(parents=True, exist_ok=True)
        local_new.write_bytes(b"local-brand-new")

        self.engine.sync_local_paths(["/New/notes.txt"])

        self.assertEqual(local_new.read_bytes(), b"remote-brand-new")
        self.assertEqual(self.client.nodes["/New/notes.txt"].content, b"remote-brand-new")
        conflict_files = [
            p for p in (self.local_dir / "New").iterdir() if "(conflict " in p.name
        ]
        self.assertEqual(len(conflict_files), 1)
        self.assertEqual(conflict_files[0].read_bytes(), b"local-brand-new")

    def test_two_way_if_match_on_delete_aborts_and_restores_concurrently_edited_remote_file(self) -> None:
        self.client.server_put_file("/Work/report.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote edits report.txt; NAS deletes report.txt before noticing remote edit
        self.client.server_put_file("/Work/report.txt", b"remote-important-edit")
        local_report = self.local_dir / "Work" / "report.txt"
        local_report.unlink()

        self.engine.sync_local_paths(["/Work/report.txt"])

        # Remote edit must survive AND be restored to NAS!
        self.assertIn("/Work/report.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/Work/report.txt"].content, b"remote-important-edit")
        self.assertTrue(local_report.is_file())
        self.assertEqual(local_report.read_bytes(), b"remote-important-edit")
        self.assertEqual(self.engine.stats.local_deletes_pushed_remotely, 0)

    def test_upload_only_omits_if_match_and_remains_local_authoritative(self) -> None:
        cfg_ul = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="secret",
            local_dir=self.base / "ul_sync",
            state_db_path=self.base / "ul_state" / "state.db",
            sync_direction="upload_only",
        )
        state_ul = StateDB(cfg_ul.state_db_path)
        client_ul = FakeOwnCloudWebDAVClient(cfg_ul)
        engine_ul = SyncEngine(cfg_ul, state_ul, client_ul)
        try:
            engine_ul.sync_from_remote()
            f = cfg_ul.local_dir / "data.txt"
            f.write_bytes(b"nas-v1")
            engine_ul.sync_local_paths(["/data.txt"])

            # Remote edits data.txt; upload_only must overwrite without 412 conflict
            client_ul.server_put_file("/data.txt", b"remote-edit")
            f.write_bytes(b"nas-v2-authoritative")
            os.utime(f, (1700009000.0, 1700009000.0))
            engine_ul.sync_local_paths(["/data.txt"])
            self.assertEqual(client_ul.nodes["/data.txt"].content, b"nas-v2-authoritative")

            # Remote edits again; upload_only local delete must still delete remotely
            client_ul.server_put_file("/data.txt", b"remote-edit-2")
            f.unlink()
            engine_ul.sync_local_paths(["/data.txt"])
            self.assertNotIn("/data.txt", client_ul.nodes)
        finally:
            client_ul.close()
            state_ul.close()

    def test_conflict_filename_disambiguates_same_second_collisions_and_unsuppresses_on_upload_error(self) -> None:
        self.client.server_put_file("/Notes/todo.txt", b"remote-v1")
        self.engine.sync_from_remote()

        local_todo = self.local_dir / "Notes" / "todo.txt"
        fixed_now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)

        with patch("owncloud_sync.engine.dt.datetime") as mock_dt:
            mock_dt.now.return_value = fixed_now

            # First conflict in same second
            self.client.server_put_file("/Notes/todo.txt", b"remote-v2")
            local_todo.write_bytes(b"local-conflict-1")
            os.utime(local_todo, (1700010000.0, 1700010000.0))
            self.engine.sync_from_remote()

            # Second conflict in the EXACT same second -> must create "(conflict ... 2)" without overwriting #1!
            self.client.server_put_file("/Notes/todo.txt", b"remote-v3")
            local_todo.write_bytes(b"local-conflict-2")
            os.utime(local_todo, (1700010010.0, 1700010010.0))
            self.engine.sync_from_remote()

            c1 = self.local_dir / "Notes" / "todo (conflict 20260601-120000).txt"
            c2 = self.local_dir / "Notes" / "todo (conflict 20260601-120000 2).txt"
            self.assertTrue(c1.is_file())
            self.assertTrue(c2.is_file())
            self.assertEqual(c1.read_bytes(), b"local-conflict-1")
            self.assertEqual(c2.read_bytes(), b"local-conflict-2")

            # Third conflict where uploading the conflict copy fails with 503 -> must unsuppress c3!
            self.client.server_put_file("/Notes/todo.txt", b"remote-v4")
            local_todo.write_bytes(b"local-conflict-3")
            os.utime(local_todo, (1700010020.0, 1700010020.0))
            err_resp = requests.Response()
            err_resp.status_code = 503
            with patch.object(
                self.client,
                "upload_file",
                side_effect=requests.HTTPError("503", response=err_resp),
            ):
                with self.assertRaises(requests.HTTPError):
                    self.engine.sync_from_remote()

            c3_rel = "/Notes/todo (conflict 20260601-120000 3).txt"
            self.assertTrue((self.local_dir / "Notes" / "todo (conflict 20260601-120000 3).txt").is_file())
            self.assertFalse(
                self.engine.is_local_path_suppressed(c3_rel),
                "Failed conflict copy upload must clear echo-suppression so watcher/reconcile retries it!",
            )

    def test_bug_upload_conflict_copy_next_idx_ping_pong_overwrites_remote_conflict_copy(self) -> None:
        """
        BUG EXPOSURE (engine.py:438-481): `_upload_conflict_copy()` initializes `next_idx = 2`
        and increments `next_idx += 1` instead of advancing past the index chosen by
        `_next_conflict_path()`. When many same-second conflict copies already exist locally
        (e.g., 1..21) and remote already has indices 22 and 23, attempts 0..19 ping-pong
        between 22 and 23 until exhausting all 20 retries, then fall through to line 481
        `force_overwrite=True` — silently overwriting and destroying remote's conflict copy!
        """
        self.client.server_put_file("/Notes/todo.txt", b"remote-v1")
        self.engine.sync_from_remote()

        notes_dir = self.local_dir / "Notes"
        fixed_now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
        ts = "20260601-120000"

        # Pre-populate 21 existing local conflict copies in the same second (indices 1..21)
        for idx in range(1, 22):
            suffix = "" if idx == 1 else f" {idx}"
            (notes_dir / f"todo (conflict {ts}{suffix}).txt").write_bytes(f"local-old-{idx}".encode())

        # Remote already has conflict copies 22 and 23 from another client
        self.client.server_put_file(f"/Notes/todo (conflict {ts} 22).txt", b"remote-conflict-22-precious")
        self.client.server_put_file(f"/Notes/todo (conflict {ts} 23).txt", b"remote-conflict-23-precious")

        # Trigger a new conflict on /Notes/todo.txt via sync_local_paths (412 -> _resolve_conflict -> _upload_conflict_copy)
        self.engine._suppressed_paths.clear()
        self.client.server_put_file("/Notes/todo.txt", b"remote-v2")
        local_todo = notes_dir / "todo.txt"
        local_todo.write_bytes(b"local-new-conflict-24")
        os.utime(local_todo, (1700020000.0, 1700020000.0))

        puts_before = self.client.put_requests
        with patch("owncloud_sync.engine.dt.datetime") as mock_dt:
            mock_dt.now.return_value = fixed_now
            self.engine.sync_local_paths(["/Notes/todo.txt"])

        # Remote's conflict copies 22 and 23 MUST survive intact (ZERO data loss)!
        self.assertEqual(
            self.client.nodes[f"/Notes/todo (conflict {ts} 22).txt"].content,
            b"remote-conflict-22-precious",
            "DATA LOSS: _upload_conflict_copy ping-ponged and overwrote remote conflict copy #22!",
        )
        self.assertEqual(
            self.client.nodes[f"/Notes/todo (conflict {ts} 23).txt"].content,
            b"remote-conflict-23-precious",
            "DATA LOSS: _upload_conflict_copy ping-ponged and overwrote remote conflict copy #23!",
        )
        # Our new conflict copy should land cleanly at index 24 in just 4 PUTs (1 initial 412 + 22->412, 23->412, 24->201)
        self.assertIn(f"/Notes/todo (conflict {ts} 24).txt", self.client.nodes)
        self.assertEqual(
            self.client.nodes[f"/Notes/todo (conflict {ts} 24).txt"].content,
            b"local-new-conflict-24",
        )
        self.assertLessEqual(
            self.client.put_requests - puts_before,
            4,
            "Redundant PUT retries occurred due to next_idx ping-pong!",
        )

    def test_bug_sync_local_paths_and_reconcile_412_with_dir_creation_or_batch_masks_remote_sibling(
        self,
    ) -> None:
        """
        BUG EXPOSURE (engine.py:694-736, 754-779, 844-865):
        1. When a local file is pushed into a folder not yet in StateDB that already exists on
           remote with a sibling file, `_ensure_remote_dir_chain()` adds '/' to `affected_parents`
           and upserts the remote directory ETag. Even when the file PUT hits HTTP 412,
           `_refresh_ancestor_etags(affected_parents)` still updates '/' ETag, masking the remote
           sibling from subsequent `sync_from_remote()`!
        2. When a `sync_local_paths()` or `reconcile_local_untracked()` batch contains one clean
           upload and another path that hits HTTP 412, `_refresh_ancestor_etags()` still updates
           '/' ETag, masking concurrent remote sibling modifications!
        """
        # Subtest A: New local folder colliding with concurrent remote folder containing a sibling
        for policy in ("keep_both", "remote_wins"):
            with self.subTest(case=f"new_folder_mkcol_plus_412_masks_sibling_{policy}"):
                cfg_a = SyncConfig(
                    owncloud_url="https://owncloud.example.com",
                    username="nasuser",
                    password="pw",
                    local_dir=self.base / f"newdir_{policy}",
                    state_db_path=self.base / f"newdir_state_{policy}" / "state.db",
                    conflict_policy=policy,
                )
                state_a = StateDB(cfg_a.state_db_path)
                client_a = FakeOwnCloudWebDAVClient(cfg_a)
                engine_a = SyncEngine(cfg_a, state_a, client_a)
                try:
                    engine_a.sync_from_remote()
                    client_a.server_put_file("/NewDir/notes.txt", b"remote-notes")
                    client_a.server_put_file("/NewDir/remote_sibling.txt", b"remote-only-sibling")

                    local_notes = cfg_a.local_dir / "NewDir" / "notes.txt"
                    local_notes.parent.mkdir(parents=True, exist_ok=True)
                    local_notes.write_bytes(b"local-notes")

                    engine_a.sync_local_paths(["/NewDir/notes.txt"])

                    # Next sync_from_remote() MUST discover and download /NewDir/remote_sibling.txt!
                    self.assertTrue(
                        engine_a.sync_from_remote(),
                        f"Root ETag was refreshed despite HTTP 412 after _ensure_remote_dir_chain ({policy})!",
                    )
                    sib = cfg_a.local_dir / "NewDir" / "remote_sibling.txt"
                    self.assertTrue(
                        sib.is_file(),
                        f"Remote sibling /NewDir/remote_sibling.txt was never downloaded ({policy}); "
                        "either root ETag was refreshed or /NewDir was prematurely upserted with remote ETag and pruned!",
                    )
                    self.assertEqual(sib.read_bytes(), b"remote-only-sibling")
                finally:
                    client_a.close()
                    state_a.close()

        # Subtest B: Multi-file sync_local_paths batch (clean upload + HTTP 412) masks sibling
        with self.subTest(case="batch_clean_upload_plus_412_masks_sibling"):
            self.client.server_put_file("/Docs/shared.txt", b"v1")
            self.client.server_put_file("/Docs/sibling.txt", b"sib-v1")
            self.client.server_put_file("/Finance/budget.txt", b"fin-v1")
            self.engine.sync_from_remote()
            self.engine._suppressed_paths.clear()

            # Remote modifies both /Docs/shared.txt and /Docs/sibling.txt
            self.client.server_put_file("/Docs/shared.txt", b"remote-shared-v2")
            self.client.server_put_file("/Docs/sibling.txt", b"remote-sib-v2")

            # Local modifies /Finance/budget.txt (clean upload) and /Docs/shared.txt (will 412) in same batch
            local_fin = self.local_dir / "Finance" / "budget.txt"
            local_fin.write_bytes(b"local-fin-v2")
            os.utime(local_fin, (1700030000.0, 1700030000.0))

            local_shared = self.local_dir / "Docs" / "shared.txt"
            local_shared.write_bytes(b"local-shared-v2")
            os.utime(local_shared, (1700030000.0, 1700030000.0))

            self.engine.sync_local_paths(["/Finance/budget.txt", "/Docs/shared.txt"])

            # Because a 412 occurred in the batch, root ETag MUST NOT have been refreshed to hide sibling.txt!
            self.assertTrue(
                self.engine.sync_from_remote(),
                "Root ETag was refreshed after a batch containing HTTP 412, masking /Docs/sibling.txt!",
            )
            self.assertEqual(
                (self.local_dir / "Docs" / "sibling.txt").read_bytes(),
                b"remote-sib-v2",
            )

        # Subtest C: reconcile_local_untracked batch (clean upload + HTTP 412 on delete) masks sibling
        with self.subTest(case="reconcile_batch_clean_upload_plus_delete_412_masks_sibling"):
            self.client.server_put_file("/Work/delme.txt", b"v1")
            self.client.server_put_file("/Work/other.txt", b"other-v1")
            self.engine.sync_from_remote()
            self.engine._suppressed_paths.clear()

            # Remote edits both /Work/delme.txt and /Work/other.txt
            self.client.server_put_file("/Work/delme.txt", b"remote-delme-v2")
            self.client.server_put_file("/Work/other.txt", b"remote-other-v2")

            # Offline local: add new file in /Finance AND delete /Work/delme.txt
            (self.local_dir / "Finance" / "offline_new.txt").write_bytes(b"offline-added")
            (self.local_dir / "Work" / "delme.txt").unlink()

            self.engine.reconcile_local_untracked()

            # /Work/delme.txt must be restored AND next sync_from_remote() must pull /Work/other.txt!
            self.assertEqual((self.local_dir / "Work" / "delme.txt").read_bytes(), b"remote-delme-v2")
            self.assertTrue(
                self.engine.sync_from_remote(),
                "Root ETag was refreshed during reconcile_local_untracked despite delete HTTP 412!",
            )
            self.assertEqual(
                (self.local_dir / "Work" / "other.txt").read_bytes(),
                b"remote-other-v2",
            )

    def test_bug_conflict_download_or_dir_sync_failure_leaves_conflict_copy_suppressed_and_stats_missing(
        self,
    ) -> None:
        """
        BUG EXPOSURE (engine.py:516-529, 879-895):
        1. In `_resolve_conflict()` (keep_both), if `_download_remote_file()` fails after
           creating & suppressing `conflict_local`, `conflict_rel` is never unsuppressed.
        2. In `_handle_upload_precondition_failed()` when remote replaced a file with a directory:
           - If `_sync_remote_directory()` fails with 503, `conflict_rel` is left suppressed.
           - When it succeeds, `stats.conflicts_resolved` is never incremented!
        """
        # Part 1: _resolve_conflict download failure leaves conflict_rel suppressed
        with self.subTest(case="resolve_conflict_download_error_unsuppresses"):
            self.client.server_put_file("/Docs/a.txt", b"v1")
            self.engine.sync_from_remote()

            self.client.server_put_file("/Docs/a.txt", b"remote-v2")
            local_a = self.local_dir / "Docs" / "a.txt"
            local_a.write_bytes(b"local-v2")
            os.utime(local_a, (1700040000.0, 1700040000.0))

            fixed_now = dt.datetime(2026, 6, 2, 10, 0, 0, tzinfo=dt.timezone.utc)
            expected_conflict_rel = "/Docs/a (conflict 20260602-100000).txt"
            with (
                patch("owncloud_sync.engine.dt.datetime") as mock_dt,
                patch.object(
                    self.client,
                    "download_file",
                    side_effect=WebDAVProtocolError("Download checksum mismatch"),
                ),
            ):
                mock_dt.now.return_value = fixed_now
                with self.assertRaises(WebDAVProtocolError):
                    self.engine.sync_from_remote()

            self.assertFalse(
                self.engine.is_local_path_suppressed(expected_conflict_rel),
                "Failed download in _resolve_conflict left conflict copy permanently suppressed!",
            )

        # Part 2a: Remote replaced file with dir during 412 -> failure leaves conflict suppressed
        with self.subTest(case="file_replaced_by_dir_sync_error_unsuppresses"):
            self.client.server_put_file("/Docs/replaced.txt", b"orig-file")
            self.engine.sync_from_remote()
            self.engine._suppressed_paths.clear()

            # Remote replaces /Docs/replaced.txt with a directory containing inner.txt
            self.client.server_delete("/Docs/replaced.txt")
            self.client.server_put_file("/Docs/replaced.txt/inner.txt", b"inside-dir")

            # Local modifies /Docs/replaced.txt as a file and pushes via sync_local_paths
            local_rep = self.local_dir / "Docs" / "replaced.txt"
            local_rep.write_bytes(b"local-file-edit-before-dir-replace")
            os.utime(local_rep, (1700041000.0, 1700041000.0))

            err_resp = requests.Response()
            err_resp.status_code = 503
            fixed_now_2 = dt.datetime(2026, 6, 2, 11, 0, 0, tzinfo=dt.timezone.utc)
            expected_rep_conflict = "/Docs/replaced (conflict 20260602-110000).txt"
            with (
                patch("owncloud_sync.engine.dt.datetime") as mock_dt,
                patch.object(
                    self.client,
                    "propfind_depth1",
                    side_effect=requests.HTTPError("503", response=err_resp),
                ),
            ):
                mock_dt.now.return_value = fixed_now_2
                with self.assertRaises(requests.HTTPError):
                    self.engine.sync_local_paths(["/Docs/replaced.txt"])

            self.assertFalse(
                self.engine.is_local_path_suppressed(expected_rep_conflict),
                "Failed _sync_remote_directory during file->dir 412 left conflict copy suppressed!",
            )

        # Part 2b: Succeed on fresh file->dir 412 conflict -> stats.conflicts_resolved must increment!
        with self.subTest(case="file_replaced_by_dir_increments_conflicts_resolved"):
            self.client.server_put_file("/Docs/replaced2.txt", b"orig-file-2")
            self.engine.sync_from_remote()
            self.engine._suppressed_paths.clear()

            self.client.server_delete("/Docs/replaced2.txt")
            self.client.server_put_file("/Docs/replaced2.txt/child.txt", b"dir-child")
            local_rep2 = self.local_dir / "Docs" / "replaced2.txt"
            local_rep2.write_bytes(b"local-file-2-edit")
            os.utime(local_rep2, (1700042000.0, 1700042000.0))

            before_conflicts = self.engine.stats.conflicts_resolved
            self.engine.sync_local_paths(["/Docs/replaced2.txt"])
            self.assertEqual(
                self.engine.stats.conflicts_resolved,
                before_conflicts + 1,
                "File-replaced-by-directory HTTP 412 conflict did not increment stats.conflicts_resolved!",
            )

    def test_bug_reconcile_remote_file_links_zero_byte_local_when_remote_size_unknown(self) -> None:
        """
        BUG EXPOSURE (engine.py:363-372): `_reconcile_remote_file()` checks
        `if stat.st_size == remote_item.size:` without checking `remote_item.size_known`.
        On reconnect (`stored is None`), if PROPFIND omitted `oc:size`/`d:getcontentlength`
        (`size_known=False, size=0, checksum=None`), a 0-byte local placeholder with matching
        mtime is falsely linked as identical and the non-empty remote file is never downloaded!
        """
        remote_mtime = 1700050000.0
        self.client.server_put_file("/Docs/report.bin", b"real-non-empty-remote-payload", mtime=remote_mtime)

        # Pre-populate a 0-byte local placeholder with matching mtime (fresh StateDB -> stored is None)
        local_report = self.local_dir / "Docs" / "report.bin"
        local_report.parent.mkdir(parents=True, exist_ok=True)
        local_report.write_bytes(b"")
        os.utime(local_report, (remote_mtime, remote_mtime))

        # Simulate a server PROPFIND Depth:1 that omitted oc:size, d:getcontentlength, and oc:checksums
        orig_d1 = self.client.propfind_depth1

        def d1_without_size_or_checksum(rel_path: str = "/"):
            target, children = orig_d1(rel_path)
            for child in children:
                if child.rel_path == "/Docs/report.bin":
                    child.size = 0
                    child.size_known = False
                    child.checksum = None
            return target, children

        with patch.object(self.client, "propfind_depth1", side_effect=d1_without_size_or_checksum):
            self.engine.sync_from_remote()

        self.assertEqual(
            self.engine.stats.files_linked_existing,
            0,
            "DATA CORRUPTION: 0-byte local file was falsely linked to non-empty remote file with size_known=False!",
        )
        self.assertEqual(
            local_report.read_bytes(),
            b"real-non-empty-remote-payload",
            "Remote payload was never downloaded because size_known=False defaulted size to 0!",
        )

    def test_mass_deletion_circuit_breaker_wildcards_dilution_min_threshold_and_download_only(
        self,
    ) -> None:
        # 1. Below min_tracked_files_for_delete_guard (19 < 20): deleting all 19 is allowed
        for i in range(19):
            self.client.server_put_file(f"/Small/s{i}.txt", f"s{i}".encode())
        self.engine.sync_from_remote()
        self.client.server_delete("/Small")
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.state.count_entries()[1], 0)

        # 2. SQLite LIKE wildcards ('_', '%') in directory names must not inflate count_files_in_subtree
        for i in range(5):
            self.client.server_put_file(f"/Dir_1/a{i}.txt", b"a")
        for i in range(15):
            self.client.server_put_file(f"/DirA1/b{i}.txt", b"b")
        for i in range(5):
            self.client.server_put_file(f"/100%_Keep/c{i}.txt", b"c")
        self.engine.sync_from_remote()
        self.assertEqual(self.state.count_files_in_subtree("/Dir_1"), 5)
        self.assertEqual(self.state.count_files_in_subtree("/DirA1"), 15)
        self.assertEqual(self.state.count_files_in_subtree("/100%_Keep"), 5)
        self.assertEqual(self.state.count_files_in_subtree("/"), 25)

        # Deleting /Dir_1 is 5/25 = 20% < 50% -> must succeed without false wildcard trip!
        self.client.server_delete("/Dir_1")
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.state.count_entries()[1], 20)

        # 3. Newly added files in the same sync pass must NOT dilute tracked_files_before (20)!
        # Delete 10 of 20 (/DirA1/b0..b9 = 50% of 20) AND add 25 brand-new files in /BrandNew
        for i in range(10):
            self.client.server_delete(f"/DirA1/b{i}.txt")
        for i in range(25):
            self.client.server_put_file(f"/BrandNew/n{i}.txt", b"new")

        with self.assertRaisesRegex(WebDAVProtocolError, "circuit breaker"):
            self.engine.sync_from_remote()
        for i in range(10):
            self.assertTrue((self.local_dir / "DirA1" / f"b{i}.txt").is_file())

        # 4. download_only mode is ALSO protected by the mass-deletion circuit breaker
        cfg_dl = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.base / "dl_guard",
            state_db_path=self.base / "dl_guard_state" / "state.db",
            sync_direction="download_only",
        )
        state_dl = StateDB(cfg_dl.state_db_path)
        client_dl = FakeOwnCloudWebDAVClient(cfg_dl)
        engine_dl = SyncEngine(cfg_dl, state_dl, client_dl)
        try:
            for i in range(20):
                client_dl.server_put_file(f"/Mirror/m{i}.txt", b"m")
            engine_dl.sync_from_remote()
            client_dl.server_delete("/Mirror")
            with self.assertRaisesRegex(WebDAVProtocolError, "circuit breaker"):
                engine_dl.sync_from_remote()
            for i in range(20):
                self.assertTrue((cfg_dl.local_dir / "Mirror" / f"m{i}.txt").is_file())
        finally:
            client_dl.close()
            state_dl.close()

    def test_if_match_412_identical_checksum_deleted_remote_dir_delete_and_policies(self) -> None:
        # 1. Identical content edited on both sides -> 412 links in-place without conflict copy!
        self.client.server_put_file("/Docs/same.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        self.client.server_put_file("/Docs/same.txt", b"identical-v2")
        local_same = self.local_dir / "Docs" / "same.txt"
        local_same.write_bytes(b"identical-v2")
        os.utime(local_same, (1700060000.0, 1700060000.0))

        self.engine.sync_local_paths(["/Docs/same.txt"])
        self.assertEqual(self.engine.stats.files_linked_existing, 1)
        self.assertEqual(self.engine.stats.conflicts_resolved, 0)
        self.assertEqual(list((self.local_dir / "Docs").glob("*conflict*")), [])

        # 2. Remote deleted file right before conditional upload -> 412 -> propfind returns None -> re-uploads safely
        self.client.server_put_file("/Docs/raced_del.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        self.client.server_delete("/Docs/raced_del.txt")
        local_rd = self.local_dir / "Docs" / "raced_del.txt"
        local_rd.write_bytes(b"local-survives-remote-delete")
        os.utime(local_rd, (1700061000.0, 1700061000.0))

        self.engine.sync_local_paths(["/Docs/raced_del.txt"])
        self.assertIn("/Docs/raced_del.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/Docs/raced_del.txt"].content, b"local-survives-remote-delete")

        # 3. Local directory deletion hits 412 because remote edited a nested file -> restores entire dir!
        self.client.server_put_file("/Proj/Sub/keep.txt", b"sub-v1")
        self.client.server_put_file("/Proj/main.txt", b"main-v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        self.client.server_put_file("/Proj/main.txt", b"main-remote-v2")
        shutil.rmtree(self.local_dir / "Proj")
        self.engine.sync_local_paths(["/Proj"])

        self.assertIn("/Proj/main.txt", self.client.nodes)
        self.assertEqual((self.local_dir / "Proj" / "main.txt").read_bytes(), b"main-remote-v2")
        self.assertEqual((self.local_dir / "Proj" / "Sub" / "keep.txt").read_bytes(), b"sub-v1")

        # 4. Local deletion gets 412 on strict RFC server when remote file was ALREADY deleted -> cleans up StateDB
        self.client.server_put_file("/Docs/gone.txt", b"bye")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        self.client.server_delete("/Docs/gone.txt")
        (self.local_dir / "Docs" / "gone.txt").unlink()
        orig_delete = self.client.delete

        def strict_412_on_missing(rel_path: str, *, if_match: str | None = None) -> None:
            if rel_path == "/Docs/gone.txt" and if_match:
                self.client._raise_412(rel_path)
            return orig_delete(rel_path, if_match=if_match)

        with patch.object(self.client, "delete", side_effect=strict_412_on_missing):
            self.engine.sync_local_paths(["/Docs/gone.txt"])
        self.assertIsNone(self.state.get("/Docs/gone.txt"))

        # 5. Clean two-way conditional upload + delete preserve zero-churn invariant afterward
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()
        f_clean = self.local_dir / "Docs" / "same.txt"
        f_clean.write_bytes(b"clean-v3")
        os.utime(f_clean, (1700062000.0, 1700062000.0))
        self.engine.sync_local_paths(["/Docs/same.txt"])

        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests, d0_before + 1)
        self.assertEqual(self.client.depth1_requests, d1_before)

    def test_if_match_412_with_local_wins_and_remote_wins_policies(self) -> None:
        for policy in ("local_wins", "remote_wins"):
            with self.subTest(conflict_policy=policy):
                cfg = SyncConfig(
                    owncloud_url="https://owncloud.example.com",
                    username="nasuser",
                    password="pw",
                    local_dir=self.base / f"pol_{policy}",
                    state_db_path=self.base / f"pol_state_{policy}" / "state.db",
                    conflict_policy=policy,
                )
                state = StateDB(cfg.state_db_path)
                client = FakeOwnCloudWebDAVClient(cfg)
                engine = SyncEngine(cfg, state, client)
                try:
                    client.server_put_file("/Docs/f.txt", b"v1")
                    engine.sync_from_remote()
                    engine._suppressed_paths.clear()

                    client.server_put_file("/Docs/f.txt", b"remote-v2")
                    lf = cfg.local_dir / "Docs" / "f.txt"
                    lf.write_bytes(b"local-v2")
                    os.utime(lf, (1700070000.0, 1700070000.0))

                    engine.sync_local_paths(["/Docs/f.txt"])
                    if policy == "local_wins":
                        self.assertEqual(client.nodes["/Docs/f.txt"].content, b"local-v2")
                        self.assertEqual(lf.read_bytes(), b"local-v2")
                    else:
                        self.assertEqual(client.nodes["/Docs/f.txt"].content, b"remote-v2")
                        self.assertEqual(lf.read_bytes(), b"remote-v2")
                    self.assertEqual(list((cfg.local_dir / "Docs").glob("*conflict*")), [])
                finally:
                    client.close()
                    state.close()

    def test_upload_conflict_copy_uuid_fallback_preserves_all_20_remote_copies_and_unsuppresses_on_error(
        self,
    ) -> None:
        """
        When 20 sequential remote conflict copies already exist in the exact same second,
        _upload_conflict_copy() falls back to a random UUID suffix with If-None-Match: *
        (never overwriting remote), and unsuppresses the final UUID path if upload fails.
        """
        self.client.server_put_file("/Notes/todo.txt", b"remote-v1")
        self.engine.sync_from_remote()

        fixed_now = dt.datetime(2026, 6, 3, 12, 0, 0, tzinfo=dt.timezone.utc)
        ts = "20260603-120000"

        # Seed 20 remote conflict copies (indices 1..20)
        for idx in range(1, 21):
            suffix = "" if idx == 1 else f" {idx}"
            self.client.server_put_file(
                f"/Notes/todo (conflict {ts}{suffix}).txt",
                f"remote-copy-{idx}".encode(),
            )

        # Trigger conflict via sync_local_paths (412)
        self.engine._suppressed_paths.clear()
        self.client.server_put_file("/Notes/todo.txt", b"remote-v2")
        local_todo = self.local_dir / "Notes" / "todo.txt"
        local_todo.write_bytes(b"local-21st-conflict")
        os.utime(local_todo, (1700080000.0, 1700080000.0))

        with patch("owncloud_sync.engine.dt.datetime") as mock_dt:
            mock_dt.now.return_value = fixed_now
            self.engine.sync_local_paths(["/Notes/todo.txt"])

        # All 20 remote copies MUST survive untouched!
        for idx in range(1, 21):
            suffix = "" if idx == 1 else f" {idx}"
            key = f"/Notes/todo (conflict {ts}{suffix}).txt"
            self.assertEqual(self.client.nodes[key].content, f"remote-copy-{idx}".encode())

        # A 21st UUID-suffixed conflict copy must exist both locally and remotely
        uuid_copies = [
            p
            for p in (self.local_dir / "Notes").iterdir()
            if p.name.startswith(f"todo (conflict {ts} ")
            and p.name != f"todo (conflict {ts}).txt"
        ]
        self.assertEqual(len(uuid_copies), 1)
        self.assertEqual(uuid_copies[0].read_bytes(), b"local-21st-conflict")
        uuid_rel = f"/Notes/{uuid_copies[0].name}"
        self.assertIn(uuid_rel, self.client.nodes)
        self.assertEqual(self.client.nodes[uuid_rel].content, b"local-21st-conflict")

        # Now verify UUID fallback unsuppresses the final UUID path if the fallback PUT itself fails (e.g. 503)
        self.engine._suppressed_paths.clear()
        self.client.server_put_file("/Notes/todo.txt", b"remote-v3")
        local_todo.write_bytes(b"local-22nd-fails-uuid-put")
        os.utime(local_todo, (1700080100.0, 1700080100.0))

        orig_upload = self.client.upload_file
        err_resp = requests.Response()
        err_resp.status_code = 503

        def fail_on_uuid_put(rel_path: str, local_source: Path, **kwargs):
            # Fail only once we reach the 8-hex UUID fallback filename (not the sequential 1..20 copies)
            if f"(conflict {ts} " in rel_path:
                tail = rel_path.rsplit(" ", 1)[1].removesuffix(").txt")
                if len(tail) == 8:
                    raise requests.HTTPError("503", response=err_resp)
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            patch("owncloud_sync.engine.dt.datetime") as mock_dt,
            patch.object(self.client, "upload_file", side_effect=fail_on_uuid_put),
        ):
            mock_dt.now.return_value = fixed_now
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths(["/Notes/todo.txt"])

        new_uuid_copies = [
            p
            for p in (self.local_dir / "Notes").iterdir()
            if p.name.startswith(f"todo (conflict {ts} ") and p.name != uuid_copies[0].name
        ]
        self.assertEqual(len(new_uuid_copies), 1)
        failed_uuid_rel = f"/Notes/{new_uuid_copies[0].name}"
        self.assertFalse(
            self.engine.is_local_path_suppressed(failed_uuid_rel),
            "Failed UUID conflict fallback upload must unsuppress the UUID conflict path!",
        )

    def test_size_known_false_with_valid_vs_unsupported_checksum_in_reconcile_and_412(self) -> None:
        """
        Verify size_known=False behavior in both _reconcile_remote_file() and
        _handle_upload_precondition_failed():
        - Valid matching checksum links in-place without transfer/conflict.
        - Unsupported or missing checksum does NOT falsely link.
        """
        payload = b"identical-content-when-size-omitted"
        valid_sha1 = f"SHA1:{hashlib.sha1(payload).hexdigest()}"

        # 1. _reconcile_remote_file: size_known=False + valid checksum -> links without GET
        self.client.server_put_file("/Docs/link_ok.txt", payload, mtime=1700090000.0)
        local_ok = self.local_dir / "Docs" / "link_ok.txt"
        local_ok.parent.mkdir(parents=True, exist_ok=True)
        local_ok.write_bytes(payload)
        os.utime(local_ok, (1700090000.0, 1700090000.0))

        # 2. _reconcile_remote_file: size_known=False + unsupported checksum -> must NOT link
        self.client.server_put_file("/Docs/bad_algo.txt", b"real-remote-data", mtime=1700090000.0)
        local_bad = self.local_dir / "Docs" / "bad_algo.txt"
        local_bad.write_bytes(b"")
        os.utime(local_bad, (1700090000.0, 1700090000.0))

        orig_d1 = self.client.propfind_depth1

        def patched_d1(rel_path: str = "/"):
            target, children = orig_d1(rel_path)
            for child in children:
                if child.rel_path == "/Docs/link_ok.txt":
                    child.size = 0
                    child.size_known = False
                    child.checksum = valid_sha1
                elif child.rel_path == "/Docs/bad_algo.txt":
                    child.size = 0
                    child.size_known = False
                    child.checksum = "UNKNOWNALGO:deadbeef"
            return target, children

        gets_before = self.client.get_requests
        with patch.object(self.client, "propfind_depth1", side_effect=patched_d1):
            self.engine.sync_from_remote()

        self.assertEqual(self.engine.stats.files_linked_existing, 1)
        self.assertEqual(self.client.get_requests, gets_before + 1)
        self.assertEqual(local_bad.read_bytes(), b"real-remote-data")

        # 3. _handle_upload_precondition_failed: size_known=False + valid checksum -> links on 412
        self.engine._suppressed_paths.clear()
        payload_v2 = b"same-both-sides-v2"
        self.client.server_put_file("/Docs/link_ok.txt", payload_v2)
        local_ok.write_bytes(payload_v2)
        os.utime(local_ok, (1700091000.0, 1700091000.0))

        orig_d0 = self.client.propfind_depth0

        def d0_size_unknown(rel_path: str = "/"):
            item = orig_d0(rel_path)
            if item is not None and item.rel_path == "/Docs/link_ok.txt":
                item.size = 0
                item.size_known = False
            return item

        conflicts_before = self.engine.stats.conflicts_resolved
        with patch.object(self.client, "propfind_depth0", side_effect=d0_size_unknown):
            self.engine.sync_local_paths(["/Docs/link_ok.txt"])

        self.assertEqual(self.engine.stats.files_linked_existing, 2)
        self.assertEqual(self.engine.stats.conflicts_resolved, conflicts_before)

    def test_download_remote_file_unsuppresses_on_error_and_sync_from_remote_412_preserves_siblings(
        self,
    ) -> None:
        # 1. _download_remote_file() must unsuppress path if download_file raises
        self.client.server_put_file("/Docs/fail_dl.txt", b"remote-body")
        with patch.object(
            self.client,
            "download_file",
            side_effect=WebDAVProtocolError("Truncated download"),
        ):
            with self.assertRaises(WebDAVProtocolError):
                self.engine.sync_from_remote()
        self.assertFalse(
            self.engine.is_local_path_suppressed("/Docs/fail_dl.txt"),
            "_download_remote_file left path suppressed after download error!",
        )

        # 2. HTTP 412 during _reconcile_remote_file() inside sync_from_remote() must NOT mask remote siblings
        self.client.server_put_file("/Work/a.txt", b"a-v1")
        self.client.server_put_file("/Work/b.txt", b"b-v1")
        self.client.server_put_file("/Work/c.txt", b"c-v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote edits a.txt (triggering scan of /Work); local modifies b.txt
        self.client.server_put_file("/Work/a.txt", b"a-v2")
        local_b = self.local_dir / "Work" / "b.txt"
        local_b.write_bytes(b"b-local-v2")
        os.utime(local_b, (1700095000.0, 1700095000.0))

        # Inject a concurrent remote edit to BOTH b.txt and c.txt right before b.txt's conditional PUT
        orig_upload = self.client.upload_file
        injected = False

        def race_before_b_upload(rel_path: str, local_source: Path, **kwargs):
            nonlocal injected
            if rel_path == "/Work/b.txt" and not injected:
                injected = True
                self.client.server_put_file("/Work/b.txt", b"b-remote-race-v2")
                self.client.server_put_file("/Work/c.txt", b"c-remote-race-v2")
            return orig_upload(rel_path, local_source, **kwargs)

        with patch.object(self.client, "upload_file", side_effect=race_before_b_upload):
            self.engine.sync_from_remote()

        # Next sync_from_remote() MUST discover and pull /Work/c.txt!
        self.assertTrue(
            self.engine.sync_from_remote(),
            "Root ETag masked concurrent remote edit to /Work/c.txt after 412 during sync_from_remote!",
        )
        self.assertEqual((self.local_dir / "Work" / "c.txt").read_bytes(), b"c-remote-race-v2")
        self.assertEqual((self.local_dir / "Work" / "b.txt").read_bytes(), b"b-remote-race-v2")

    def test_bug_upload_conflict_copy_412_during_sync_from_remote_masks_other_clients_conflict_copy(
        self,
    ) -> None:
        """
        BUG EXPOSURE (engine.py:477-500, 213-217): During `sync_from_remote()`, if `_upload_conflict_copy()`
        receives HTTP 412 (proving another client concurrently uploaded a conflict copy with the same name
        after `propfind_depth1()` ran), `_upload_conflict_copy()` retries with index 2 and STILL adds the
        parent directory to `_remote_walk_uploaded_parents` without setting `_batch_had_precondition_failure=True`.
        `_refresh_ancestor_etags()` then updates both the parent dir and '/' ETags in StateDB to the server's
        post-upload ETags — permanently masking the other client's remote conflict copy from future syncs!
        """
        self.client.server_put_file("/Docs/shared.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote edits shared.txt AND local edits shared.txt -> sync_from_remote() will resolve conflict
        self.client.server_put_file("/Docs/shared.txt", b"remote-v2")
        local_shared = self.local_dir / "Docs" / "shared.txt"
        local_shared.write_bytes(b"nas-local-v2")
        os.utime(local_shared, (1700096000.0, 1700096000.0))

        fixed_now = dt.datetime(2026, 6, 4, 12, 0, 0, tzinfo=dt.timezone.utc)
        ts = "20260604-120000"
        other_conflict_rel = f"/Docs/shared (conflict {ts}).txt"

        # Simulate another client concurrently uploading the exact same conflict filename
        # AFTER propfind_depth1("/Docs") completed and right before our conflict copy PUT
        orig_upload = self.client.upload_file
        raced = False

        def race_other_client_conflict_copy(rel_path: str, local_source: Path, **kwargs):
            nonlocal raced
            if rel_path == other_conflict_rel and not raced:
                raced = True
                self.client.server_put_file(other_conflict_rel, b"other-client-conflict-copy")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            patch("owncloud_sync.engine.dt.datetime") as mock_dt,
            patch.object(self.client, "upload_file", side_effect=race_other_client_conflict_copy),
        ):
            mock_dt.now.return_value = fixed_now
            self.engine.sync_from_remote()

        # Our conflict copy should have landed at index 2 on remote
        self.assertIn(f"/Docs/shared (conflict {ts} 2).txt", self.client.nodes)

        # Next sync_from_remote() MUST NOT skip! It MUST discover and download the other client's conflict copy!
        self.assertTrue(
            self.engine.sync_from_remote(),
            "Root ETag was refreshed despite HTTP 412 in _upload_conflict_copy(), permanently masking other client's conflict copy!",
        )
        other_local = self.local_dir / "Docs" / f"shared (conflict {ts}).txt"
        self.assertTrue(
            other_local.is_file(),
            "Other client's conflict copy was permanently masked and never downloaded to NAS!",
        )
        self.assertEqual(other_local.read_bytes(), b"other-client-conflict-copy")

    def test_bug_delete_412_dir_replaced_by_file_leaves_orphaned_children_in_state_db(self) -> None:
        """
        BUG EXPOSURE (engine.py:1066-1068): In `_delete_remote_for_local_removal()`, when a locally
        deleted directory (`stored.is_dir == True`) hits HTTP 412 because remote concurrently replaced
        that directory with a regular file of the same name, `_download_remote_file()` is called
        without first removing the directory's old child rows via `self.state.remove_subtree(rel_path)`.
        Those orphaned child rows stay in StateDB forever (corrupting file counts and causing
        spurious remote DELETE requests during `reconcile_local_untracked()`).
        """
        # Subtest 1: sync_local_paths(["/ArchiveA"]) leaves orphaned child rows permanently in StateDB
        with self.subTest(case="sync_local_paths_leaves_orphaned_state_rows"):
            self.client.server_put_file("/ArchiveA/a.txt", b"old-a")
            self.client.server_put_file("/ArchiveA/Sub/b.txt", b"old-b")
            self.engine.sync_from_remote()
            self.engine._suppressed_paths.clear()

            self.client.server_delete("/ArchiveA")
            self.client.server_put_file("/ArchiveA", b"remote-file-A")
            shutil.rmtree(self.local_dir / "ArchiveA")

            self.engine.sync_local_paths(["/ArchiveA"])
            self.assertTrue((self.local_dir / "ArchiveA").is_file())
            self.assertEqual((self.local_dir / "ArchiveA").read_bytes(), b"remote-file-A")
            self.assertIsNone(
                self.state.get("/ArchiveA/a.txt"),
                "Orphaned child /ArchiveA/a.txt remained in StateDB after dir->file 412 replacement!",
            )
            self.assertIsNone(
                self.state.get("/ArchiveA/Sub/b.txt"),
                "Orphaned grandchild /ArchiveA/Sub/b.txt remained in StateDB after dir->file 412 replacement!",
            )

        # Subtest 2: reconcile_local_untracked() fires spurious DELETEs for the orphaned children
        with self.subTest(case="reconcile_local_untracked_sends_spurious_deletes"):
            self.client.server_put_file("/ArchiveB/x.txt", b"old-x")
            self.client.server_put_file("/ArchiveB/Sub/y.txt", b"old-y")
            self.engine.sync_from_remote()
            self.engine._suppressed_paths.clear()

            self.client.server_delete("/ArchiveB")
            self.client.server_put_file("/ArchiveB", b"remote-file-B")
            shutil.rmtree(self.local_dir / "ArchiveB")

            deletes_before = self.client.delete_requests
            self.engine.reconcile_local_untracked()

            self.assertTrue((self.local_dir / "ArchiveB").is_file())
            self.assertEqual((self.local_dir / "ArchiveB").read_bytes(), b"remote-file-B")
            self.assertIsNone(self.state.get("/ArchiveB/x.txt"))
            self.assertIsNone(self.state.get("/ArchiveB/Sub/y.txt"))
            self.assertEqual(
                self.client.delete_requests,
                deletes_before + 1,
                "Spurious DELETE requests were sent for orphaned children of a directory replaced by a file!",
            )


if __name__ == "__main__":
    unittest.main()
