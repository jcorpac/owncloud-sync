from __future__ import annotations

import os
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests
from watchdog.events import DirMovedEvent, FileDeletedEvent, FileMovedEvent, generate_sub_moved_events

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher, _DebounceHandler
from tests._fakes import FakeOwnCloudWebDAVClient
from tests._fixtures import SyncEngineTestCase
from tests._helpers import make_http_error as _http_error


class RenamesAndMovesEngineTest(SyncEngineTestCase):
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


if __name__ == "__main__":
    unittest.main()
