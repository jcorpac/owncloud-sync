from __future__ import annotations

import os
import shutil
import unittest
from pathlib import Path
from unittest.mock import patch

from owncloud_sync.webdav import OwnCloudWebDAVClient
from tests._fixtures import DaemonResilienceTestCase, SeededEngineTestCase, SyncEngineTestCase


class ZeroChurnAndCoreSeededTest(SeededEngineTestCase):
    def test_idle_checks_make_zero_depth1_folder_scans(self) -> None:
        # 1. Initial sync downloads all 4 files
        changed = self.engine.sync_from_remote()
        self.assertTrue(changed)
        self.assertEqual(self.engine.stats.files_downloaded, 4)

        initial_depth1 = self.client.depth1_requests
        initial_depth0 = self.client.depth0_requests

        # 2. Run 10 consecutive remote checks with no changes on the server
        for _ in range(10):
            changed = self.engine.sync_from_remote()
            self.assertFalse(changed)

        # Verify ZERO Depth:1 folder scans occurred during all 10 checks!
        self.assertEqual(self.client.depth1_requests, initial_depth1)
        self.assertEqual(self.client.depth0_requests, initial_depth0 + 10)
        self.assertEqual(self.engine.stats.skipped_unchanged_roots, 10)

    def test_single_deep_file_change_prunes_all_unchanged_branches(self) -> None:
        self.engine.sync_from_remote()
        before_depth1 = self.client.depth1_requests

        # Modify ONLY /Marketing/2026/Q4/deck.pptx on the remote server
        self.client.server_put_file("/Marketing/2026/Q4/deck.pptx", b"slides-v2-updated")

        changed = self.engine.sync_from_remote()
        self.assertTrue(changed)

        # Only 4 directories on the dirty path (/, /Marketing, /Marketing/2026, /Marketing/2026/Q4)
        # should be scanned with Depth:1. /Engineering and /Finance must be completely pruned!
        scans_for_update = self.client.depth1_requests - before_depth1
        self.assertEqual(scans_for_update, 4)
        self.assertGreaterEqual(self.engine.stats.pruned_unchanged_dirs, 2)
        self.assertEqual(
            (self.local_dir / "Marketing" / "2026" / "Q4" / "deck.pptx").read_bytes(),
            b"slides-v2-updated",
        )

    def test_local_inotify_push_refreshes_ancestor_etags_preventing_rescan(self) -> None:
        self.engine.sync_from_remote()

        # Create a new file locally on the Synology NAS
        new_local_file = self.local_dir / "Engineering" / "Backend" / "models.py"
        new_local_file.write_bytes(b"class User: pass")

        pushed = self.engine.sync_local_paths(["/Engineering/Backend/models.py"])
        self.assertEqual(pushed, 1)
        self.assertEqual(self.client.nodes["/Engineering/Backend/models.py"].content, b"class User: pass")

        # Now run a remote check: because sync_local_paths refreshed ancestor ETags up to '/',
        # the root ETag already matches state.db -> ZERO Depth:1 scans should happen!
        before_depth1 = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(changed)
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_synology_eadir_and_recycle_are_ignored(self) -> None:
        self.engine.sync_from_remote()

        eadir_file = self.local_dir / "@eaDir" / "thumb.jpg"
        eadir_file.parent.mkdir(parents=True, exist_ok=True)
        eadir_file.write_bytes(b"synology-thumbnail")

        recycle_file = self.local_dir / "#recycle" / "deleted.txt"
        recycle_file.parent.mkdir(parents=True, exist_ok=True)
        recycle_file.write_bytes(b"trash")

        pushed = self.engine.sync_local_paths(["/@eaDir/thumb.jpg", "/#recycle/deleted.txt"])
        self.assertEqual(pushed, 0)
        self.assertNotIn("/@eaDir/thumb.jpg", self.client.nodes)
        self.assertNotIn("/#recycle/deleted.txt", self.client.nodes)

    def test_remote_deletion_removes_local_file_and_state(self) -> None:
        self.engine.sync_from_remote()
        target_local = self.local_dir / "Engineering" / "Frontend" / "app.ts"
        self.assertTrue(target_local.exists())

        self.client.server_delete("/Engineering/Frontend/app.ts")
        changed = self.engine.sync_from_remote()
        self.assertTrue(changed)
        self.assertFalse(target_local.exists())
        self.assertIsNone(self.state.get("/Engineering/Frontend/app.ts"))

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

    def test_remote_directory_deletion_preserves_locally_modified_nested_file(self) -> None:
        """
        Data-loss prevention: If a directory (/Engineering) is deleted on the remote
        server, but a nested file (/Engineering/Backend/api.py) was modified locally
        on the NAS prior to sync, sync_from_remote() MUST NOT wipe out the locally
        modified file via shutil.rmtree(). It must preserve and re-upload the modified
        file while deleting unmodified siblings (/Engineering/Frontend/app.ts), and
        refresh ancestor ETags so the next sync_from_remote() performs 0 Depth:1 scans.
        """
        self.engine.sync_from_remote()

        # Remote deletes entire /Engineering folder tree
        self.client.server_delete("/Engineering")

        # Meanwhile on the NAS, the user modified /Engineering/Backend/api.py
        local_api = self.local_dir / "Engineering" / "Backend" / "api.py"
        local_api.write_bytes(b"print('critical unsynced local work')")

        self.engine.sync_from_remote()

        # Unmodified sibling must be removed locally
        self.assertFalse(
            (self.local_dir / "Engineering" / "Frontend" / "app.ts").exists(),
            "Unmodified file in remotely deleted folder should have been deleted locally.",
        )

        # Locally modified nested file MUST be preserved locally and re-uploaded remotely
        self.assertTrue(
            local_api.exists(),
            "DATA LOSS: Locally modified file inside remotely deleted directory was wiped by rmtree!",
        )
        self.assertEqual(local_api.read_bytes(), b"print('critical unsynced local work')")
        self.assertIn(
            "/Engineering/Backend/api.py",
            self.client.nodes,
            "Locally modified file inside remotely deleted directory was not re-uploaded to remote!",
        )
        self.assertEqual(
            self.client.nodes["/Engineering/Backend/api.py"].content,
            b"print('critical unsynced local work')",
        )

        # Zero-churn invariant after recovery upload
        before_depth1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_remote_directory_deletion_preserves_untracked_new_local_file(self) -> None:
        """
        Data-loss prevention: If a directory (/Engineering) is deleted remotely,
        but a brand-new untracked file (/Engineering/Backend/new_service.py) was
        created locally before sync_from_remote() ran, the untracked local file
        must not be destroyed.
        """
        self.engine.sync_from_remote()

        self.client.server_delete("/Engineering")
        new_local = self.local_dir / "Engineering" / "Backend" / "new_service.py"
        new_local.write_bytes(b"# brand new local file")

        self.engine.sync_from_remote()

        self.assertTrue(
            new_local.exists(),
            "DATA LOSS: Brand-new untracked local file inside remotely deleted directory was deleted!",
        )
        self.assertEqual(new_local.read_bytes(), b"# brand new local file")
        self.assertIn("/Engineering/Backend/new_service.py", self.client.nodes)

        before_depth1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_depth1)

    def test_path_traversal_in_href_or_rel_path_cannot_escape_local_dir(self) -> None:
        """
        Security & data-loss prevention: A malformed or malicious WebDAV <d:href>
        containing '..' segments must never resolve to a path outside local_dir.
        """
        real_client = OwnCloudWebDAVClient(self.config)
        malicious_xml = """<?xml version="1.0"?>
        <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
          <d:response>
            <d:href>/remote.php/dav/files/nasuser/..%2F..%2Fescape.txt</d:href>
            <d:propstat>
              <d:prop>
                <d:getetag>"etag-evil"</d:getetag>
                <d:getcontentlength>10</d:getcontentlength>
                <d:resourcetype/>
              </d:prop>
              <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
          </d:response>
        </d:multistatus>
        """
        items = real_client._parse_propfind_xml(malicious_xml, requested_rel_path="/")
        for item in items:
            resolved = self.engine.local_path_for(item.rel_path).resolve()
            self.assertTrue(
                resolved.is_relative_to(self.local_dir.resolve()),
                f"Path traversal vulnerability: {item.rel_path!r} resolved to {resolved} outside {self.local_dir}!",
            )

        # Direct call to local_path_for with '..' must also stay within local_dir or raise ValueError
        try:
            target = self.engine.local_path_for("/../../outside_target.txt").resolve()
            self.assertTrue(
                target.is_relative_to(self.local_dir.resolve()),
                f"local_path_for('/../../outside_target.txt') escaped local_dir: {target}",
            )
        except ValueError:
            pass

    def test_ocis_dot_space_and_owncloud_sync_journals_are_ignored(self) -> None:
        """
        Verify oCIS .space metadata directory and desktop sync journal files are ignored.
        """
        self.assertTrue(self.config.is_ignored("/.space"))
        self.assertTrue(self.config.is_ignored("/.space/readme.md"))
        self.assertTrue(self.config.is_ignored("/.owncloudsync.log"))
        self.assertTrue(self.config.is_ignored("/._sync_a1b2c3.db"))
        self.assertTrue(self.config.is_ignored("/.csync_journal.db"))

    def test_reconcile_local_untracked_skips_when_remote_root_not_synced_404(self) -> None:
        """
        If initial sync_from_remote() fails because remote root '/' returns 404,
        reconcile_local_untracked() must not attempt to MKCOL/PUT local files to
        a non-existent remote endpoint.
        """
        # Simulate 404 on remote root '/'
        self.client.nodes.clear()
        local_file = self.local_dir / "LocalFolder" / "notes.txt"
        local_file.parent.mkdir(parents=True, exist_ok=True)
        local_file.write_bytes(b"offline-content")

        self.assertFalse(self.engine.sync_from_remote())
        self.assertIsNone(self.state.get("/"))

        actions = self.engine.reconcile_local_untracked()
        self.assertEqual(actions, 0)
        self.assertEqual(self.client.put_requests, 0)
        self.assertEqual(self.client.mkcol_requests, 0)
        self.assertTrue(local_file.exists())

        # Also verify sync_local_paths (from inotify) skips pushing while root '/' is unsynced
        pushed = self.engine.sync_local_paths(["/LocalFolder/notes.txt"])
        self.assertEqual(pushed, 0)
        self.assertEqual(self.client.put_requests, 0)
        self.assertEqual(self.client.mkcol_requests, 0)


class ZeroChurnAndCoreDaemonResilienceTest(DaemonResilienceTestCase):
    def test_zero_churn_after_empty_dir_mkcol_and_local_delete_via_inotify(self) -> None:
        """Empty directory creation (MKCOL) and local deletion via sync_local_paths must refresh ancestor ETags."""
        self.engine.sync_from_remote()

        # 1. Empty nested directory created locally -> MKCOL + 0 subsequent Depth:1 scans
        empty_dir = self.local_dir / "Engineering" / "EmptyFolder" / "NestedEmpty"
        empty_dir.mkdir(parents=True, exist_ok=True)
        actions = self.engine.sync_local_paths(["/Engineering/EmptyFolder/NestedEmpty"])
        self.assertGreaterEqual(actions, 1)
        self.assertIn("/Engineering/EmptyFolder/NestedEmpty", self.client.nodes)
        self.assertTrue(self.client.nodes["/Engineering/EmptyFolder/NestedEmpty"].is_dir)

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)

        # 2. Local file deleted (after echo-suppression window expires) -> DELETE + 0 subsequent Depth:1 scans
        self.engine._suppressed_paths.clear()
        (self.local_dir / "Engineering" / "Backend" / "api.py").unlink()
        del_actions = self.engine.sync_local_paths(["/Engineering/Backend/api.py"])
        self.assertEqual(del_actions, 1)
        self.assertNotIn("/Engineering/Backend/api.py", self.client.nodes)

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)


class ZeroChurnAndCoreEngineTest(SyncEngineTestCase):
    def test_symlinks_are_skipped_safely_without_upload_mkcol_or_escape(self) -> None:
        self.engine.sync_from_remote()

        outside_dir = self.base / "outside_secret"
        outside_dir.mkdir()
        outside_file = outside_dir / "secret.txt"
        outside_file.write_bytes(b"top-secret-outside")

        real_file = self.local_dir / "real.txt"
        real_file.write_bytes(b"real-content")

        # Try creating real OS symlinks; if Windows privileges disallow os.symlink, verify via mocked is_symlink too.
        ext_file_link = self.local_dir / "ext_link.txt"
        int_file_link = self.local_dir / "int_link.txt"
        ext_dir_link = self.local_dir / "LinkedDir"
        broken_link = self.local_dir / "broken_link.txt"
        symlink_paths = {ext_file_link, int_file_link, ext_dir_link, broken_link}

        created_real_symlinks = False
        try:
            os.symlink(outside_file, ext_file_link)
            os.symlink(real_file, int_file_link)
            os.symlink(outside_dir, ext_dir_link, target_is_directory=True)
            os.symlink(outside_dir / "does_not_exist.txt", broken_link)
            created_real_symlinks = True
        except OSError:
            # Create placeholder files/dirs and mock Path.is_symlink so tests run everywhere
            ext_file_link.write_bytes(b"placeholder")
            int_file_link.write_bytes(b"placeholder")
            ext_dir_link.mkdir()
            (ext_dir_link / "secret.txt").write_bytes(b"top-secret-outside")
            broken_link.write_bytes(b"placeholder")

        orig_is_symlink = Path.is_symlink

        def fake_is_symlink(path_self: Path) -> bool:
            if not created_real_symlinks and path_self in symlink_paths:
                return True
            return orig_is_symlink(path_self)

        with patch.object(Path, "is_symlink", fake_is_symlink):
            # rel_path_for must return None for all symlinks and anything under a symlinked dir
            self.assertIsNone(self.engine.rel_path_for(ext_file_link))
            self.assertIsNone(self.engine.rel_path_for(int_file_link))
            self.assertIsNone(self.engine.rel_path_for(ext_dir_link))
            self.assertIsNone(self.engine.rel_path_for(ext_dir_link / "secret.txt"))
            self.assertIsNone(self.engine.rel_path_for(broken_link))
            self.assertEqual(self.engine.rel_path_for(real_file), "/real.txt")

            # local_path_for must NOT crash with ValueError on symlink pointing outside local_dir
            self.assertEqual(self.engine.local_path_for("/ext_link.txt"), self.local_dir.resolve() / "ext_link.txt")

            # reconcile_local_untracked and sync_local_paths must upload real.txt only, never symlinks
            self.engine.reconcile_local_untracked()
            self.engine.sync_local_paths(["/ext_link.txt", "/int_link.txt", "/LinkedDir", "/broken_link.txt"])

            self.assertIn("/real.txt", self.client.nodes)
            self.assertNotIn("/ext_link.txt", self.client.nodes)
            self.assertNotIn("/int_link.txt", self.client.nodes)
            self.assertNotIn("/LinkedDir", self.client.nodes)
            self.assertNotIn("/LinkedDir/secret.txt", self.client.nodes)
            self.assertNotIn("/broken_link.txt", self.client.nodes)

            # Remote file colliding with local symlink must NOT overwrite outside target!
            self.client.server_put_file("/ext_link.txt", b"remote-overwrite-attempt")
            with self.assertLogs("owncloud_sync.engine", level="WARNING"):
                self.engine.sync_from_remote()
            self.assertEqual(outside_file.read_bytes(), b"top-secret-outside")

    def test_symlink_safety_nested_remote_deletion_and_broken_symlink_no_remote_delete(self) -> None:
        """
        1. Remotely deleted directory containing a local symlink deletes tracked clean files
           while leaving the symlink and its external target untouched.
        2. Replacing a tracked file offline with a broken symlink does NOT push remote DELETE.
        3. Remote directory colliding with a local symlinked directory does not write into target.
        """
        self.client.server_put_file("/MixDir/clean.txt", b"clean")
        self.client.server_put_file("/Tracked/keep.txt", b"important-remote")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        outside_dir = self.base / "outside_target"
        outside_dir.mkdir()
        outside_file = outside_dir / "precious.txt"
        outside_file.write_bytes(b"never-delete-or-overwrite")

        dir_symlink = self.local_dir / "MixDir" / "ext_link.txt"
        broken_tracked = self.local_dir / "Tracked" / "keep.txt"
        colliding_dir_link = self.local_dir / "RemoteFolder"
        broken_tracked.unlink()

        symlink_set = {dir_symlink, broken_tracked, colliding_dir_link}
        real_symlinks = False
        try:
            os.symlink(outside_file, dir_symlink)
            os.symlink(outside_dir / "missing_target.txt", broken_tracked)
            os.symlink(outside_dir, colliding_dir_link, target_is_directory=True)
            real_symlinks = True
        except OSError:
            dir_symlink.write_bytes(b"placeholder")
            colliding_dir_link.mkdir()

        orig_is_symlink = Path.is_symlink

        def fake_is_symlink(path_self: Path) -> bool:
            if not real_symlinks and path_self in symlink_set:
                return True
            return orig_is_symlink(path_self)

        with patch.object(Path, "is_symlink", fake_is_symlink):
            # 1. Remote deletes /MixDir -> clean.txt removed, external target untouched
            self.client.server_delete("/MixDir")
            self.engine.sync_from_remote()
            self.assertFalse((self.local_dir / "MixDir" / "clean.txt").exists())
            self.assertEqual(outside_file.read_bytes(), b"never-delete-or-overwrite")

            # 2. Broken symlink at /Tracked/keep.txt must NOT delete /Tracked/keep.txt on remote!
            self.engine.reconcile_local_untracked()
            self.engine.sync_local_paths(["/Tracked/keep.txt"])
            self.assertIn("/Tracked/keep.txt", self.client.nodes)

            # 3. Remote creates /RemoteFolder/evil.txt colliding with local symlinked dir
            self.client.server_put_file("/RemoteFolder/evil.txt", b"remote-payload")
            with self.assertLogs("owncloud_sync.engine", level="WARNING"):
                self.engine.sync_from_remote()
            self.assertFalse((outside_dir / "evil.txt").exists())


if __name__ == "__main__":
    unittest.main()
