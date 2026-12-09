from __future__ import annotations

import datetime as dt
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.state import StateDB
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem, WebDAVProtocolError
from test_sync_engine import FakeOwnCloudWebDAVClient


def _make_mock_response(
    status_code: int = 207,
    text: str = "",
    *,
    headers: dict[str, str] | None = None,
    chunks: list[bytes] | None = None,
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.text = text
    resp.headers = dict(headers or {})
    if status_code >= 400:
        err_resp = requests.Response()
        err_resp.status_code = status_code
        err_resp.reason = "Error"
        resp.raise_for_status.side_effect = requests.HTTPError(
            f"{status_code} Error", response=err_resp
        )
    else:
        resp.raise_for_status.return_value = None
    if chunks is not None:
        resp.iter_content.return_value = iter(chunks)
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False
    return resp


class Phase2WebDAVGuardrailsTest(unittest.TestCase):
    """Tests for Phase 2: WebDAV protocol guardrails, mass-delete circuit breaker, If-Match, and download verification."""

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
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()

    # =========================================================================
    # 1. PROPFIND Protocol Guardrails & XML Parsing
    # =========================================================================

    def test_propfind_rejects_non_207_malformed_xml_and_missing_target(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            # 200 OK HTML login page on Depth:0 and Depth:1 must raise WebDAVProtocolError
            html_login = _make_mock_response(200, "<html><body>Please log in</body></html>")
            with patch.object(real_client.session, "request", return_value=html_login):
                with self.assertRaises(WebDAVProtocolError):
                    real_client.propfind_depth0("/")
                with self.assertRaises(WebDAVProtocolError):
                    real_client.propfind_depth1("/")

            # Malformed XML on 207 raises WebDAVProtocolError
            broken_xml = _make_mock_response(207, "<d:multistatus><d:response>")
            with patch.object(real_client.session, "request", return_value=broken_xml):
                with self.assertRaises(WebDAVProtocolError):
                    real_client.propfind_depth1("/")

            # Valid XML but wrong root element raises WebDAVProtocolError
            non_multistatus = _make_mock_response(207, "<?xml version='1.0'?><error>maintenance</error>")
            with patch.object(real_client.session, "request", return_value=non_multistatus):
                with self.assertRaises(WebDAVProtocolError):
                    real_client.propfind_depth1("/")

            # 207 multistatus missing the requested target directory must raise WebDAVProtocolError
            missing_target_xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/other.txt</d:href>
                <d:propstat>
                  <d:prop><d:getetag>"e1"</d:getetag><d:resourcetype/></d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            with patch.object(
                real_client.session, "request", return_value=_make_mock_response(207, missing_target_xml)
            ):
                with self.assertRaises(WebDAVProtocolError):
                    real_client.propfind_depth1("/")

            # 207 multistatus where Depth:1 target is a file (not collection) raises WebDAVProtocolError
            file_as_dir_xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/Folder</d:href>
                <d:propstat>
                  <d:prop><d:getetag>"e1"</d:getetag><d:resourcetype/></d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            with patch.object(
                real_client.session, "request", return_value=_make_mock_response(207, file_as_dir_xml)
            ):
                with self.assertRaises(WebDAVProtocolError):
                    real_client.propfind_depth1("/Folder")
        finally:
            real_client.close()

    def test_propfind_xml_merges_multiple_200_propstats_skips_404_and_strips_weak_etag(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/doc.txt</d:href>
                <d:propstat>
                  <d:prop>
                    <d:getetag>W/"weak-etag-123"</d:getetag>
                    <d:getcontentlength>42</d:getcontentlength>
                    <d:resourcetype/>
                  </d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
                <d:propstat>
                  <d:prop>
                    <oc:id>fid-42</oc:id>
                    <oc:checksums><oc:checksum>SHA1:abcdef</oc:checksum></oc:checksums>
                  </d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
                <d:propstat>
                  <d:prop><oc:size/></d:prop>
                  <d:status>HTTP/1.1 404 Not Found</d:status>
                </d:propstat>
              </d:response>
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/forbidden.txt</d:href>
                <d:propstat>
                  <d:prop><d:getetag>"should-ignore"</d:getetag></d:prop>
                  <d:status>HTTP/1.1 403 Forbidden</d:status>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            items = real_client._parse_propfind_xml(xml, requested_rel_path="/")
            self.assertEqual(len(items), 1)
            item = items[0]
            self.assertEqual(item.rel_path, "/doc.txt")
            self.assertEqual(item.etag, "weak-etag-123")
            self.assertEqual(item.file_id, "fid-42")
            self.assertEqual(item.size, 42)
            self.assertTrue(item.size_known)
            self.assertEqual(item.checksum, "SHA1:abcdef")
            self.assertEqual(OwnCloudWebDAVClient._clean_etag('w/"abc"'), "abc")
        finally:
            real_client.close()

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

    # =========================================================================
    # 2. Mass-Deletion Circuit Breaker
    # =========================================================================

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

    def test_mass_deletion_config_validation_and_env_loading(self) -> None:
        base_kwargs = dict(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        for bad_ratio in (-0.1, 1.01, float("nan"), float("inf"), True):
            with self.assertRaisesRegex(ValueError, "SYNC_MAX_REMOTE_DELETE_RATIO"):
                SyncConfig(**base_kwargs, max_remote_delete_ratio=bad_ratio)
        for bad_min in (0, -5, 1.5, True):
            with self.assertRaisesRegex(ValueError, "SYNC_MIN_FILES_FOR_DELETE_GUARD"):
                SyncConfig(**base_kwargs, min_tracked_files_for_delete_guard=bad_min)

        env_file = self.base / "guard.env"
        env_file.write_text(
            "OWNCLOUD_URL=https://owncloud.example.com\n"
            "OWNCLOUD_USERNAME=u\n"
            "OWNCLOUD_PASSWORD=p\n"
            "SYNC_MAX_REMOTE_DELETE_RATIO=0.25\n"
            "SYNC_MIN_FILES_FOR_DELETE_GUARD=10\n",
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg = SyncConfig.from_env(dotenv_path=env_file)
        self.assertEqual(cfg.max_remote_delete_ratio, 0.25)
        self.assertEqual(cfg.min_tracked_files_for_delete_guard, 10)

    # =========================================================================
    # 3. Download Integrity Verification & OC-ETag
    # =========================================================================

    def test_download_file_verifies_content_length_size_checksum_and_preserves_existing_file(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        target = self.local_dir / "important.bin"
        target.write_bytes(b"original-good-content")
        try:
            # 1. Truncated vs Content-Length -> raises and keeps original file intact + deletes temp file
            trunc_resp = _make_mock_response(
                200,
                headers={"ETag": '"e1"', "Content-Length": "100"},
                chunks=[b"only-20-bytes-here!!"],
            )
            with patch.object(real_client.session, "get", return_value=trunc_resp):
                with self.assertRaisesRegex(WebDAVProtocolError, "Truncated download"):
                    real_client.download_file("/important.bin", target)
            self.assertEqual(target.read_bytes(), b"original-good-content")
            self.assertEqual([p.name for p in self.local_dir.iterdir()], ["important.bin"])

            # 2. Truncated chunked stream (no Content-Length) vs expected_size
            chunked_trunc = _make_mock_response(
                200,
                headers={"OC-ETag": '"e2"'},
                chunks=[b"short"],
            )
            with patch.object(real_client.session, "get", return_value=chunked_trunc):
                with self.assertRaisesRegex(WebDAVProtocolError, "size mismatch"):
                    real_client.download_file("/important.bin", target, expected_size=50)
            self.assertEqual(target.read_bytes(), b"original-good-content")

            # 3. Checksum mismatch with matching size -> raises and discards temp file
            bad_hash = _make_mock_response(
                200,
                headers={"OC-ETag": '"e3"', "Content-Length": "11"},
                chunks=[b"corruptdata"],
            )
            good_sha1 = hashlib.sha1(b"healthydata").hexdigest()
            with patch.object(real_client.session, "get", return_value=bad_hash):
                with self.assertRaisesRegex(WebDAVProtocolError, "checksum mismatch"):
                    real_client.download_file(
                        "/important.bin",
                        target,
                        expected_size=11,
                        expected_checksum=f"SHA1:{good_sha1}",
                    )
            self.assertEqual(target.read_bytes(), b"original-good-content")

            # 4. Valid download with OC-ETag and Content-Encoding: gzip (compressed Content-Length < decompressed bytes)
            payload = b"hello decompressed world"
            valid_sha256 = hashlib.sha256(payload).hexdigest()
            gzip_resp = _make_mock_response(
                200,
                headers={"OC-ETag": 'W/"oc-etag-99"', "Content-Length": "10", "Content-Encoding": "gzip"},
                chunks=[payload],
            )
            with patch.object(real_client.session, "get", return_value=gzip_resp):
                etag, _mtime, size = real_client.download_file(
                    "/important.bin",
                    target,
                    expected_size=len(payload),
                    expected_checksum=f"SHA256:{valid_sha256}",
                )
            self.assertEqual(etag, "oc-etag-99")
            self.assertEqual(size, len(payload))
            self.assertEqual(target.read_bytes(), payload)
        finally:
            real_client.close()

    # =========================================================================
    # 4. Conditional If-Match / If-None-Match Optimistic Locking & HTTP 412
    # =========================================================================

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

    # =========================================================================
    # 5. Conflict Filename Disambiguation & Failure Unsuppression
    # =========================================================================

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


if __name__ == "__main__":
    unittest.main()
