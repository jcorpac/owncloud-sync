from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import shutil
import sqlite3
import tempfile
import threading
import time
import unittest
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from _helpers import urlopen_local
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener, WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import (
    OwnCloudWebDAVClient,
    RemoteItem,
    ServerCapabilities,
    WebDAVProtocolError,
)
from test_sync_engine import FakeOwnCloudWebDAVClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent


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


class Phase2AdversarialVerificationTest(unittest.TestCase):
    """Independent adversarial audit and bug-exposure tests for Phase 2 WebDAV guardrails."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"
        self.config = SyncConfig(
            owncloud_url="https://nasuser:ultra_secret_pw_phase2@owncloud.example.com/dav/spaces/1111-secret-space",
            username="nasuser",
            password="ultra_secret_pw_phase2",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="ultra_secret_hook_phase2",
            root_check_interval_sec=0.02,
            local_debounce_sec=0.02,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()

    # =========================================================================
    # 1. Bug-Exposing Adversarial Tests
    # =========================================================================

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

    def test_bug_propfind_depth0_accepts_single_response_for_wrong_resource_path(self) -> None:
        """
        BUG EXPOSURE (webdav.py:335-336): `propfind_depth0(norm)` falls back to
        `if len(items) == 1: return items[0]` even when `items[0].rel_path != norm`.
        If a proxy/server redirects `PROPFIND /Docs/file.txt` to `/` (or returns a
        different path inside the same WebDAV root), `propfind_depth0()` returns the
        wrong resource's ETag and `is_dir` flag instead of raising `WebDAVProtocolError`.
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        try:
            root_instead_of_file_xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/</d:href>
                <d:propstat>
                  <d:prop>
                    <d:getetag>"root-etag"</d:getetag>
                    <d:resourcetype><d:collection/></d:resourcetype>
                  </d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            with patch.object(
                real_client.session,
                "request",
                return_value=_make_mock_response(207, root_instead_of_file_xml),
            ):
                with self.assertRaises(
                    WebDAVProtocolError,
                    msg="propfind_depth0('/Docs/file.txt') accepted root '/' instead of rejecting mismatched path!",
                ):
                    real_client.propfind_depth0("/Docs/file.txt")

            child_instead_of_root_xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/wrong.txt</d:href>
                <d:propstat>
                  <d:prop>
                    <d:getetag>"wrong-etag"</d:getetag>
                    <d:resourcetype/>
                  </d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            with patch.object(
                real_client.session,
                "request",
                return_value=_make_mock_response(207, child_instead_of_root_xml),
            ):
                with self.assertRaises(
                    WebDAVProtocolError,
                    msg="propfind_depth0('/') accepted '/wrong.txt' instead of rejecting mismatched path!",
                ):
                    real_client.propfind_depth0("/")
        finally:
            real_client.close()

    def test_bug_download_file_accepts_non_200_and_empty_etag_shadows_oc_etag(self) -> None:
        """
        BUG EXPOSURE (webdav.py:396-397, 496):
        1. `download_file()` accepts HTTP 206 Partial Content / 204 No Content because
           `raise_for_status()` only raises on >= 400, allowing partial/empty overwrites.
        2. `resp.headers.get("ETag", "") or resp.headers.get("OC-ETag", "")` short-circuits
           when ETag is '""' or whitespace, silently discarding OC-ETag.
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        target = self.local_dir / "precious.bin"
        target.write_bytes(b"original-full-file-content")
        try:
            # 1a. HTTP 206 Partial Content must be rejected even if Content-Length matches partial chunk
            with self.subTest(case="http_206_partial_content"):
                target.write_bytes(b"original-full-file-content")
                partial_resp = _make_mock_response(
                    206,
                    headers={"ETag": '"e-new"', "Content-Length": "5", "Content-Range": "bytes 0-4/26"},
                    chunks=[b"12345"],
                )
                with patch.object(real_client.session, "get", return_value=partial_resp):
                    with self.assertRaises(
                        WebDAVProtocolError,
                        msg="download_file() accepted HTTP 206 Partial Content and truncated local file!",
                    ):
                        real_client.download_file(
                            "/precious.bin",
                            target,
                            expected_size=26,
                            expected_etag="e-old",
                        )
                self.assertEqual(target.read_bytes(), b"original-full-file-content")

            # 1b. HTTP 204 No Content must be rejected when expected_size is None
            with self.subTest(case="http_204_no_content"):
                target.write_bytes(b"original-full-file-content")
                no_content_resp = _make_mock_response(204, headers={"ETag": '"e-204"'}, chunks=[])
                with patch.object(real_client.session, "get", return_value=no_content_resp):
                    with self.assertRaises(
                        WebDAVProtocolError,
                        msg="download_file() accepted HTTP 204 No Content and wiped local file to 0 bytes!",
                    ):
                        real_client.download_file("/precious.bin", target)
                self.assertEqual(target.read_bytes(), b"original-full-file-content")

            # 2a. download_file: ETag='""' must fall back to OC-ETag
            with self.subTest(case="download_empty_etag_falls_back_to_oc_etag"):
                oc_etag_get = _make_mock_response(
                    200,
                    headers={"ETag": '""', "OC-ETag": '"real-oc-etag-get"', "Content-Length": "4"},
                    chunks=[b"data"],
                )
                with patch.object(real_client.session, "get", return_value=oc_etag_get):
                    etag, _, _ = real_client.download_file("/precious.bin", target, expected_size=4)
                self.assertEqual(
                    etag,
                    "real-oc-etag-get",
                    "Empty quoted ETag shadowed OC-ETag in download_file()!",
                )

            # 2b. upload_file: ETag='  ' must fall back to OC-ETag without extra propfind_depth0
            with self.subTest(case="upload_whitespace_etag_falls_back_to_oc_etag"):
                put_resp = _make_mock_response(
                    201,
                    headers={"ETag": "   ", "OC-ETag": '"real-oc-etag-put"'},
                )
                with (
                    patch.object(real_client.session, "put", return_value=put_resp),
                    patch.object(real_client, "propfind_depth0") as mock_d0,
                ):
                    put_etag = real_client.upload_file("/precious.bin", target)
                self.assertEqual(
                    put_etag,
                    "real-oc-etag-put",
                    "Whitespace ETag shadowed OC-ETag in upload_file()!",
                )
                mock_d0.assert_not_called()
        finally:
            real_client.close()

    def test_bug_propfind_xml_status_regex_matches_200_inside_non_200_reason_phrase(self) -> None:
        """
        BUG EXPOSURE (webdav.py:556): `re.search(r"\\s200(?:\\s|$)", status_el.text)`
        matches `200` anywhere in a non-200 HTTP status line (e.g., `HTTP/1.1 404 Resource 200 Missing`),
        incorrectly accepting properties from a non-200 `<d:propstat>` block.
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        try:
            xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/ghost.txt</d:href>
                <d:propstat>
                  <d:prop><d:getetag>"bogus-404-etag"</d:getetag></d:prop>
                  <d:status>HTTP/1.1 404 Error 200 Not Found</d:status>
                </d:propstat>
              </d:response>
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/denied.txt</d:href>
                <d:propstat>
                  <d:prop><d:getetag>"bogus-403-etag"</d:getetag></d:prop>
                  <d:status>HTTP/1.1 403 Policy 200</d:status>
                </d:propstat>
              </d:response>
            </d:multistatus>"""
            items = real_client._parse_propfind_xml(xml, requested_rel_path="/")
            self.assertEqual(
                items,
                [],
                f"Non-200 propstats with '200' in reason phrase were falsely accepted as 200 OK: {items}",
            )
        finally:
            real_client.close()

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

    def test_bug_conditional_headers_ignore_whitespace_or_empty_quoted_etag(self) -> None:
        """
        BUG EXPOSURE (webdav.py:484-487, 519): Passing whitespace or empty-quoted ETag
        (e.g., 'W/""', '""', '   ') to `upload_file(if_match=...)` or `delete(if_match=...)`
        emits a malformed `If-Match: ""` header instead of omitting the precondition.
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        src = self.local_dir / "sample.txt"
        src.write_bytes(b"hello")
        try:
            for bogus_etag in ('""', 'W/""', "   "):
                put_resp = _make_mock_response(201, headers={"ETag": '"e1"'})
                with patch.object(real_client.session, "put", return_value=put_resp) as mock_put:
                    real_client.upload_file("/sample.txt", src, if_match=bogus_etag)
                sent_headers = mock_put.call_args.kwargs.get("headers") or {}
                self.assertNotIn(
                    "If-Match",
                    sent_headers,
                    f"upload_file sent malformed If-Match={sent_headers.get('If-Match')!r} for {bogus_etag!r}!",
                )

                del_resp = _make_mock_response(204)
                with patch.object(real_client.session, "delete", return_value=del_resp) as mock_del:
                    real_client.delete("/sample.txt", if_match=bogus_etag)
                del_headers = mock_del.call_args.kwargs.get("headers") or {}
                self.assertNotIn(
                    "If-Match",
                    del_headers,
                    f"delete sent malformed If-Match={del_headers.get('If-Match')!r} for {bogus_etag!r}!",
                )
        finally:
            real_client.close()

    # =========================================================================
    # 2. Protocol & Download Verification Boundary Edge Cases
    # =========================================================================

    def test_propfind_xml_default_namespace_zero_byte_unknown_size_and_special_chars(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        try:
            xml = """<?xml version="1.0" encoding="utf-8"?>
            <multistatus xmlns="DAV:" xmlns:oc="http://owncloud.org/ns">
              <response>
                <href>/remote.php/dav/files/nasuser/</href>
                <propstat>
                  <prop>
                    <getetag>W/"root-v1"</getetag>
                    <resourcetype><collection/></resourcetype>
                  </prop>
                  <status>HTTP/2 200</status>
                </propstat>
              </response>
              <response>
                <href>/remote.php/dav/files/nasuser/empty.txt</href>
                <propstat>
                  <prop>
                    <getetag>"e-zero"</getetag>
                    <getcontentlength>0</getcontentlength>
                    <resourcetype/>
                  </prop>
                  <status>HTTP/1.1 200 OK</status>
                </propstat>
              </response>
              <response>
                <href>/remote.php/dav/files/nasuser/caf%C3%A9%20%231%20%26%202%2B3.txt</href>
                <propstat>
                  <prop>
                    <getetag>"e-special"</getetag>
                    <getcontentlength>10</getcontentlength>
                    <oc:checksums><oc:checksum>MD5:aaaa</oc:checksum></oc:checksums>
                  </prop>
                  <status>HTTP/1.1 200 OK</status>
                </propstat>
                <propstat>
                  <prop>
                    <oc:size>12</oc:size>
                    <oc:checksums><oc:checksum>SHA1:bbbb</oc:checksum></oc:checksums>
                  </prop>
                  <status>HTTP/1.1 200 OK</status>
                </propstat>
              </response>
              <response>
                <href>/remote.php/dav/files/nasuser/nosize.bin</href>
                <propstat>
                  <prop>
                    <getetag>"e-nosize"</getetag>
                    <resourcetype/>
                  </prop>
                  <status>HTTP/1.1 200 OK</status>
                </propstat>
              </response>
              <response>
                <href>/remote.php/dav/files/nasuser/negsize.bin</href>
                <propstat>
                  <prop>
                    <getetag>"e-neg"</getetag>
                    <oc:size>-1</oc:size>
                    <getcontentlength>-42</getcontentlength>
                    <resourcetype/>
                  </prop>
                  <status>HTTP/1.1 200 OK</status>
                </propstat>
              </response>
            </multistatus>"""
            with patch.object(
                real_client.session, "request", return_value=_make_mock_response(207, xml)
            ):
                target, children = real_client.propfind_depth1("/")

            self.assertEqual(target.rel_path, "/")
            self.assertTrue(target.is_dir)
            self.assertEqual(target.etag, "root-v1")

            by_path = {c.rel_path: c for c in children}
            self.assertIn("/empty.txt", by_path)
            self.assertTrue(by_path["/empty.txt"].size_known)
            self.assertEqual(by_path["/empty.txt"].size, 0)

            special = by_path["/café #1 & 2+3.txt"]
            self.assertTrue(special.size_known)
            self.assertEqual(special.size, 12)  # oc:size preferred over getcontentlength
            self.assertIn("MD5:aaaa", special.checksum or "")
            self.assertIn("SHA1:bbbb", special.checksum or "")

            self.assertFalse(by_path["/nosize.bin"].size_known)
            self.assertEqual(by_path["/nosize.bin"].size, 0)
            self.assertFalse(by_path["/negsize.bin"].size_known)
            self.assertEqual(by_path["/negsize.bin"].size, 0)
        finally:
            real_client.close()

    def test_download_file_etag_change_adler32_and_zero_byte_boundaries(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        target = self.local_dir / "doc.bin"
        target.write_bytes(b"keep-me-safe")
        try:
            # 1. ETag changed between PROPFIND and GET WITH matching uncompressed Content-Length -> succeeds with new ETag
            new_body = b"brand-new-longer-body-from-concurrent-edit"
            changed_ok = _make_mock_response(
                200,
                headers={"ETag": '"etag-v2"', "Content-Length": str(len(new_body))},
                chunks=[new_body],
            )
            with patch.object(real_client.session, "get", return_value=changed_ok):
                etag, _, size = real_client.download_file(
                    "/doc.bin",
                    target,
                    expected_size=5,
                    expected_checksum="SHA1:0000000000000000000000000000000000000000",
                    expected_etag="etag-v1",
                )
            self.assertEqual(etag, "etag-v2")
            self.assertEqual(size, len(new_body))
            self.assertEqual(target.read_bytes(), new_body)

            # 2. ETag changed AND chunked (no Content-Length) -> raises and preserves existing file
            changed_chunked = _make_mock_response(
                200,
                headers={"ETag": '"etag-v3"'},
                chunks=[b"partial-chunked"],
            )
            with patch.object(real_client.session, "get", return_value=changed_chunked):
                with self.assertRaisesRegex(WebDAVProtocolError, "changed during chunked download"):
                    real_client.download_file("/doc.bin", target, expected_etag="etag-v2")
            self.assertEqual(target.read_bytes(), new_body)

            # 3. ETag changed AND Content-Encoding: gzip (Content-Length is compressed, not usable) -> raises
            changed_gzip = _make_mock_response(
                200,
                headers={"ETag": '"etag-v3"', "Content-Encoding": "gzip", "Content-Length": "10"},
                chunks=[b"decompressed-bytes"],
            )
            with patch.object(real_client.session, "get", return_value=changed_gzip):
                with self.assertRaisesRegex(WebDAVProtocolError, "changed during chunked download"):
                    real_client.download_file("/doc.bin", target, expected_etag="etag-v2")
            self.assertEqual(target.read_bytes(), new_body)

            # 4. ADLER32 verification (mismatch fails, valid succeeds)
            adler_payload = b"adler32-test-payload"
            good_adler = f"{zlib.adler32(adler_payload) & 0xFFFFFFFF:08x}"
            bad_adler_resp = _make_mock_response(
                200,
                headers={"ETag": '"etag-a1"', "Content-Length": str(len(adler_payload))},
                chunks=[b"corrupt-test-payload"],
            )
            with patch.object(real_client.session, "get", return_value=bad_adler_resp):
                with self.assertRaisesRegex(WebDAVProtocolError, "checksum mismatch"):
                    real_client.download_file(
                        "/doc.bin",
                        target,
                        expected_size=len(adler_payload),
                        expected_checksum=f"ADLER32:{good_adler}",
                    )
            self.assertEqual(target.read_bytes(), new_body)

            good_adler_resp = _make_mock_response(
                200,
                headers={"ETag": '"etag-a2"', "Content-Length": str(len(adler_payload))},
                chunks=[adler_payload],
            )
            with patch.object(real_client.session, "get", return_value=good_adler_resp):
                real_client.download_file(
                    "/doc.bin",
                    target,
                    expected_size=len(adler_payload),
                    expected_checksum=f"ADLER32:{good_adler}",
                )
            self.assertEqual(target.read_bytes(), adler_payload)

            # 5. Zero-byte file verification
            zero_ok = _make_mock_response(
                200, headers={"ETag": '"etag-0"', "Content-Length": "0"}, chunks=[]
            )
            with patch.object(real_client.session, "get", return_value=zero_ok):
                _, _, zsize = real_client.download_file("/doc.bin", target, expected_size=0)
            self.assertEqual(zsize, 0)
            self.assertEqual(target.read_bytes(), b"")

            # Non-empty body when expected_size=0 fails
            zero_bad = _make_mock_response(200, headers={"ETag": '"etag-0"'}, chunks=[b"oops"])
            with patch.object(real_client.session, "get", return_value=zero_bad):
                with self.assertRaisesRegex(WebDAVProtocolError, "size mismatch"):
                    real_client.download_file("/doc.bin", target, expected_size=0)
            self.assertEqual(target.read_bytes(), b"")
        finally:
            real_client.close()

    # =========================================================================
    # 3. Mass-Deletion Circuit Breaker Boundaries, LIKE Wildcards & Daemon Survival
    # =========================================================================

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

    def test_daemon_and_watcher_survive_webdav_protocol_error_without_leaking_secrets(self) -> None:
        """
        1. SyncDaemon catches WebDAVProtocolError (circuit breaker) cleanly, marks remote
           disconnected, notifies watcher, and logs no secrets/Space IDs.
        2. LocalSyncWatcher catches WebDAVProtocolError with backoff and retries on recovery.
        """
        daemon = SyncDaemon(self.config)
        daemon.client.close()
        daemon.client = self.client
        daemon.engine = SyncEngine(self.config, daemon.state, self.client)
        daemon.watcher = LocalSyncWatcher(
            daemon.engine,
            debounce_sec=0.02,
            error_formatter=daemon._format_network_error,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.2,
        )

        for i in range(20):
            self.client.server_put_file(f"/Batch/f{i}.txt", f"v-{i}".encode())

        fake_caps = ServerCapabilities(server_product="oCIS", version_string="5.0")
        fake_observer = MagicMock()
        sync_calls = 0
        orig_sync = daemon.engine.sync_from_remote

        def run_then_wipe_then_stop() -> bool:
            nonlocal sync_calls
            sync_calls += 1
            if sync_calls == 1:
                res = orig_sync()
                # Trigger mass-deletion wipe for next cycle
                self.client.server_delete("/Batch")
                daemon.trigger_remote_check("test_wipe")
                return res
            if sync_calls == 2:
                try:
                    return orig_sync()
                finally:
                    daemon.request_stop()
            return False

        with (
            self.assertLogs("owncloud_sync", level="WARNING") as log_ctx,
            patch.object(self.client, "discover_endpoints", return_value=fake_caps),
            patch.object(daemon.engine, "sync_from_remote", side_effect=run_then_wipe_then_stop),
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            daemon.run()

        self.assertFalse(daemon._remote_connected)
        for i in range(20):
            self.assertTrue((self.local_dir / "Batch" / f"f{i}.txt").is_file())

        log_text = "\n".join(r.getMessage() for r in log_ctx.records)
        self.assertIn("Mass-deletion circuit breaker tripped", log_text)
        self.assertNotIn("ultra_secret_pw_phase2", log_text)
        self.assertNotIn("ultra_secret_hook_phase2", log_text)
        self.assertNotIn("1111-secret-space", log_text)

        # Watcher also catches WebDAVProtocolError and retries until upload succeeds
        self.state.upsert("/", is_dir=True, remote_etag=self.client.nodes["/"].etag)
        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.1,
        )
        new_file = self.local_dir / "proto_retry.txt"
        new_file.write_bytes(b"retry-me")
        attempts = 0
        orig_sync_local = self.engine.sync_local_paths

        def proto_fail_once(paths):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise WebDAVProtocolError("Expected HTTP 207 Multi-Status, got HTTP 200")
            return orig_sync_local(paths)

        with (
            self.assertLogs("owncloud_sync.watcher", level="WARNING"),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(self.engine, "sync_local_paths", side_effect=proto_fail_once),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(new_file)
                deadline = time.monotonic() + 3.0
                while "/proto_retry.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
            finally:
                watcher.stop()
        self.assertEqual(attempts, 2)
        self.assertIn("/proto_retry.txt", self.client.nodes)

    # =========================================================================
    # 4. Two-Way Optimistic Locking (If-Match / If-None-Match) Edge Cases & Zero-Churn
    # =========================================================================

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

    def test_dotenv_example_and_stats_credentials_hygiene_for_phase2(self) -> None:
        env_example = PROJECT_ROOT / ".env.example"
        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg = SyncConfig.from_env(dotenv_path=env_example)
        self.assertEqual(cfg.max_remote_delete_ratio, 0.5)
        self.assertEqual(cfg.min_tracked_files_for_delete_guard, 20)

        # /stats and StateDB must never expose secrets
        self.client.server_put_file("/Docs/item.txt", b"ok")
        self.engine.sync_from_remote()
        server = WebhookAndHealthServer(self.config, self.engine, on_trigger=lambda _: None)
        server.start()
        try:
            assert server._server is not None
            with urlopen_local(
                f"http://127.0.0.1:{server._server.server_port}/stats", timeout=5
            ) as resp:
                body = resp.read().decode("utf-8")
            self.assertNotIn("ultra_secret_pw_phase2", body)
            self.assertNotIn("ultra_secret_hook_phase2", body)
            self.assertNotIn("1111-secret-space", body)
            json.loads(body)
        finally:
            server.stop()

        conn = sqlite3.connect(str(self.state_db_path))
        try:
            dump = repr(conn.execute("SELECT * FROM sync_state").fetchall())
        finally:
            conn.close()
        self.assertNotIn("ultra_secret_pw_phase2", dump)
        self.assertNotIn("ultra_secret_hook_phase2", dump)

    # =========================================================================
    # 5. Round 2 Independent Audit: Fix Coverage & Newly Discovered Bugs
    # =========================================================================

    def test_propfind_xml_propstat_5xx_raises_webdav_protocol_error(self) -> None:
        """Any 5xx status inside <d:propstat> must abort PROPFIND with WebDAVProtocolError."""
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        try:
            for status_line in (
                "HTTP/1.1 500 Internal Server Error",
                "HTTP/1.1 502 Bad Gateway",
                "HTTP/2 503 Service Unavailable",
            ):
                with self.subTest(status=status_line):
                    xml = f"""<?xml version="1.0"?>
                    <d:multistatus xmlns:d="DAV:">
                      <d:response>
                        <d:href>/remote.php/dav/files/nasuser/Docs/</d:href>
                        <d:propstat>
                          <d:prop>
                            <d:getetag>"dir-etag"</d:getetag>
                            <d:resourcetype><d:collection/></d:resourcetype>
                          </d:prop>
                          <d:status>HTTP/1.1 200 OK</d:status>
                        </d:propstat>
                      </d:response>
                      <d:response>
                        <d:href>/remote.php/dav/files/nasuser/Docs/flaky.txt</d:href>
                        <d:propstat>
                          <d:prop><d:getetag>"partial"</d:getetag></d:prop>
                          <d:status>HTTP/1.1 200 OK</d:status>
                        </d:propstat>
                        <d:propstat>
                          <d:prop><oc:checksums xmlns:oc="http://owncloud.org/ns"/></d:prop>
                          <d:status>{status_line}</d:status>
                        </d:propstat>
                      </d:response>
                    </d:multistatus>"""
                    with patch.object(
                        real_client.session,
                        "request",
                        return_value=_make_mock_response(207, xml),
                    ):
                        with self.assertRaises(WebDAVProtocolError):
                            real_client.propfind_depth1("/Docs")
        finally:
            real_client.close()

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

    def test_bug_propfind_xml_response_level_5xx_status_silently_drops_resource_and_deletes_locally(
        self,
    ) -> None:
        """
        BUG EXPOSURE (webdav.py:559-591): RFC 4918 Section 13/14.24 allows whole-resource errors
        in a 207 Multi-Status to use a response-level <d:status> directly under <d:response>
        (without <d:propstat>), e.g. when an external storage mount or backend shard returns 503.
        `_parse_propfind_xml()` checks only `<d:propstat><d:status>` and ignores `<d:response><d:status>`,
        silently omitting the resource from `propfind_depth1()` — causing `SyncEngine` to treat it
        as remotely deleted and permanently delete the local file!
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        try:
            xml = """<?xml version="1.0"?>
            <d:multistatus xmlns:d="DAV:">
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/Docs/</d:href>
                <d:propstat>
                  <d:prop>
                    <d:getetag>"dir-etag-2"</d:getetag>
                    <d:resourcetype><d:collection/></d:resourcetype>
                  </d:prop>
                  <d:status>HTTP/1.1 200 OK</d:status>
                </d:propstat>
              </d:response>
              <d:response>
                <d:href>/remote.php/dav/files/nasuser/Docs/important.txt</d:href>
                <d:status>HTTP/1.1 503 Service Unavailable</d:status>
              </d:response>
            </d:multistatus>"""
            with patch.object(
                real_client.session,
                "request",
                return_value=_make_mock_response(207, xml),
            ):
                with self.assertRaises(
                    WebDAVProtocolError,
                    msg="Response-level 503 <d:status> under <d:response> was silently dropped instead of raising WebDAVProtocolError!",
                ):
                    real_client.propfind_depth1("/Docs")
        finally:
            real_client.close()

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

    def test_bug_upload_file_empty_if_match_drops_if_none_match(self) -> None:
        """
        BUG EXPOSURE (webdav.py:491-498): In `upload_file()`, if a caller passes a blank/empty-quoted
        `if_match` (e.g. '""' or '   ') alongside `if_none_match='*'`, the `if if_match:` branch runs,
        formats to None, and skips `elif if_none_match:` — silently dropping `If-None-Match: *`!
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        src = self.local_dir / "guarded.txt"
        src.write_bytes(b"hello")
        try:
            put_resp = _make_mock_response(201, headers={"ETag": '"e1"'})
            with patch.object(real_client.session, "put", return_value=put_resp) as mock_put:
                real_client.upload_file("/guarded.txt", src, if_match='""', if_none_match="*")
            sent_headers = mock_put.call_args.kwargs.get("headers") or {}
            self.assertNotIn("If-Match", sent_headers)
            self.assertEqual(
                sent_headers.get("If-None-Match"),
                "*",
                "Empty-quoted if_match silently suppressed if_none_match='*' in upload_file()!",
            )
        finally:
            real_client.close()


if __name__ == "__main__":
    unittest.main()
