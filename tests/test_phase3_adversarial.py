from __future__ import annotations

import base64
import email.utils
import json
import logging
import os
import sqlite3
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from _helpers import urlopen_local
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import PERMANENT_FILE_HTTP_ERRORS, SyncEngine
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


def _http_error(
    status_code: int,
    reason: str = "Error",
    headers: dict[str, str] | None = None,
    url: str | None = None,
) -> requests.HTTPError:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    if headers:
        resp.headers.update(headers)
    if url:
        resp.url = url
    msg = f"{status_code} {reason}"
    if url:
        msg = f"{msg} for url: {url}"
    return requests.HTTPError(msg, response=resp)


def _mock_resp(
    status_code: int = 200,
    *,
    headers: dict[str, str] | None = None,
    json_data: dict | None = None,
    text: str = "",
    reason: str = "OK",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.reason = reason
    resp.headers = dict(headers or {})
    resp.text = text
    if json_data is not None:
        resp.json.return_value = json_data
    if status_code >= 400:
        resp.raise_for_status.side_effect = _http_error(status_code, reason=reason, headers=headers)
    else:
        resp.raise_for_status.return_value = None
    return resp


class Phase3AdversarialVerificationTest(unittest.TestCase):
    """Independent adversarial audit and bug-exposure tests for Phase 3 resilience & chunked uploads."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"
        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="phase3_super_secret_pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret="phase3_super_secret_hook",
            root_check_interval_sec=0.05,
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
    # SECTION A: Bug-Exposing Adversarial Tests
    # =========================================================================

    def test_bug_remote_deletion_unlink_permission_error_swallowed_and_resurrects_file(self) -> None:
        """
        BUG EXPOSURE (engine.py:919-926): `_handle_remote_deletion()` catches and silently ignores
        `OSError` around `local_target.unlink()`. When removing a locked/read-only file fails with
        `PermissionError`, it never propagates to `sync_from_remote()`'s per-file error handler
        (engine.py:318-333): `file_errors` stays 0, `remote_deletes_applied_locally` falsely
        increments, `StateDB` drops the row while the file remains on disk, parent ETags are stamped
        as synced, and the next `reconcile_local_untracked()` resurrects and re-uploads the deleted
        file back to ownCloud!
        """
        self.client.server_put_file("/Docs/locked.txt", b"do-not-resurrect")
        self.client.server_put_file("/Docs/normal.txt", b"normal-delete")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        locked_local = self.local_dir / "Docs" / "locked.txt"
        normal_local = self.local_dir / "Docs" / "normal.txt"
        self.assertTrue(locked_local.exists())
        self.assertTrue(normal_local.exists())

        # Remote deletes both files
        self.client.server_delete("/Docs/locked.txt")
        self.client.server_delete("/Docs/normal.txt")

        orig_unlink = Path.unlink

        def flaky_unlink(path_self: Path, *args, **kwargs) -> None:
            if path_self.resolve() == locked_local.resolve():
                raise PermissionError("File locked by SMB client")
            orig_unlink(path_self, *args, **kwargs)

        with patch.object(Path, "unlink", flaky_unlink):
            self.engine.sync_from_remote()

        # Healthy sibling deletion succeeded, locked file stayed on disk
        self.assertFalse(normal_local.exists())
        self.assertTrue(locked_local.exists())

        # The failed unlink MUST be isolated as a file error, NOT silently dropped from StateDB!
        self.assertEqual(
            self.engine.stats.file_errors,
            1,
            "PermissionError on unlink() was swallowed instead of incrementing file_errors!",
        )
        self.assertEqual(
            self.engine.stats.remote_deletes_applied_locally,
            1,
            "Failed unlink() must not increment remote_deletes_applied_locally!",
        )
        self.assertIsNotNone(
            self.state.get("/Docs/locked.txt"),
            "StateDB dropped /Docs/locked.txt even though unlink() failed and the file is still on disk!",
        )
        # Ancestor ETags must NOT be stamped with the new remote ETag while deletion failed
        root_after = self.state.get("/")
        self.assertNotEqual(
            root_after.remote_etag if root_after else "",
            self.client.nodes["/"].etag,
            "Root ETag was stamped despite failed local deletion!",
        )

        # Crucially: reconcile_local_untracked() must NOT resurrect the locked file back to ownCloud!
        self.engine.reconcile_local_untracked()
        self.assertNotIn(
            "/Docs/locked.txt",
            self.client.nodes,
            "Locked remotely-deleted file was resurrected and re-uploaded to ownCloud!",
        )

    def test_bug_remote_dir_deletion_unlink_permission_error_swallowed_corrupts_state(self) -> None:
        """
        BUG EXPOSURE (engine.py:879-895): When a remotely deleted directory contains an unmodified
        file whose `unlink()` raises `PermissionError`, `_handle_remote_deletion()` swallows the
        `OSError`, wipes the directory subtree from `StateDB`, leaves the file on disk, and fails
        to record `file_errors` or `failed_deletion_ancestors`.
        """
        self.client.server_put_file("/Archive/locked.bin", b"locked-in-dir")
        self.client.server_put_file("/Archive/ok.bin", b"deletable")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        locked_local = self.local_dir / "Archive" / "locked.bin"
        self.client.server_delete("/Archive")

        orig_unlink = Path.unlink

        def flaky_unlink(path_self: Path, *args, **kwargs) -> None:
            if path_self.resolve() == locked_local.resolve():
                raise PermissionError("Locked inside remotely deleted dir")
            orig_unlink(path_self, *args, **kwargs)

        with patch.object(Path, "unlink", flaky_unlink):
            self.engine.sync_from_remote()

        self.assertTrue(locked_local.exists())
        self.assertGreaterEqual(
            self.engine.stats.file_errors,
            1,
            "PermissionError unlinking file inside remotely deleted dir was silently swallowed!",
        )
        self.assertIsNotNone(
            self.state.get("/Archive/locked.bin"),
            "StateDB removed locked file inside remotely deleted dir even though it remains on disk!",
        )
        # Must not resurrect on next local reconciliation
        self.engine.reconcile_local_untracked()
        self.assertNotIn(
            "/Archive/locked.bin",
            self.client.nodes,
            "Locked file inside remotely deleted dir was resurrected back to ownCloud!",
        )

    def test_bug_discover_endpoints_treats_429_401_408_and_unrecovered_404_as_succeeded(self) -> None:
        """
        BUG EXPOSURE (webdav.py:206-239): `discover_endpoints()` sets `webdav_probe_ok = True`
        (and thus `discovery_succeeded = True`) for ANY HTTP status < 500 — including transient
        `429 Too Many Requests`, `408 Request Timeout`, temporary `401 Unauthorized`, and `404` on
        a direct oCIS Space URL when `/graph/v1.0/me/drives` failed! This permanently latches
        `SyncDaemon._discovery_completed = True` with empty capabilities (no TUS, no DAV chunking,
        no push WebSocket, no oCIS space URL recovery).
        """
        # 1. Transient 429, 408, and 401 on standard URL must NOT report discovery_succeeded=True
        for status_code, reason in (
            (429, "Too Many Requests"),
            (408, "Request Timeout"),
            (401, "Unauthorized"),
        ):
            real_client = OwnCloudWebDAVClient(self.config)
            try:
                err_resp = _mock_resp(status_code, reason=reason)
                with (
                    patch.object(real_client.session, "request", return_value=err_resp),
                    patch.object(real_client.session, "get", return_value=err_resp),
                ):
                    caps = real_client.discover_endpoints()
                self.assertFalse(
                    caps.discovery_succeeded,
                    f"HTTP {status_code} ({reason}) must NOT set discovery_succeeded=True!",
                )
            finally:
                real_client.close()

        # 2. Direct oCIS Space URL returning 404 when LibreGraph /graph/v1.0/me/drives returns 503
        direct_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com/dav/spaces/1111-partial",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        direct_client = OwnCloudWebDAVClient(direct_cfg)
        try:
            with (
                patch.object(direct_client.session, "request", return_value=_mock_resp(404, reason="Not Found")),
                patch.object(direct_client.session, "get", return_value=_mock_resp(503, reason="Service Unavailable")),
            ):
                caps = direct_client.discover_endpoints()
            self.assertFalse(
                caps.discovery_succeeded,
                "Unrecovered 404 on direct oCIS URL (with 503 on LibreGraph) must NOT set discovery_succeeded=True!",
            )
        finally:
            direct_client.close()

    def test_bug_discover_endpoints_skips_options_when_propfind_has_tus_resumable_header(self) -> None:
        """
        BUG EXPOSURE (webdav.py:234, 242-252): Per TUS 1.0.0, servers return `Tus-Resumable: 1.0.0`
        on general responses (like PROPFIND), while `Tus-Max-Size` and `Tus-Extension` are advertised
        on `OPTIONS`. Because line 234 sets `caps.tus_supported = True` from PROPFIND, line 242
        (`if webdav_probe_ok and not caps.tus_supported:`) skips `OPTIONS`, missing `Tus-Max-Size`
        and `Tus-Extension`!
        """
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            propfind_resp = _mock_resp(207, headers={"Tus-Resumable": "1.0.0"})
            options_resp = _mock_resp(
                200,
                headers={
                    "Tus-Resumable": "1.0.0",
                    "Tus-Extension": "creation,checksum,termination",
                    "Tus-Max-Size": "104857600",
                },
            )
            ocs_404 = _mock_resp(404, reason="Not Found")

            methods_called: list[str] = []

            def fake_request(method: str, url: str, **kwargs):
                methods_called.append(method)
                if method == "PROPFIND":
                    return propfind_resp
                if method == "OPTIONS":
                    return options_resp
                raise AssertionError(f"Unexpected method {method}")

            with (
                patch.object(real_client.session, "request", side_effect=fake_request),
                patch.object(real_client.session, "get", return_value=ocs_404),
            ):
                caps = real_client.discover_endpoints()

            self.assertIn("OPTIONS", methods_called, "OPTIONS probe was skipped after PROPFIND returned Tus-Resumable!")
            self.assertTrue(caps.tus_supported)
            self.assertEqual(caps.tus_max_size, 104857600)
            self.assertIn("creation", caps.tus_extensions)
        finally:
            real_client.close()

    def test_bug_discover_endpoints_ocs_php_empty_array_aborts_chunking_and_tus_discovery(self) -> None:
        """
        BUG EXPOSURE (webdav.py:272-312): PHP-based ownCloud/Nextcloud OCS JSON encodes empty maps
        as `[]` (e.g., `core.status: []` or `notify_push.endpoints: []`). Calling `.get()` on those
        lists raises `AttributeError`, which `except Exception` catches before `dav.chunking` and
        `files.tus_support` are parsed!
        """
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            propfind_ok = _mock_resp(207)
            options_ok = _mock_resp(200)
            ocs_php_empty_lists = _mock_resp(
                200,
                json_data={
                    "ocs": {
                        "data": {
                            "version": {"string": "10.14.0"},
                            "capabilities": {
                                "core": {"status": []},
                                "notify_push": {"endpoints": []},
                                "dav": {"chunking": "1.0"},
                                "files": {
                                    "tus_support": {
                                        "version": "1.0.0",
                                        "max_chunk_size": 5242880,
                                        "extension": "creation,termination",
                                    }
                                },
                            },
                        }
                    }
                },
            )
            with (
                patch.object(real_client.session, "request", side_effect=[propfind_ok, options_ok]),
                patch.object(real_client.session, "get", return_value=ocs_php_empty_lists),
            ):
                caps = real_client.discover_endpoints()

            self.assertTrue(caps.dav_chunking_v2, "PHP empty list in core.status / notify_push.endpoints aborted DAV v2 discovery!")
            self.assertTrue(caps.tus_supported, "PHP empty list in core.status / notify_push.endpoints aborted TUS discovery!")
            self.assertEqual(caps.tus_max_chunk_size, 5242880)
        finally:
            real_client.close()

    def test_bug_tus_relative_location_drops_parent_subdir_without_trailing_slash(self) -> None:
        """
        BUG EXPOSURE (webdav.py:667, 696): For non-root files like `/Docs/Sub/big.bin`,
        `create_url = self._url_for("/Docs/Sub")` lacks a trailing slash, so `urljoin(create_url,
        "upload-xyz")` resolves to `.../Docs/upload-xyz` instead of `.../Docs/Sub/upload-xyz`!
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            upload_chunk_size_mb=1,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        real_client._capabilities = ServerCapabilities(tus_supported=True, tus_extensions=("creation",))
        big_file = self.local_dir / "Docs" / "Sub" / "big.bin"
        big_file.parent.mkdir(parents=True, exist_ok=True)
        payload = b"Z" * (1024 * 1024 + 16)
        big_file.write_bytes(payload)

        seen_urls: list[tuple[str, str]] = []

        def fake_req(method: str, url: str, **kwargs):
            seen_urls.append((method, url))
            if method == "POST":
                return _mock_resp(201, headers={"Location": "upload-xyz"})
            if method == "PATCH":
                offset = int(kwargs["headers"]["Upload-Offset"])
                next_off = offset + len(kwargs["data"])
                hdrs = {"Upload-Offset": str(next_off)}
                if next_off == len(payload):
                    hdrs["ETag"] = '"tus-rel-etag"'
                return _mock_resp(204, headers=hdrs)
            raise AssertionError(method)

        try:
            with patch.object(real_client.session, "request", side_effect=fake_req):
                real_client.upload_file("/Docs/Sub/big.bin", big_file)

            patch_urls = [u for m, u in seen_urls if m == "PATCH"]
            self.assertTrue(patch_urls)
            self.assertEqual(
                patch_urls[0],
                "https://owncloud.example.com/remote.php/dav/files/nasuser/Docs/Sub/upload-xyz",
                f"Relative TUS Location dropped parent subdir /Sub/: got {patch_urls[0]!r}",
            )
        finally:
            real_client.close()

    def test_bug_409_recovery_mkcol_on_remote_file_corrupts_statedb_and_skips_invalidation(self) -> None:
        """
        BUG EXPOSURE (webdav.py:888-891, engine.py:1198-1208, 1397-1409): When remote replaces
        directory `/Docs` with a regular FILE `/Docs`, uploading `/Docs/Sub/a.txt` gets HTTP 409.
        `_ensure_remote_dir_chain("/Docs/Sub", force=True)` calls `mkcol("/Docs")` -> server returns
        `405 Method Not Allowed` -> `mkcol()` calls `propfind_depth0("/Docs")`, ignores
        `item.is_dir == False`, and returns the file's ETag! `_ensure_remote_dir_chain` then
        corrupts `StateDB` by upserting `/Docs` as `is_dir=True` with the remote file's ETag, and
        when `mkcol("/Docs/Sub")` fails with 409, `_invalidate_ancestor_dir_etags` never runs!
        """
        self.client.server_put_file("/Docs/Sub/a.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote replaces /Docs directory with a regular file /Docs
        self.client.server_delete("/Docs")
        self.client.server_put_file("/Docs", b"i-am-now-a-file")
        remote_file_etag = self.client.nodes["/Docs"].etag

        local_a = self.local_dir / "Docs" / "Sub" / "a.txt"
        local_a.write_bytes(b"local-edit-v2")
        os.utime(local_a, (1700500000.0, 1700500000.0))

        # Use real OwnCloudWebDAVClient.mkcol logic against a simulated 405 + file propfind
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            def fake_upload(rel_path: str, local_source: Path, **kwargs):
                raise _http_error(409, "Conflict")

            def fake_session_request(method: str, url: str, **kwargs):
                if method == "MKCOL" and url.endswith("/Docs"):
                    return _mock_resp(405, reason="Method Not Allowed")
                if method == "MKCOL" and url.endswith("/Docs/Sub"):
                    return _mock_resp(409, reason="Conflict")
                raise AssertionError(f"Unexpected {method} {url}")

            def fake_propfind0(rel_path: str):
                if rel_path == "/Docs":
                    return RemoteItem(rel_path="/Docs", is_dir=False, etag=remote_file_etag)
                return self.client.propfind_depth0(rel_path)

            engine_real = SyncEngine(self.config, self.state, real_client)
            with (
                patch.object(real_client, "upload_file", side_effect=fake_upload),
                patch.object(real_client.session, "request", side_effect=fake_session_request),
                patch.object(real_client, "propfind_depth0", side_effect=fake_propfind0),
            ):
                try:
                    engine_real.sync_local_paths(["/Docs/Sub/a.txt"])
                except (WebDAVProtocolError, requests.HTTPError):
                    pass

            docs_entry = self.state.get("/Docs")
            # /Docs MUST NOT be stamped as is_dir=True with the remote file's ETag!
            self.assertFalse(
                docs_entry is not None and docs_entry.is_dir and docs_entry.remote_etag == remote_file_etag,
                "mkcol() accepted HTTP 405 on a remote FILE and corrupted StateDB with is_dir=True + file ETag!",
            )
            # Root ETag must have been invalidated so the next remote sync discovers /Docs became a file
            root_entry = self.state.get("/")
            self.assertEqual(
                root_entry.remote_etag if root_entry else "",
                "",
                "Ancestor '/' ETag was not invalidated when 409 parent recovery failed mid-chain!",
            )
        finally:
            real_client.close()

    def test_bug_discover_endpoints_debug_logs_leak_url_userinfo_credentials(self) -> None:
        """
        BUG EXPOSURE (webdav.py:252, 312): When OWNCLOUD_URL contains embedded userinfo credentials
        (`https://user:secret@host`) and the OPTIONS or OCS probe raises a RequestException,
        `discover_endpoints()` logs raw `ocs_url` and `exc` at DEBUG level, leaking the password!
        """
        secret_pw = "URL_Embedded_UltraSecret_999"
        cfg = SyncConfig(
            owncloud_url=f"https://nasuser:{secret_pw}@owncloud.example.com",
            username="nasuser",
            password=secret_pw,
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        try:
            def fake_request(method: str, url: str, **kwargs):
                if method == "PROPFIND":
                    return _mock_resp(207)
                if method == "OPTIONS":
                    raise requests.ConnectionError(f"OPTIONS failed for url: {url}")
                raise AssertionError(method)

            def fake_get(url: str, **kwargs):
                raise requests.ConnectionError(f"GET failed for url: {url}")

            with (
                self.assertLogs("owncloud_sync.webdav", level="DEBUG") as cm,
                patch.object(real_client.session, "request", side_effect=fake_request),
                patch.object(real_client.session, "get", side_effect=fake_get),
            ):
                real_client.discover_endpoints()

            joined = "\n".join(cm.output)
            self.assertNotIn(
                secret_pw,
                joined,
                f"Embedded credential leaked into webdav DEBUG logs: {joined}",
            )
        finally:
            real_client.close()

    def test_bug_dav_chunking_string_zero_falsely_enables_chunking(self) -> None:
        """
        BUG EXPOSURE (webdav.py:285): `if isinstance(dav_caps, dict) and dav_caps.get("chunking"):`
        treats `"0"` or `"false"` as truthy in Python, falsely enabling DAV chunking v2!
        """
        for disabled_val in ("0", "false", "False"):
            real_client = OwnCloudWebDAVClient(self.config)
            try:
                ocs_disabled = _mock_resp(
                    200,
                    json_data={
                        "ocs": {
                            "data": {
                                "version": {"string": "10.14.0"},
                                "capabilities": {
                                    "dav": {"chunking": disabled_val},
                                },
                            }
                        }
                    },
                )
                with (
                    patch.object(real_client.session, "request", side_effect=[_mock_resp(207), _mock_resp(200)]),
                    patch.object(real_client.session, "get", return_value=ocs_disabled),
                ):
                    caps = real_client.discover_endpoints()
                self.assertFalse(
                    caps.dav_chunking_v2,
                    f"OCS dav.chunking={disabled_val!r} must NOT enable dav_chunking_v2!",
                )
            finally:
                real_client.close()

    def test_bug_tus_same_origin_explicit_default_port_rejected(self) -> None:
        """
        BUG EXPOSURE (webdav.py:697-705): Comparing raw `netloc.lower()` rejects valid same-origin
        TUS `Location` URLs that include an explicit default port (`:443` for HTTPS or `:80` for HTTP).
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            upload_chunk_size_mb=1,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        real_client._capabilities = ServerCapabilities(tus_supported=True, tus_extensions=("creation",))
        big_file = self.local_dir / "port_test.bin"
        payload = b"P" * (1024 * 1024 + 32)
        big_file.write_bytes(payload)

        def fake_req(method: str, url: str, **kwargs):
            if method == "POST":
                return _mock_resp(
                    201,
                    headers={"Location": "https://owncloud.example.com:443/remote.php/dav/tus/u1"},
                )
            if method == "PATCH":
                next_off = int(kwargs["headers"]["Upload-Offset"]) + len(kwargs["data"])
                hdrs = {"Upload-Offset": str(next_off)}
                if next_off == len(payload):
                    hdrs["ETag"] = '"port443-etag"'
                return _mock_resp(204, headers=hdrs)
            raise AssertionError(method)

        try:
            with patch.object(real_client.session, "request", side_effect=fake_req):
                etag = real_client.upload_file("/port_test.bin", big_file)
            self.assertEqual(etag, "port443-etag")

            # Non-default port and embedded userinfo MUST still be rejected as different origin!
            for bad_loc in (
                "https://owncloud.example.com:8443/remote.php/dav/tus/u2",
                "https://evil:pw@owncloud.example.com/remote.php/dav/tus/u3",
            ):
                with patch.object(
                    real_client.session,
                    "request",
                    return_value=_mock_resp(201, headers={"Location": bad_loc}),
                ):
                    with self.assertRaisesRegex(WebDAVProtocolError, "different origin"):
                        real_client.upload_file("/port_test.bin", big_file)
        finally:
            real_client.close()

    # =========================================================================
    # SECTION B: Passing Independent Adversarial & Invariant Tests
    # =========================================================================

    def test_zero_churn_after_isolated_error_recovery_and_local_poison_push(self) -> None:
        """
        Zero-churn invariants:
        1. Local batch with poison 413 + healthy file refreshes ancestor ETags so next remote
           check does 1 Depth:0 and 0 Depth:1 scans.
        2. After a remote per-file 403 error recovers, subsequent idle check does 1 Depth:0 and 0 Depth:1.
        3. After HTTP 409 parent recovery, one remote check reconciles siblings and then idle returns to 0 Depth:1.
        """
        self.client.server_put_file("/Good/a.txt", b"good-a")
        self.client.server_put_file("/Bad/b.txt", b"bad-b")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # 1. Local push with poison 413 + healthy sibling
        (self.local_dir / "Good" / "ok_upload.txt").write_bytes(b"ok-up")
        (self.local_dir / "Good" / "poison.bin").write_bytes(b"too-big")
        orig_upload = self.client.upload_file

        def reject_poison(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Good/poison.bin":
                raise _http_error(413, "Payload Too Large")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=reject_poison),
        ):
            self.engine.sync_local_paths(["/Good/ok_upload.txt", "/Good/poison.bin"])

        self.assertEqual(self.engine.stats.file_errors, 1)
        self.assertIn("/Good/ok_upload.txt", self.client.nodes)

        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        changed = self.engine.sync_from_remote()
        self.assertFalse(changed)
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

        # 2. Remote error on /Bad/new.txt leaves /Good pruned and /Bad retried; once fixed, idle is 0 Depth:1
        self.client.server_put_file("/Bad/new.txt", b"new-bad")
        orig_dl = self.client.download_file

        def fail_bad(rel_path: str, local_target: Path, *args, **kwargs):
            if rel_path == "/Bad/new.txt":
                raise _http_error(423, "Locked")
            return orig_dl(rel_path, local_target, *args, **kwargs)

        pruned_before = self.engine.stats.pruned_unchanged_dirs
        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "download_file", side_effect=fail_bad),
        ):
            self.assertTrue(self.engine.sync_from_remote())
        self.assertGreater(self.engine.stats.pruned_unchanged_dirs, pruned_before)

        # Recovery pass downloads /Bad/new.txt, then idle check must do 1 Depth:0 and 0 Depth:1
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual((self.local_dir / "Bad" / "new.txt").read_bytes(), b"new-bad")

        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_all_permanent_http_errors_isolated_and_transient_errors_propagate(self) -> None:
        """Every code in PERMANENT_FILE_HTTP_ERRORS is isolated; 401/404/412/429/5xx/WebDAVProtocolError propagate."""
        self.engine.sync_from_remote()

        # All 7 permanent codes isolated on remote download + exposed via /stats
        for idx, code in enumerate(sorted(PERMANENT_FILE_HTTP_ERRORS)):
            self.client.server_put_file(f"/Err/f_{code}.txt", f"data-{idx}".encode())
        self.client.server_put_file("/Err/healthy.txt", b"always-ok")

        orig_dl = self.client.download_file

        def status_based_dl(rel_path: str, local_target: Path, *args, **kwargs):
            for code in PERMANENT_FILE_HTTP_ERRORS:
                if rel_path == f"/Err/f_{code}.txt":
                    raise _http_error(code, f"Err-{code}")
            return orig_dl(rel_path, local_target, *args, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "download_file", side_effect=status_based_dl),
        ):
            self.engine.sync_from_remote()

        self.assertEqual((self.local_dir / "Err" / "healthy.txt").read_bytes(), b"always-ok")
        self.assertEqual(self.engine.stats.file_errors, len(PERMANENT_FILE_HTTP_ERRORS))

        # Verify GET /stats exposes file_errors and leaks NO secrets; verify POST /notify secret auth
        server = WebhookAndHealthServer(self.config, self.engine, on_trigger=lambda _: None)
        server.start()
        try:
            port = server._server.server_port
            with urlopen_local(f"http://127.0.0.1:{port}/health") as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(json.loads(resp.read().decode())["status"], "ok")

            with urlopen_local(f"http://127.0.0.1:{port}/stats") as resp:
                raw_stats = resp.read().decode()
                stats_json = json.loads(raw_stats)
            self.assertEqual(stats_json["file_errors"], len(PERMANENT_FILE_HTTP_ERRORS))
            self.assertNotIn(self.config.password, raw_stats)
            self.assertNotIn(self.config.webhook_secret, raw_stats)

            # POST /notify rejected without secret, accepted with X-Webhook-Secret or Bearer
            req_unauth = urllib.request.Request(f"http://127.0.0.1:{port}/notify", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urlopen_local(req_unauth)
            self.assertEqual(ctx.exception.code, 401)
            ctx.exception.close()

            req_auth = urllib.request.Request(
                f"http://127.0.0.1:{port}/notify",
                method="POST",
                headers={"Authorization": f"Bearer {self.config.webhook_secret}"},
            )
            with urlopen_local(req_auth) as resp:
                self.assertEqual(resp.status, 202)
        finally:
            server.stop()

        # Non-isolatable errors MUST propagate out of sync_from_remote()
        self.client.server_put_file("/Err/transient.txt", b"t")
        for exc in (
            _http_error(401, "Unauthorized"),
            _http_error(404, "Not Found"),
            _http_error(412, "Precondition Failed"),
            _http_error(429, "Too Many Requests"),
            _http_error(500, "Internal Server Error"),
            _http_error(503, "Service Unavailable"),
            requests.ConnectionError("net down"),
            requests.Timeout("timed out"),
            WebDAVProtocolError("corrupt"),
        ):
            with patch.object(self.client, "download_file", side_effect=exc):
                with self.assertRaises(type(exc)):
                    self.engine.sync_from_remote()

    def test_remote_subdir_403_and_offline_delete_403_and_423_are_isolated(self) -> None:
        """
        1. Subdirectory PROPFIND Depth:1 returning 403 isolates only that subdir; sibling dirs sync & prune.
        2. Offline local deletion pushing 403/423 isolates failed delete while healthy offline deletes push.
        """
        self.client.server_put_file("/Public/ok.txt", b"pub")
        self.client.server_put_file("/Restricted/secret.txt", b"sec")

        orig_p1 = self.client.propfind_depth1

        def forbid_restricted(rel_path: str = "/"):
            if rel_path == "/Restricted":
                raise _http_error(403, "Forbidden")
            return orig_p1(rel_path)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "propfind_depth1", side_effect=forbid_restricted),
        ):
            self.engine.sync_from_remote()

        self.assertEqual((self.local_dir / "Public" / "ok.txt").read_bytes(), b"pub")
        self.assertIsNotNone(self.state.get("/Public"))
        self.assertIsNone(self.state.get("/Restricted"))
        self.assertEqual(self.engine.stats.file_errors, 1)

        # Now let full sync complete, then delete two files locally offline: one returns 423 Locked
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()
        (self.local_dir / "Public" / "ok.txt").unlink()
        (self.local_dir / "Restricted" / "secret.txt").unlink()

        orig_del = self.client.delete

        def lock_secret_delete(rel_path: str, **kwargs):
            if rel_path == "/Restricted/secret.txt":
                raise _http_error(423, "Locked")
            return orig_del(rel_path, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "delete", side_effect=lock_secret_delete),
        ):
            self.engine.reconcile_local_untracked()

        # /Public/ok.txt deleted remotely; /Restricted/secret.txt isolated & retained in StateDB
        self.assertNotIn("/Public/ok.txt", self.client.nodes)
        self.assertIn("/Restricted/secret.txt", self.client.nodes)
        self.assertIsNotNone(self.state.get("/Restricted/secret.txt"))
        self.assertEqual(self.engine.stats.file_errors, 2)

    def test_http_409_boundaries_root_file_double_409_and_409_then_412_conflict(self) -> None:
        """
        1. HTTP 409 on a root-level file `/top.txt` does NOT attempt MKCOL `/` and isolates on 1st attempt.
        2. Persistent HTTP 409 on a nested file retries at most once (2 attempts) then isolates cleanly.
        3. HTTP 409 followed by HTTP 412 on retry resolves conflict via `keep_both` without data loss.
        """
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # 1. Root-level 409
        top = self.local_dir / "top.txt"
        top.write_bytes(b"root-409")
        root_attempts = 0

        def always_409(rel_path: str, local_source: Path, **kwargs):
            nonlocal root_attempts
            root_attempts += 1
            raise _http_error(409, "Conflict")

        mkcol_before = self.client.mkcol_requests
        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=always_409),
        ):
            self.engine.sync_local_paths(["/top.txt"])
        self.assertEqual(root_attempts, 1)
        self.assertEqual(self.client.mkcol_requests, mkcol_before)
        self.assertEqual(self.engine.stats.file_errors, 1)

        # 2. Nested double 409 retries exactly once (2 attempts total), no infinite recursion
        nested = self.local_dir / "DirA" / "SubB" / "bad.txt"
        nested.parent.mkdir(parents=True, exist_ok=True)
        nested.write_bytes(b"double-409")
        nested_attempts = 0

        def nested_always_409(rel_path: str, local_source: Path, **kwargs):
            nonlocal nested_attempts
            nested_attempts += 1
            raise _http_error(409, "Conflict")

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=nested_always_409),
        ):
            self.engine.sync_local_paths(["/DirA/SubB/bad.txt"])
        self.assertEqual(nested_attempts, 2)
        self.assertEqual(self.engine.stats.file_errors, 2)

        # 3. 409 -> parent recreated -> retry hits 412 (another client recreated the file!) -> keep_both conflict
        raced = self.local_dir / "DirC" / "raced.txt"
        raced.parent.mkdir(parents=True, exist_ok=True)
        raced.write_bytes(b"local-raced-version")
        self.client.mkcol("/DirC")
        self.state.upsert("/DirC", is_dir=True, remote_etag="old-dirc")
        self.client.server_delete("/DirC")

        orig_upload = self.client.upload_file
        race_call = 0

        def upload_409_then_412(rel_path: str, local_source: Path, **kwargs):
            nonlocal race_call
            if rel_path == "/DirC/raced.txt":
                race_call += 1
                if race_call == 1:
                    raise _http_error(409, "Conflict")
                if race_call == 2:
                    # Another client created /DirC/raced.txt between MKCOL and retry PUT
                    self.client.server_put_file("/DirC/raced.txt", b"other-client-version")
                    raise _http_error(412, "Precondition Failed")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=upload_409_then_412),
        ):
            self.engine.sync_local_paths(["/DirC/raced.txt"])

        self.assertEqual(race_call, 2)
        self.assertEqual(raced.read_bytes(), b"other-client-version")
        conflict_copies = list((self.local_dir / "DirC").glob("raced (conflict *).txt"))
        self.assertEqual(len(conflict_copies), 1)
        self.assertEqual(conflict_copies[0].read_bytes(), b"local-raced-version")

    def test_format_isolated_file_error_redacts_urls_and_credentials(self) -> None:
        """`_format_isolated_file_error` must never leak credentials or full server URLs."""
        secret_url = "https://nasuser:TopSecret99@owncloud.example.com/dav/spaces/id$sec/file.txt"
        http_err = _http_error(403, "Forbidden", url=secret_url)
        formatted_http = SyncEngine._format_isolated_file_error(http_err)
        self.assertEqual(formatted_http, "HTTP 403 (Forbidden)")
        self.assertNotIn("TopSecret99", formatted_http)
        self.assertNotIn("owncloud.example.com", formatted_http)

        os_err = PermissionError(f"Failed writing for url: {secret_url} ref {secret_url}")
        formatted_os = SyncEngine._format_isolated_file_error(os_err)
        self.assertNotIn("TopSecret99", formatted_os)
        self.assertNotIn("owncloud.example.com", formatted_os)

    def test_active_suppression_nested_refcounts_long_download_and_time_pruning(self) -> None:
        """
        1. Nested `active_local_suppression` ref-counts properly even when inner fails.
        2. Simulated 3600s slow download stays suppressed until context exit, then expires after post_duration.
        3. Time-based pruning cleans expired entries after 30s even when len(_suppressed_paths) < 64.
        """
        # 1. Nested refcounting with inner exception
        with self.engine.active_local_suppression("/Nested/a.bin", post_duration_sec=2.0):
            self.assertTrue(self.engine.is_local_path_suppressed("/Nested/a.bin"))
            with self.assertRaises(RuntimeError):
                with self.engine.active_local_suppression("/Nested/a.bin", post_duration_sec=2.0):
                    self.assertEqual(self.engine._active_suppressed_counts["/Nested/a.bin"], 2)
                    raise RuntimeError("inner failed")
            # Outer is still active -> MUST remain suppressed!
            self.assertEqual(self.engine._active_suppressed_counts["/Nested/a.bin"], 1)
            self.assertTrue(self.engine.is_local_path_suppressed("/Nested/a.bin"))
        # Outer succeeded -> active count cleared, post-duration suppression set
        self.assertNotIn("/Nested/a.bin", self.engine._active_suppressed_counts)
        self.assertTrue(self.engine.is_local_path_suppressed("/Nested/a.bin"))

        # 2. 3600s simulated slow download via mocked monotonic clock
        fake_clock = [1000.0]
        with patch("owncloud_sync.engine.time.monotonic", side_effect=lambda: fake_clock[0]):
            with self.engine.active_local_suppression("/Slow/movie.mkv", post_duration_sec=1.5):
                fake_clock[0] += 3600.0
                self.assertTrue(self.engine.is_local_path_suppressed("/Slow/movie.mkv"))
            # At +1.0s after exit: still suppressed
            fake_clock[0] += 1.0
            self.assertTrue(self.engine.is_local_path_suppressed("/Slow/movie.mkv"))
            # At +2.0s after exit: expired
            fake_clock[0] += 1.0
            self.assertFalse(self.engine.is_local_path_suppressed("/Slow/movie.mkv"))

        # 3. Time-based pruning with < 64 entries
        self.engine._suppressed_paths.clear()
        self.engine._last_suppression_prune = 100.0
        self.engine._suppressed_paths["/old1.txt"] = 105.0
        self.engine._suppressed_paths["/old2.txt"] = 110.0
        with patch("owncloud_sync.engine.time.monotonic", return_value=140.0):
            self.engine.suppress_local_path("/new.txt", duration_sec=5.0)
        self.assertEqual(set(self.engine._suppressed_paths.keys()), {"/new.txt"})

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

    def test_chunked_upload_boundaries_special_chars_fallback_and_protocol_errors(self) -> None:
        """
        Verifies:
        1. Exact boundary: size == chunk_size uses single PUT; size == chunk_size + 1 uses chunking.
        2. TUS `tus_max_size` exceeded falls back to DAV chunking v2 (or single PUT if unavailable).
        3. Unicode, spaces, '#', '&', '+', '%20' filenames in TUS (Base64) and DAV v2 (Destination).
        4. Missing ETag on final TUS PATCH / DAV v2 MOVE falls back to propfind_depth0().
        5. TUS & DAV v2 protocol violations trigger cleanup DELETE even if cleanup fails, and
           never increment `chunked_uploads`.
        6. Intermediate TUS PATCHes do NOT send If-Match/If-None-Match (only POST + final PATCH).
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            upload_chunk_size_mb=1,
        )
        one_mb = 1024 * 1024
        exact_file = self.local_dir / "exact_1mb.bin"
        exact_file.write_bytes(b"E" * one_mb)
        over_file = self.local_dir / "résumé 100% #1 & a+b.bin"
        over_payload = b"1" * one_mb + b"2" * 64
        over_file.write_bytes(over_payload)

        real_client = OwnCloudWebDAVClient(cfg)
        try:
            # 1. Exact boundary (size == chunk_size) -> single PUT even when TUS + DAV v2 supported
            real_client._capabilities = ServerCapabilities(
                tus_supported=True,
                dav_chunking_v2=True,
                dav_uploads_url="https://owncloud.example.com/remote.php/dav/uploads/nasuser",
            )
            with patch.object(
                real_client.session,
                "put",
                return_value=_mock_resp(201, headers={"ETag": '"exact-put"'}),
            ) as mock_put:
                etag = real_client.upload_file("/exact_1mb.bin", exact_file)
            self.assertEqual(etag, "exact-put")
            self.assertEqual(real_client.chunked_uploads, 0)
            mock_put.assert_called_once()

            # 2. TUS with Unicode/special chars, intermediate PATCH header check, and missing ETag -> propfind fallback
            real_client._capabilities = ServerCapabilities(
                tus_supported=True,
                tus_max_chunk_size=512 * 1024,  # 3 chunks for 1MB+64B
            )
            patch_headers_list: list[dict[str, str]] = []
            post_headers_seen: dict[str, str] = {}

            def tus_no_etag(method: str, url: str, **kwargs):
                hdrs = dict(kwargs.get("headers") or {})
                if method == "POST":
                    post_headers_seen.update(hdrs)
                    return _mock_resp(201, headers={"Location": "/remote.php/dav/tus/special-1"})
                if method == "PATCH":
                    patch_headers_list.append(hdrs)
                    next_off = int(hdrs["Upload-Offset"]) + len(kwargs["data"])
                    return _mock_resp(204, headers={"Upload-Offset": str(next_off)})
                raise AssertionError(method)

            special_rel = "/Docs/résumé 100% #1 & a+b.bin"
            with (
                patch.object(real_client.session, "request", side_effect=tus_no_etag),
                patch.object(
                    real_client,
                    "propfind_depth0",
                    return_value=RemoteItem(rel_path=special_rel, is_dir=False, etag="propfind-tus-etag"),
                ) as mock_p0,
            ):
                etag = real_client.upload_file(special_rel, over_file, if_match="prev-etag")

            self.assertEqual(etag, "propfind-tus-etag")
            mock_p0.assert_called_once_with(special_rel)
            self.assertEqual(real_client.chunked_uploads, 1)
            expected_b64 = base64.b64encode("résumé 100% #1 & a+b.bin".encode("utf-8")).decode("ascii")
            self.assertIn(f"filename {expected_b64}", post_headers_seen["Upload-Metadata"])
            self.assertEqual(len(patch_headers_list), 3)
            # Intermediate PATCHes must NOT send If-Match; only the final PATCH sends it
            self.assertNotIn("If-Match", patch_headers_list[0])
            self.assertNotIn("If-Match", patch_headers_list[1])
            self.assertEqual(patch_headers_list[2].get("If-Match"), '"prev-etag"')

            # 3. tus_max_size exceeded -> falls back to DAV chunking v2 with percent-encoded Destination + propfind ETag fallback
            real_client._capabilities = ServerCapabilities(
                tus_supported=True,
                tus_max_size=1024,  # Too small for over_file -> must skip TUS and use DAV v2
                dav_chunking_v2=True,
                dav_uploads_url="https://owncloud.example.com/remote.php/dav/uploads/nasuser",
            )
            dav_move_headers: dict[str, str] = {}

            def dav_v2_no_etag(method: str, url: str, **kwargs):
                if method == "MKCOL":
                    return _mock_resp(201)
                if method == "MOVE":
                    dav_move_headers.update(kwargs.get("headers") or {})
                    return _mock_resp(204)
                raise AssertionError(method)

            with (
                patch.object(real_client.session, "request", side_effect=dav_v2_no_etag),
                patch.object(real_client.session, "put", return_value=_mock_resp(201)),
                patch.object(
                    real_client,
                    "propfind_depth0",
                    return_value=RemoteItem(rel_path=special_rel, is_dir=False, etag="propfind-dav-etag"),
                ) as mock_p0_dav,
            ):
                etag = real_client.upload_file(special_rel, over_file, if_match="prev-dav")

            self.assertEqual(etag, "propfind-dav-etag")
            mock_p0_dav.assert_called_once_with(special_rel)
            self.assertEqual(real_client.chunked_uploads, 2)
            self.assertEqual(dav_move_headers["Overwrite"], "T")
            self.assertEqual(dav_move_headers["If-Match"], '"prev-dav"')
            self.assertIn("r%C3%A9sum%C3%A9%20100%25%20%231%20%26%20a%2Bb.bin", dav_move_headers["Destination"])

            # 4. TUS protocol errors: scheme downgrade (http vs https), offset mismatch, cleanup failure doesn't mask error
            real_client._capabilities = ServerCapabilities(tus_supported=True)
            downgrade_resp = _mock_resp(201, headers={"Location": "http://owncloud.example.com/remote.php/dav/tus/u"})
            with patch.object(real_client.session, "request", return_value=downgrade_resp):
                with self.assertRaisesRegex(WebDAVProtocolError, "different origin"):
                    real_client.upload_file("/over.bin", over_file)

            missing_loc_resp = _mock_resp(201, headers={})
            with patch.object(real_client.session, "request", return_value=missing_loc_resp):
                with self.assertRaisesRegex(WebDAVProtocolError, "no Location"):
                    real_client.upload_file("/over.bin", over_file)

            cleanup_attempted = []

            def tus_bad_offset_and_cleanup_fails(method: str, url: str, **kwargs):
                if method == "POST":
                    return _mock_resp(201, headers={"Location": "/remote.php/dav/tus/bad-off"})
                if method == "PATCH":
                    return _mock_resp(204, headers={"Upload-Offset": "999"})
                if method == "DELETE":
                    cleanup_attempted.append(url)
                    raise requests.ConnectionError("cleanup network fail")
                raise AssertionError(method)

            with patch.object(real_client.session, "request", side_effect=tus_bad_offset_and_cleanup_fails):
                with self.assertRaisesRegex(WebDAVProtocolError, "Upload-Offset mismatch"):
                    real_client.upload_file("/over.bin", over_file)
            self.assertEqual(len(cleanup_attempted), 1)
            self.assertEqual(real_client.chunked_uploads, 2)

            # 5. DAV v2 protocol error on MOVE (unexpected 207) cleans up staging dir even if DELETE raises
            real_client._capabilities = ServerCapabilities(
                dav_chunking_v2=True,
                dav_uploads_url="https://owncloud.example.com/remote.php/dav/uploads/nasuser",
            )
            dav_cleanup = []

            def dav_bad_move(method: str, url: str, **kwargs):
                if method == "MKCOL":
                    return _mock_resp(201)
                if method == "MOVE":
                    return _mock_resp(207)
                raise AssertionError(method)

            def failing_delete(url: str, **kwargs):
                dav_cleanup.append(url)
                raise requests.ConnectionError("cleanup fail")

            with (
                patch.object(real_client.session, "request", side_effect=dav_bad_move),
                patch.object(real_client.session, "put", return_value=_mock_resp(201)),
                patch.object(real_client.session, "delete", side_effect=failing_delete),
            ):
                with self.assertRaisesRegex(WebDAVProtocolError, "Expected HTTP 201/204"):
                    real_client.upload_file("/over.bin", over_file)
            self.assertEqual(len(dav_cleanup), 1)
            self.assertEqual(real_client.chunked_uploads, 2)
        finally:
            real_client.close()

    def test_state_db_phase2_upgrade_and_config_chunk_size_env_errors(self) -> None:
        """
        1. Upgrading a legacy user_version=0 StateDB preserves existing rows and sets user_version=1 & busy_timeout=5000.
        2. Invalid SYNC_UPLOAD_CHUNK_SIZE_MB env values fail fast with ValueError.
        """
        legacy_path = self.base / "legacy.db"
        conn = sqlite3.connect(str(legacy_path))
        conn.execute(
            """
            CREATE TABLE sync_state (
                rel_path TEXT PRIMARY KEY,
                parent_path TEXT,
                is_dir INTEGER NOT NULL,
                remote_etag TEXT NOT NULL,
                remote_file_id TEXT,
                local_mtime REAL NOT NULL DEFAULT 0,
                local_size INTEGER NOT NULL DEFAULT 0,
                last_synced_at REAL NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO sync_state VALUES ('/Docs/a.txt', '/Docs', 0, 'etag-1', 'fid-1', 100.0, 42, 200.0)"
        )
        conn.commit()
        conn.close()

        upgraded = StateDB(legacy_path)
        try:
            self.assertEqual(upgraded._conn.execute("PRAGMA user_version;").fetchone()[0], StateDB.SCHEMA_VERSION)
            self.assertEqual(upgraded._conn.execute("PRAGMA busy_timeout;").fetchone()[0], 5000)
            entry = upgraded.get("/Docs/a.txt")
            self.assertIsNotNone(entry)
            self.assertEqual(entry.remote_etag, "etag-1")
            self.assertEqual(entry.local_size, 42)
        finally:
            upgraded.close()

        # Invalid env strings for SYNC_UPLOAD_CHUNK_SIZE_MB
        base_env = {
            "OWNCLOUD_URL": "https://owncloud.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
        }
        empty_env_file = self.base / "empty.env"
        empty_env_file.write_text("", encoding="utf-8")
        for bad_val in ("", "abc", "12.5", "-10"):
            with patch.dict(os.environ, {**base_env, "SYNC_UPLOAD_CHUNK_SIZE_MB": bad_val}, clear=True):
                with self.assertRaisesRegex(ValueError, "SYNC_UPLOAD_CHUNK_SIZE_MB"):
                    SyncConfig.from_env(dotenv_path=empty_env_file)

        with patch.dict(os.environ, {**base_env, "SYNC_UPLOAD_CHUNK_SIZE_MB": "25"}, clear=True):
            cfg = SyncConfig.from_env(dotenv_path=empty_env_file)
        self.assertEqual(cfg.upload_chunk_size_mb, 25)
        self.assertEqual(cfg.upload_chunk_size_bytes, 25 * 1024 * 1024)

    def test_daemon_backoff_overflow_http_date_retry_after_and_upload_only_offline_recovery(self) -> None:
        """
        1. Coordinator backoff survives 1100+ consecutive failures without OverflowError, respects
           HTTP-date Retry-After, caps at max(300, root_check_interval_sec), and ignores Retry-After: 0.
        2. Offline boot in upload_only mode recovers discovery, pushes offline local files, starts
           NO ServerPushListener, and performs 0 GETs and 0 Depth:1 scans.
        """
        cfg_long = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=600.0,
        )
        d_long = SyncDaemon(cfg_long)
        try:
            self.assertEqual(d_long._remote_max_backoff_sec, 600.0)
            d_long._remote_consecutive_failures = 1100
            delay = d_long._record_remote_failure_backoff(requests.ConnectionError("down"))
            self.assertEqual(delay, 600.0)
        finally:
            d_long.stop()

        # Retry-After HTTP-date, clamping, and Retry-After: 0
        daemon_ra = SyncDaemon(self.config)
        try:
            future_dt = datetime.now(timezone.utc) + timedelta(seconds=90)
            http_date = email.utils.format_datetime(future_dt, usegmt=True)
            d_date = daemon_ra._record_remote_failure_backoff(
                _http_error(503, "Service Unavailable", {"Retry-After": http_date})
            )
            self.assertGreater(d_date, 80.0)
            self.assertLessEqual(d_date, 95.0)

            d_clamped = daemon_ra._record_remote_failure_backoff(
                _http_error(429, "Too Many Requests", {"Retry-After": "99999"})
            )
            self.assertEqual(d_clamped, 300.0)

            daemon_ra._reset_remote_backoff()
            d_zero = daemon_ra._record_remote_failure_backoff(
                _http_error(503, "Service Unavailable", {"Retry-After": "0"})
            )
            self.assertAlmostEqual(d_zero, self.config.root_check_interval_sec, places=4)
        finally:
            daemon_ra.stop()

        # Offline boot in upload_only mode
        up_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.base / "state_up" / "state.db",
            sync_direction="upload_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
            local_debounce_sec=0.02,
        )
        up_client = FakeOwnCloudWebDAVClient(up_cfg)
        up_client.server_put_file("/RemoteOnly/do_not_pull.txt", b"remote")
        (self.local_dir / "local_offline_upload.txt").write_bytes(b"push-me-on-reconnect")

        daemon_up = SyncDaemon(up_cfg)
        daemon_up.client.close()
        daemon_up.client = up_client
        daemon_up.engine = SyncEngine(up_cfg, daemon_up.state, up_client)
        daemon_up.watcher = LocalSyncWatcher(
            daemon_up.engine,
            debounce_sec=0.02,
            error_formatter=daemon_up._format_network_error,
            retry_initial_backoff_sec=0.02,
        )

        disc_calls = 0

        def recover_discovery() -> ServerCapabilities:
            nonlocal disc_calls
            disc_calls += 1
            if disc_calls == 1:
                return ServerCapabilities(discovery_succeeded=False)
            return ServerCapabilities(
                server_product="ownCloud",
                version_string="10.14",
                websocket_push_url="wss://owncloud.example.com/push/ws",
                discovery_succeeded=True,
            )

        orig_reconcile = daemon_up.engine.reconcile_local_untracked

        def reconcile_then_stop() -> int:
            res = orig_reconcile()
            daemon_up.request_stop()
            return res

        push_starts = []
        with (
            self.assertLogs("owncloud_sync", level="INFO"),
            patch.object(up_client, "discover_endpoints", side_effect=recover_discovery),
            patch.object(daemon_up.engine, "reconcile_local_untracked", side_effect=reconcile_then_stop),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(ServerPushListener, "start", side_effect=lambda *a, **kw: push_starts.append(1)),
        ):
            daemon_up.run()

        self.assertEqual(disc_calls, 2)
        self.assertEqual(push_starts, [], "upload_only mode must never start ServerPushListener!")
        self.assertEqual(up_client.get_requests, 0)
        self.assertEqual(up_client.depth1_requests, 0)
        self.assertIn("/local_offline_upload.txt", up_client.nodes)
        self.assertFalse((self.local_dir / "RemoteOnly" / "do_not_pull.txt").exists())

    def test_remote_deletion_file_not_found_succeeds_and_locked_file_recovers_to_zero_churn(self) -> None:
        """
        1. FileNotFoundError during unlink() (concurrent local removal) succeeds cleanly with 0 file_errors.
        2. After a PermissionError-locked file unlocks, the next sync deletes it cleanly and returns to 0 Depth:1.
        """
        self.client.server_put_file("/Del/vanished.txt", b"gone")
        self.client.server_put_file("/Del/temp_locked.txt", b"locked-then-unlocked")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        vanished_local = self.local_dir / "Del" / "vanished.txt"
        locked_local = self.local_dir / "Del" / "temp_locked.txt"
        self.client.server_delete("/Del/vanished.txt")
        self.client.server_delete("/Del/temp_locked.txt")

        orig_unlink = Path.unlink
        lock_active = [True]

        def scripted_unlink(path_self: Path, *args, **kwargs) -> None:
            if path_self.resolve() == vanished_local.resolve():
                orig_unlink(path_self, *args, **kwargs)
                raise FileNotFoundError("already vanished")
            if lock_active[0] and path_self.resolve() == locked_local.resolve():
                raise PermissionError("temporarily locked")
            orig_unlink(path_self, *args, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(Path, "unlink", scripted_unlink),
        ):
            self.engine.sync_from_remote()

        # vanished.txt succeeded cleanly despite FileNotFoundError; temp_locked.txt isolated once
        self.assertIsNone(self.state.get("/Del/vanished.txt"))
        self.assertIsNotNone(self.state.get("/Del/temp_locked.txt"))
        self.assertEqual(self.engine.stats.file_errors, 1)

        # Unlock temp_locked.txt -> next sync deletes it cleanly, then idle returns to 1 Depth:0 / 0 Depth:1
        lock_active[0] = False
        self.engine.sync_from_remote()
        self.assertFalse(locked_local.exists())
        self.assertIsNone(self.state.get("/Del/temp_locked.txt"))

        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_remote_dir_deletion_mixed_locked_and_modified_files_preserves_both_safely(self) -> None:
        """
        When a remotely deleted directory has BOTH an unmodified locked file (PermissionError on unlink)
        AND a locally modified file:
        1. The locally modified file is re-uploaded (with strict 409 check if parent missing).
        2. The locked file stays in StateDB (never resurrected by reconcile_local_untracked).
        3. Once unlocked, the next sync removes the locked file while keeping the modified file and
           returns to zero-churn.
        """
        self.client.server_put_file("/MixLock/locked.bin", b"locked-orig")
        self.client.server_put_file("/MixLock/edited.txt", b"v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        locked_local = self.local_dir / "MixLock" / "locked.bin"
        edited_local = self.local_dir / "MixLock" / "edited.txt"
        edited_local.write_bytes(b"v2-local-edit")
        os.utime(edited_local, (1700800000.0, 1700800000.0))

        self.client.server_delete("/MixLock")

        orig_unlink = Path.unlink
        orig_upload = self.client.upload_file

        def lock_bin_unlink(path_self: Path, *args, **kwargs) -> None:
            if path_self.resolve() == locked_local.resolve():
                raise PermissionError("locked bin")
            orig_unlink(path_self, *args, **kwargs)

        def strict_upload(rel_path: str, local_source: Path, **kwargs):
            parent = StateDB.parent_of(rel_path) or "/"
            if parent != "/" and parent not in self.client.nodes:
                raise _http_error(409, "Conflict")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(Path, "unlink", lock_bin_unlink),
            patch.object(self.client, "upload_file", side_effect=strict_upload),
        ):
            self.engine.sync_from_remote()

        # Modified file preserved & uploaded; locked file isolated in StateDB and NOT uploaded
        self.assertIn("/MixLock/edited.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/MixLock/edited.txt"].content, b"v2-local-edit")
        self.assertNotIn("/MixLock/locked.bin", self.client.nodes)
        self.assertIsNotNone(self.state.get("/MixLock/locked.bin"))
        self.assertEqual(self.engine.stats.file_errors, 1)

        # reconcile_local_untracked must NOT resurrect locked.bin
        self.engine.reconcile_local_untracked()
        self.assertNotIn("/MixLock/locked.bin", self.client.nodes)

        # Once unlocked, next sync removes locked.bin, keeps edited.txt, and subsequent idle is 0 Depth:1
        self.engine.sync_from_remote()
        self.assertFalse(locked_local.exists())
        self.assertTrue(edited_local.exists())
        self.assertEqual(edited_local.read_bytes(), b"v2-local-edit")
        self.assertIsNone(self.state.get("/MixLock/locked.bin"))

        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

    def test_fix_regressions_sanitize_url_ipv6_origin_malformed_port_and_symlink_root(self) -> None:
        """
        Verifies edge cases of the Phase 3 bug fixes:
        1. `_sanitize_url_for_log` brackets IPv6, strips userinfo & query params.
        2. `_is_truthy_capability` handles NaN, negatives, strings, bools, and None.
        3. TUS `Location` with malformed/out-of-range port raises WebDAVProtocolError.
        4. `rel_path_for(config.local_dir)` returns '/' even when `local_dir` itself is a symlink.
        """
        self.assertEqual(
            OwnCloudWebDAVClient._sanitize_url_for_log("https://u:secret@[::1]:8443/dav/files?token=abc"),
            "https://[::1]:8443/dav/files",
        )
        self.assertEqual(
            OwnCloudWebDAVClient._sanitize_url_for_log("not-a-url"),
            "<url>",
        )

        for falsy in (False, 0, 0.0, -1, float("nan"), "", "0", "0.0", "false", "no", "off", "none", "null", None, []):
            self.assertFalse(OwnCloudWebDAVClient._is_truthy_capability(falsy), f"{falsy!r} should be falsy")
        for truthy in (True, 1, 1.5, "1.0", "2.0", "enabled"):
            self.assertTrue(OwnCloudWebDAVClient._is_truthy_capability(truthy), f"{truthy!r} should be truthy")

        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            upload_chunk_size_mb=1,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        real_client._capabilities = ServerCapabilities(tus_supported=True)
        big_file = self.local_dir / "bad_port.bin"
        big_file.write_bytes(b"B" * (1024 * 1024 + 16))
        try:
            with patch.object(
                real_client.session,
                "request",
                return_value=_mock_resp(201, headers={"Location": "https://owncloud.example.com:99999/tus/u"}),
            ):
                with self.assertRaisesRegex(WebDAVProtocolError, "different origin"):
                    real_client.upload_file("/bad_port.bin", big_file)
        finally:
            real_client.close()

        # Symlinked local_dir root itself still maps to '/' via rel_path_for
        orig_is_symlink = Path.is_symlink

        def root_is_symlink(path_self: Path) -> bool:
            if path_self == self.local_dir:
                return True
            return orig_is_symlink(path_self)

        with patch.object(Path, "is_symlink", root_is_symlink):
            self.assertFalse(self.engine._is_symlink_or_inside_symlink(self.local_dir))
            self.assertEqual(self.engine.rel_path_for(self.local_dir), "/")


if __name__ == "__main__":
    unittest.main()
