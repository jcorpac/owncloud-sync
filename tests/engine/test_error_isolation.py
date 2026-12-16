from __future__ import annotations

import json
import logging
import os
import time
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.engine import PERMANENT_FILE_HTTP_ERRORS, SyncEngine
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem, WebDAVProtocolError
from tests._fixtures import DaemonResilienceTestCase, SyncEngineTestCase
from tests._helpers import make_http_error as _http_error, make_mock_resp as _mock_resp, urlopen_local


class ErrorIsolationDaemonResilienceTest(DaemonResilienceTestCase):
    def test_echo_suppression_normalization_and_expiry_boundary(self) -> None:
        """suppress_local_path normalizes paths and expires cleanly after duration_sec."""
        self.engine.suppress_local_path("Finance\\Reports/../Reports/echo.txt", duration_sec=0.05)
        self.assertTrue(self.engine.is_local_path_suppressed("/Finance/Reports/echo.txt"))
        time.sleep(0.08)
        self.assertFalse(self.engine.is_local_path_suppressed("/Finance/Reports/echo.txt"))


class ErrorIsolationEngineTest(SyncEngineTestCase):
    def test_remote_sync_isolates_permanent_4xx_and_oserror_so_healthy_siblings_sync(self) -> None:
        self.client.server_put_file("/Docs/bad_403.txt", b"forbidden")
        self.client.server_put_file("/Docs/bad_os.txt", b"unwritable")
        self.client.server_put_file("/Docs/good.txt", b"healthy-payload")
        self.client.server_put_file("/Other/ok.txt", b"other-dir-ok")

        orig_download = self.client.download_file

        def flaky_download(rel_path: str, local_target: Path, *args, **kwargs):
            if rel_path == "/Docs/bad_403.txt":
                raise _http_error(403, "Forbidden")
            if rel_path == "/Docs/bad_os.txt":
                raise PermissionError("Access denied on NAS file")
            return orig_download(rel_path, local_target, *args, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "download_file", side_effect=flaky_download),
        ):
            self.assertTrue(self.engine.sync_from_remote())

        # Healthy sibling and healthy folder succeeded despite 2 isolated file errors!
        self.assertEqual((self.local_dir / "Docs" / "good.txt").read_bytes(), b"healthy-payload")
        self.assertEqual((self.local_dir / "Other" / "ok.txt").read_bytes(), b"other-dir-ok")
        self.assertEqual(self.engine.stats.file_errors, 2)

        # /Other was healthy so it gets its ETag and is pruned on the next scan,
        # while /Docs and / were NOT falsely stamped synced so fixing errors picks up bad files!
        self.assertIsNotNone(self.state.get("/Other"))
        self.assertIsNone(self.state.get("/Docs"))

        # Once errors resolve, next sync pulls the previously errored files and prunes /Other!
        pruned_before = self.engine.stats.pruned_unchanged_dirs
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual((self.local_dir / "Docs" / "bad_403.txt").read_bytes(), b"forbidden")
        self.assertEqual((self.local_dir / "Docs" / "bad_os.txt").read_bytes(), b"unwritable")
        self.assertGreater(self.engine.stats.pruned_unchanged_dirs, pruned_before)

    def test_local_push_and_watcher_isolate_poison_413_and_oserror_without_wedging_queue(self) -> None:
        self.engine.sync_from_remote()

        poison = self.local_dir / "Docs" / "huge_poison.bin"
        good = self.local_dir / "Docs" / "good.txt"
        poison.parent.mkdir(parents=True, exist_ok=True)
        poison.write_bytes(b"too-large")
        good.write_bytes(b"healthy-upload")

        orig_upload = self.client.upload_file

        def reject_poison(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Docs/huge_poison.bin":
                raise _http_error(413, "Payload Too Large")
            return orig_upload(rel_path, local_source, **kwargs)

        watcher = LocalSyncWatcher(
            self.engine,
            debounce_sec=0.02,
            retry_initial_backoff_sec=0.05,
        )
        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=reject_poison),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(poison)
                watcher.record_fs_path(good)
                deadline = time.monotonic() + 3.0
                while "/Docs/good.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.02)
                time.sleep(0.08)
            finally:
                watcher.stop()

        self.assertIn("/Docs/good.txt", self.client.nodes)
        self.assertNotIn("/Docs/huge_poison.bin", self.client.nodes)
        self.assertEqual(self.engine.stats.file_errors, 1)
        # Poison file MUST NOT remain stuck in watcher retry queue!
        self.assertFalse(watcher.has_pending_events())

        # Transient errors (401, 429, 503) MUST still propagate out of sync_local_paths!
        transient = self.local_dir / "Docs" / "transient.txt"
        transient.write_bytes(b"retry-me")
        for status in (401, 429, 503):
            with patch.object(self.client, "upload_file", side_effect=_http_error(status)):
                with self.assertRaises(requests.HTTPError):
                    self.engine.sync_local_paths(["/Docs/transient.txt"])

    def test_http_409_on_put_recreates_missing_remote_parent_chain_and_retries_once(self) -> None:
        self.client.server_put_file("/Docs/Sub/a.txt", b"v1")
        self.client.server_put_file("/Docs/Sub/sib.txt", b"sib-v1")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # Remote deletes /Docs/Sub while NAS StateDB still thinks /Docs/Sub exists
        self.client.server_delete("/Docs/Sub")

        # Edit local /Docs/Sub/a.txt; simulate server returning HTTP 409 on PUT when parent dir is missing
        local_a = self.local_dir / "Docs" / "Sub" / "a.txt"
        local_a.write_bytes(b"local-v2-after-remote-dir-delete")
        os.utime(local_a, (1700100000.0, 1700100000.0))

        orig_upload = self.client.upload_file
        attempts = 0

        def upload_with_409_on_missing_parent(rel_path: str, local_source: Path, **kwargs):
            nonlocal attempts
            attempts += 1
            parent = StateDB.parent_of(rel_path) or "/"
            if parent != "/" and parent not in self.client.nodes:
                raise _http_error(409, "Conflict")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=upload_with_409_on_missing_parent),
        ):
            self.engine.sync_local_paths(["/Docs/Sub/a.txt"])

        self.assertEqual(attempts, 2)
        self.assertIn("/Docs/Sub", self.client.nodes)
        self.assertIn("/Docs/Sub/a.txt", self.client.nodes)
        self.assertEqual(
            self.client.nodes["/Docs/Sub/a.txt"].content,
            b"local-v2-after-remote-dir-delete",
        )
        # Sibling tracking row in StateDB was NOT wiped by 409 parent recreation
        self.assertIsNotNone(self.state.get("/Docs/Sub/sib.txt"))

    def test_active_suppression_covers_slow_downloads_prunes_expired_and_clears_on_error(self) -> None:
        self.client.server_put_file("/Big/video.bin", b"video-data")

        # 1. During an active download, suppression stays True even if monotonic clock advances 60s
        seen_suppressed_during_dl: list[bool] = []
        orig_dl = self.client.download_file

        def slow_dl(rel_path: str, local_target: Path, *args, **kwargs):
            seen_suppressed_during_dl.append(self.engine.is_local_path_suppressed(rel_path))
            return orig_dl(rel_path, local_target, *args, **kwargs)

        with patch.object(self.client, "download_file", side_effect=slow_dl):
            self.engine.sync_from_remote()

        self.assertEqual(seen_suppressed_during_dl, [True])
        # Post-replace suppression window is active immediately after download, active counts are empty
        self.assertTrue(self.engine.is_local_path_suppressed("/Big/video.bin"))
        self.assertEqual(self.engine._active_suppressed_counts, {})

        # 2. Failed download immediately clears both active count and post-replace suppression
        self.client.server_put_file("/Big/video.bin", b"video-v2")
        with patch.object(self.client, "download_file", side_effect=WebDAVProtocolError("corrupt")):
            with self.assertRaises(WebDAVProtocolError):
                self.engine.sync_from_remote()
        self.assertFalse(self.engine.is_local_path_suppressed("/Big/video.bin"))
        self.assertEqual(self.engine._active_suppressed_counts, {})

        # 3. Expired entries are pruned automatically so _suppressed_paths cannot grow unboundedly
        expired_ts = time.monotonic() - 10.0
        for i in range(100):
            self.engine._suppressed_paths[f"/expired_{i}.txt"] = expired_ts
        self.engine.suppress_local_path("/fresh.txt", duration_sec=5.0)
        self.assertIn("/fresh.txt", self.engine._suppressed_paths)
        self.assertFalse(
            any(k.startswith("/expired_") for k in self.engine._suppressed_paths),
            "Expired suppression entries were not pruned!",
        )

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
        """`_format_isolated_file_error` extracts server details, gives hints, and redacts secrets/URLs."""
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

        # SabreDAV XML extraction (<exception> + <message>, <exception>-only, <message>-only, malformed)
        sabre_xml = (
            '<?xml version="1.0" encoding="utf-8"?>'
            '<d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns">'
            "<s:exception>Sabre\\DAV\\Exception\\ServiceUnavailable</s:exception>"
            "<s:message>Storage backend failed for https://admin:TopSecret@cloud.example.com/dav/spaces/1111-secret-space/file.md</s:message>"
            "</d:error>"
        )
        fmt_xml = SyncEngine._format_isolated_file_error(
            requests.HTTPError("500", response=_mock_resp(500, reason="Internal Server Error", text=sabre_xml))
        )
        self.assertIn("HTTP 500 (Internal Server Error)", fmt_xml)
        self.assertIn("Sabre\\DAV\\Exception\\ServiceUnavailable: Storage backend failed", fmt_xml)
        self.assertNotIn("TopSecret", fmt_xml)
        self.assertNotIn("cloud.example.com", fmt_xml)
        self.assertNotIn("1111-secret-space", fmt_xml)

        self.assertEqual(
            SyncEngine._extract_http_error_detail(
                _mock_resp(423, text='<d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns"><s:exception>Sabre\\DAV\\Exception\\Locked</s:exception></d:error>')
            ),
            "Sabre\\DAV\\Exception\\Locked",
        )
        self.assertEqual(
            SyncEngine._extract_http_error_detail(
                _mock_resp(423, text='<d:error xmlns:d="DAV:" xmlns:s="http://sabredav.org/ns"><s:message>File is locked</s:message></d:error>')
            ),
            "File is locked",
        )
        self.assertEqual(SyncEngine._extract_http_error_detail(_mock_resp(500, text="<d:error><broken")), "")

        # JSON variants, HTML skipping, bare DAV path redaction, reason=None, and 200-char truncation
        fmt_json = SyncEngine._format_isolated_file_error(
            requests.HTTPError(
                "500",
                response=_mock_resp(
                    500,
                    reason="Internal Server Error",
                    text='{"error":{"code":"internalError","message":"Checksum mismatch on /remote.php/dav/files/alice/bad.bin and /remote.php/dav/uploads/alice/t1"}}',
                ),
            )
        )
        self.assertIn("Checksum mismatch", fmt_json)
        self.assertNotIn("alice", fmt_json)
        self.assertEqual(
            SyncEngine._extract_http_error_detail(_mock_resp(403, text='{"error":{"code":"accessDenied"}}')),
            "accessDenied",
        )
        self.assertEqual(
            SyncEngine._extract_http_error_detail(_mock_resp(400, text='{"error":"Bad filename"}')),
            "Bad filename",
        )
        self.assertEqual(SyncEngine._extract_http_error_detail(_mock_resp(500, text="{not json")), "")
        self.assertEqual(SyncEngine._extract_http_error_detail(_mock_resp(500, text="[1, 2, 3]")), "[1, 2, 3]")
        self.assertEqual(
            SyncEngine._format_isolated_file_error(
                requests.HTTPError("502", response=_mock_resp(502, reason="Bad Gateway", text="<!DOCTYPE html><html><body><h1>502</h1></body></html>"))
            ),
            "HTTP 502 (Bad Gateway)",
        )

        resp_long = _mock_resp(500, reason=None, text="A" * 260)
        resp_long.reason = None
        fmt_long = SyncEngine._format_isolated_file_error(requests.HTTPError("500", response=resp_long))
        self.assertTrue(fmt_long.startswith("HTTP 500 - "))
        detail_part = fmt_long.split(" - ", 1)[1]
        self.assertEqual(len(detail_part), 200)
        self.assertTrue(detail_part.endswith("..."))

        conn_msg = SyncEngine._sanitize_error_detail(
            "Max retries exceeded with url: https://user:pw@cloud.example.com/dav/spaces/sp1/file.txt"
        )
        self.assertNotIn("pw", conn_msg)
        self.assertNotIn("sp1", conn_msg)
        self.assertNotIn("cloud.example.com", conn_msg)

        # Troubleshooting hints
        for code, expected_kw in ((403, "Permission"), (413, "size limit"), (423, "locked"), (500, "server logs"), (507, "quota")):
            self.assertIn(expected_kw, SyncEngine._troubleshooting_hint(_http_error(code)))
        self.assertIn("integrity", SyncEngine._troubleshooting_hint(WebDAVProtocolError("mismatch")))
        self.assertIn("PUID/PGID", SyncEngine._troubleshooting_hint(PermissionError("denied")))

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

    def test_sync_local_paths_retryable_404_405_500_deferral_circuit_breaker_and_nested_dedup(self) -> None:
        """
        1. Single-path 404/405/500 defers failing paths, uploads/deletes healthy siblings, preserves fallback move
           sources, refreshes ancestor ETags, and logs exact paths without secrets.
        2. Consecutive counter resets on healthy sibling success; nested new dirs deduplicate poison files.
        3. 3 consecutive deferred errors trip aborted_early=True.
        """
        self.client.server_put_file("/Docs/del_me.txt", b"delete-me")
        self.client.server_put_file("/Docs/move_src.txt", b"move-content")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        (self.local_dir / "Docs" / "a_before.txt").write_bytes(b"before")
        (self.local_dir / "Docs" / "b_poison_500.txt").write_bytes(b"poison-500")
        (self.local_dir / "Docs" / "c_after.txt").write_bytes(b"after")
        (self.local_dir / "Docs" / "del_me.txt").unlink()
        (self.local_dir / "Docs" / "move_src.txt").rename(self.local_dir / "Docs" / "d_move_dst_500.txt")

        orig_upload = self.client.upload_file

        def upload_with_500(rel_path: str, local_source: Path, **kwargs):
            if rel_path in ("/Docs/b_poison_500.txt", "/Docs/d_move_dst_500.txt"):
                raise _http_error(500, "Internal Server Error")
            return orig_upload(rel_path, local_source, **kwargs)

        def move_with_405(src_rel: str, dst_rel: str, **kwargs):
            raise _http_error(405, "Method Not Allowed")

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING") as log_ctx,
            patch.object(self.client, "upload_file", side_effect=upload_with_500),
            patch.object(self.client, "move", side_effect=move_with_405),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths(
                    [
                        "/Docs/a_before.txt",
                        "/Docs/b_poison_500.txt",
                        "/Docs/c_after.txt",
                        "/Docs/del_me.txt",
                    ],
                    moves=[("/Docs/move_src.txt", "/Docs/d_move_dst_500.txt")],
                )

        self.assertIn("/Docs/a_before.txt", self.client.nodes)
        self.assertIn("/Docs/c_after.txt", self.client.nodes)
        self.assertNotIn("/Docs/del_me.txt", self.client.nodes)
        self.assertIn("/Docs/move_src.txt", self.client.nodes)
        self.assertNotIn("/Docs/b_poison_500.txt", self.client.nodes)
        self.assertNotIn("/Docs/d_move_dst_500.txt", self.client.nodes)

        root_entry = self.state.get("/")
        self.assertIsNotNone(root_entry)
        self.assertEqual(root_entry.remote_etag, self.client.nodes["/"].etag)
        d0_before = self.client.depth0_requests
        d1_before = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0_before, 1)
        self.assertEqual(self.client.depth1_requests - d1_before, 0)

        warn_text = "\n".join(r.getMessage() for r in log_ctx.records if r.levelno == logging.WARNING)
        self.assertIn("/Docs/b_poison_500.txt", warn_text)
        self.assertIn("/Docs/d_move_dst_500.txt", warn_text)
        self.assertEqual(self.engine.stats.file_errors, 0)

        partial = self.engine.consume_partial_local_failure()
        self.assertIsNotNone(partial)
        assert partial is not None
        self.assertEqual(partial.failed_paths, {"/Docs/b_poison_500.txt", "/Docs/d_move_dst_500.txt"})
        self.assertTrue(partial.had_successes)
        self.assertFalse(partial.aborted_early)

        # Consecutive counter resets on healthy sibling across 404/405/500 & redacts URLs/creds
        docs = self.local_dir / "Docs"
        for name in ("a_404.txt", "b_405.txt", "c_ok.txt", "d_404.txt", "e_500.txt", "f_ok.txt"):
            (docs / name).write_bytes(name.encode("utf-8"))
        secret_url = "https://admin:SuperSecretPass123@cloud.example.com/remote.php/dav/files/admin/Docs"

        def scripted_upload(rel_path: str, local_source: Path, **kwargs):
            if rel_path in ("/Docs/a_404.txt", "/Docs/d_404.txt"):
                raise _http_error(404, "Not Found", url=secret_url)
            if rel_path == "/Docs/b_405.txt":
                raise _http_error(405, "Method Not Allowed", url=secret_url)
            if rel_path == "/Docs/e_500.txt":
                raise _http_error(500, "Internal Server Error", url=secret_url)
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING") as reset_logs,
            patch.object(self.client, "upload_file", side_effect=scripted_upload),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths([f"/Docs/{n}" for n in ("a_404.txt", "b_405.txt", "c_ok.txt", "d_404.txt", "e_500.txt", "f_ok.txt")])

        self.assertIn("/Docs/c_ok.txt", self.client.nodes)
        self.assertIn("/Docs/f_ok.txt", self.client.nodes)
        reset_partial = self.engine.consume_partial_local_failure()
        assert reset_partial is not None
        self.assertFalse(reset_partial.aborted_early)
        self.assertEqual(reset_partial.failed_paths, {"/Docs/a_404.txt", "/Docs/b_405.txt", "/Docs/d_404.txt", "/Docs/e_500.txt"})
        self.assertEqual(reset_partial.succeeded_paths, {"/Docs/c_ok.txt", "/Docs/f_ok.txt"})
        reset_warn = "\n".join(r.getMessage() for r in reset_logs.records if r.levelno == logging.WARNING)
        self.assertNotIn("SuperSecretPass123", reset_warn)
        self.assertNotIn("cloud.example.com", reset_warn)

        # Nested new directory batch deduplicates a single poison file instead of tripping aborted_early
        poison = self.local_dir / "A" / "B" / "poison.txt"
        healthy = self.local_dir / "Z" / "Sub" / "Deep" / "healthy.txt"
        poison.parent.mkdir(parents=True, exist_ok=True)
        healthy.parent.mkdir(parents=True, exist_ok=True)
        poison.write_bytes(b"poison")
        healthy.write_bytes(b"healthy")

        def fail_nested_poison(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/A/B/poison.txt":
                raise _http_error(500, "Internal Server Error")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=fail_nested_poison),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths(["/A", "/A/B", "/A/B/poison.txt", "/Z/Sub/Deep/healthy.txt"])

        nested_partial = self.engine.consume_partial_local_failure()
        assert nested_partial is not None
        self.assertFalse(nested_partial.aborted_early)
        self.assertEqual(nested_partial.failed_paths, {"/A/B/poison.txt"})
        self.assertIn("/Z/Sub/Deep/healthy.txt", self.client.nodes)

        # 3 consecutive HTTP 500 paths abort early (circuit breaker)
        for i in range(5):
            (self.local_dir / "Docs" / f"outage_{i}.txt").write_bytes(b"outage")
        attempted: list[str] = []

        def all_500(rel_path: str, local_source: Path, **kwargs):
            attempted.append(rel_path)
            raise _http_error(500, "Internal Server Error")

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=all_500),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths([f"/Docs/outage_{i}.txt" for i in range(5)])

        self.assertEqual(len(attempted), 3)
        partial_abort = self.engine.consume_partial_local_failure()
        assert partial_abort is not None
        self.assertTrue(partial_abort.aborted_early)

    def test_sync_from_remote_http_500_defers_single_path_and_aborts_after_3_consecutive(self) -> None:
        self.client.server_put_file("/Alpha/ok.txt", b"alpha-ok")
        self.client.server_put_file("/Broken/bad_500.txt", b"bad-500")
        self.client.server_put_file("/Zulu/ok.txt", b"zulu-ok")

        orig_dl = self.client.download_file

        def dl_500_on_bad(rel_path: str, local_target: Path, *args, **kwargs):
            if rel_path == "/Broken/bad_500.txt":
                raise _http_error(500, "Internal Server Error")
            return orig_dl(rel_path, local_target, *args, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING") as log_ctx,
            patch.object(self.client, "download_file", side_effect=dl_500_on_bad),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_from_remote()

        # Healthy sibling directories downloaded & stamped; failing dir & '/' stay unstamped
        self.assertEqual((self.local_dir / "Alpha" / "ok.txt").read_bytes(), b"alpha-ok")
        self.assertEqual((self.local_dir / "Zulu" / "ok.txt").read_bytes(), b"zulu-ok")
        self.assertIsNotNone(self.state.get("/Alpha"))
        self.assertIsNotNone(self.state.get("/Zulu"))
        self.assertIsNone(self.state.get("/Broken"))
        self.assertIsNone(self.state.get("/"))
        self.assertEqual(self.engine.stats.file_errors, 0)

        warn_text = "\n".join(r.getMessage() for r in log_ctx.records if r.levelno == logging.WARNING)
        self.assertIn("/Broken/bad_500.txt", warn_text)

        # 3 consecutive HTTP 500s abort early
        for i in range(4):
            self.client.server_put_file(f"/Outage/f_{i}.txt", b"x")
        dl_attempts: list[str] = []

        def dl_all_500(rel_path: str, local_target: Path, *args, **kwargs):
            if rel_path.startswith("/Outage/"):
                dl_attempts.append(rel_path)
                raise _http_error(500, "Internal Server Error")
            return orig_dl(rel_path, local_target, *args, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "download_file", side_effect=dl_all_500),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_from_remote()

        self.assertEqual(len(dl_attempts), 3)

    def test_reconcile_local_untracked_http_500_defers_single_path_and_refreshes_etags(self) -> None:
        self.client.server_put_file("/Offline/del_ok.txt", b"gone")
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        (self.local_dir / "Offline" / "a_ok.txt").write_bytes(b"ok-1")
        (self.local_dir / "Offline" / "b_500.txt").write_bytes(b"bad-500")
        (self.local_dir / "Offline" / "c_ok.txt").write_bytes(b"ok-2")
        (self.local_dir / "Offline" / "del_ok.txt").unlink()

        orig_upload = self.client.upload_file

        def upload_500(rel_path: str, local_source: Path, **kwargs):
            if rel_path == "/Offline/b_500.txt":
                raise _http_error(500, "Internal Server Error")
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING") as log_ctx,
            patch.object(self.client, "upload_file", side_effect=upload_500),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.reconcile_local_untracked()

        self.assertIn("/Offline/a_ok.txt", self.client.nodes)
        self.assertIn("/Offline/c_ok.txt", self.client.nodes)
        self.assertNotIn("/Offline/del_ok.txt", self.client.nodes)
        self.assertNotIn("/Offline/b_500.txt", self.client.nodes)
        root_entry = self.state.get("/")
        self.assertIsNotNone(root_entry)
        self.assertEqual(root_entry.remote_etag, self.client.nodes["/"].etag)
        warn_text = "\n".join(r.getMessage() for r in log_ctx.records if r.levelno == logging.WARNING)
        self.assertIn("/Offline/b_500.txt", warn_text)

    def test_per_path_error_tracking_lifecycle_recovery_and_bounds(self) -> None:
        """Tracks local upload, untracked delete, and remote download errors, clears on recovery, and bounds history."""
        self.engine.sync_from_remote()
        self.engine._suppressed_paths.clear()

        # 1. Local upload 500 -> recorded -> cleared on recovery
        poison = self.local_dir / "Docs" / "trouble_500.md"
        poison.parent.mkdir(parents=True, exist_ok=True)
        poison.write_bytes(b"trouble")

        orig_upload = self.client.upload_file
        fail_500 = [True]

        def scripted_upload(rel_path: str, local_source: Path, **kwargs):
            if rel_path in ("/Docs/trouble_500.md", "/Docs/untracked_bad.md") and fail_500[0]:
                resp = _mock_resp(
                    500,
                    reason="Internal Server Error",
                    text='{"message":"Storage node offline"}',
                )
                raise requests.HTTPError("500", response=resp)
            return orig_upload(rel_path, local_source, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=scripted_upload),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths(["/Docs/trouble_500.md"])

        report = self.engine.get_error_report()
        self.assertEqual(report["active_error_count"], 1)
        active = report["active_errors"][0]
        self.assertEqual(active["path"], "/Docs/trouble_500.md")
        self.assertEqual(active["operation"], "upload")
        self.assertEqual(active["direction"], "local_to_remote")
        self.assertEqual(active["status_code"], 500)
        self.assertIn("Storage node offline", active["error"])
        self.assertIn("server logs", active["hint"])

        fail_500[0] = False
        with patch.object(self.client, "upload_file", side_effect=scripted_upload):
            self.engine.sync_local_paths(["/Docs/trouble_500.md"])
        self.assertEqual(self.engine.get_error_report()["active_error_count"], 0)

        # 2. Deleting an untracked local file that previously failed upload clears its active error
        fail_500[0] = True
        untracked = self.local_dir / "Docs" / "untracked_bad.md"
        untracked.write_bytes(b"bad")
        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "upload_file", side_effect=scripted_upload),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_local_paths(["/Docs/untracked_bad.md"])
        self.assertEqual(self.engine.active_error_count(), 1)
        untracked.unlink()
        self.engine.sync_local_paths(["/Docs/untracked_bad.md"])
        self.assertEqual(self.engine.active_error_count(), 0)

        # 3. Remote download 500 -> recorded -> cleared on recovery
        self.client.server_put_file("/Docs/remote_bad.md", b"remote content")
        orig_download = self.client.download_file
        fail_download = [True]

        def scripted_download(rel_path: str, local_dest: Path, **kwargs):
            if rel_path == "/Docs/remote_bad.md" and fail_download[0]:
                resp = _mock_resp(
                    500,
                    reason="Internal Server Error",
                    text='{"error":{"message":"Upstream blob missing"}}',
                )
                raise requests.HTTPError("500", response=resp)
            return orig_download(rel_path, local_dest, **kwargs)

        with (
            self.assertLogs("owncloud_sync.engine", level="WARNING"),
            patch.object(self.client, "download_file", side_effect=scripted_download),
        ):
            with self.assertRaises(requests.HTTPError):
                self.engine.sync_from_remote()

        dl_report = self.engine.get_error_report()
        self.assertEqual(dl_report["active_error_count"], 1)
        dl_active = dl_report["active_errors"][0]
        self.assertEqual(dl_active["path"], "/Docs/remote_bad.md")
        self.assertEqual(dl_active["operation"], "sync_file")
        self.assertEqual(dl_active["direction"], "remote_to_local")
        self.assertTrue(dl_active["retryable"])
        self.assertIn("Upstream blob missing", dl_active["error"])

        fail_download[0] = False
        with patch.object(self.client, "download_file", side_effect=scripted_download):
            self.engine.sync_from_remote()
        self.assertEqual(self.engine.get_error_report()["active_error_count"], 0)
        self.assertEqual(len(self.engine.get_error_report()["recent_errors"]), 3)

        # 4. Bounds check: > 100 active errors evicts oldest, > 50 recent trims history
        for i in range(110):
            self.engine._record_path_error(
                f"/Bounds/f_{i}.txt",
                operation="upload",
                direction="local_to_remote",
                exc=_http_error(500, "Internal Server Error"),
                category="retryable",
            )
        bounded = self.engine.get_error_report(max_active=200, max_recent=200)
        self.assertEqual(bounded["active_error_count"], 100)
        self.assertEqual(len(bounded["recent_errors"]), 50)


if __name__ == "__main__":
    unittest.main()
