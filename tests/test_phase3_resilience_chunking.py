from __future__ import annotations

import base64
import os
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import OwnCloudWebDAVClient, ServerCapabilities, WebDAVProtocolError
from test_sync_engine import FakeOwnCloudWebDAVClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _http_error(status_code: int, reason: str = "Error", headers: dict[str, str] | None = None) -> requests.HTTPError:
    resp = requests.Response()
    resp.status_code = status_code
    resp.reason = reason
    if headers:
        resp.headers.update(headers)
    return requests.HTTPError(f"{status_code} {reason}", response=resp)


def _mock_resp(
    status_code: int = 200,
    *,
    headers: dict[str, str] | None = None,
    json_data: dict | None = None,
    text: str = "",
) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = dict(headers or {})
    resp.text = text
    if json_data is not None:
        resp.json.return_value = json_data
    if status_code >= 400:
        resp.raise_for_status.side_effect = _http_error(status_code)
    else:
        resp.raise_for_status.return_value = None
    return resp


class Phase3ResilienceAndChunkingTest(unittest.TestCase):
    """Tests for Phase 3: per-file error isolation, 409 recovery, symlinks, suppression, StateDB, backoff, and chunked uploads."""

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
    # 1. Config & StateDB Hardening
    # =========================================================================

    def test_upload_chunk_size_config_validation_and_env_loading(self) -> None:
        base_kwargs = dict(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        for bad in (-1, -100, 1.5, True, False):
            with self.assertRaisesRegex(ValueError, "SYNC_UPLOAD_CHUNK_SIZE_MB"):
                SyncConfig(**base_kwargs, upload_chunk_size_mb=bad)  # type: ignore[arg-type]

        cfg_zero = SyncConfig(**base_kwargs, upload_chunk_size_mb=0)
        self.assertEqual(cfg_zero.upload_chunk_size_bytes, 0)

        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg_example = SyncConfig.from_env(dotenv_path=PROJECT_ROOT / ".env.example")
        self.assertEqual(cfg_example.upload_chunk_size_mb, 50)
        self.assertEqual(cfg_example.upload_chunk_size_bytes, 50 * 1024 * 1024)

    def test_state_db_sets_busy_timeout_and_schema_user_version(self) -> None:
        busy_timeout = self.state._conn.execute("PRAGMA busy_timeout;").fetchone()[0]
        user_version = self.state._conn.execute("PRAGMA user_version;").fetchone()[0]
        self.assertEqual(busy_timeout, 5000)
        self.assertGreaterEqual(user_version, 1)

        # Opening a DB with a higher future user_version must NOT downgrade it
        future_db_path = self.base / "future_state.db"
        conn = sqlite3.connect(str(future_db_path))
        conn.execute("PRAGMA user_version = 99;")
        conn.commit()
        conn.close()

        future_state = StateDB(future_db_path)
        try:
            self.assertEqual(future_state._conn.execute("PRAGMA user_version;").fetchone()[0], 99)
        finally:
            future_state.close()

    # =========================================================================
    # 2. Per-File Error Isolation
    # =========================================================================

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

    # =========================================================================
    # 3. HTTP 409 Conflict Parent Auto-Recovery
    # =========================================================================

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

    # =========================================================================
    # 4. Safe Symlink Policy
    # =========================================================================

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

    # =========================================================================
    # 5. Echo-Suppression Hardening
    # =========================================================================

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

    # =========================================================================
    # 6. Coordinator Backoff, Retry-After & Offline Startup Discovery Recovery
    # =========================================================================

    def test_daemon_offline_boot_recovers_discovery_starts_push_listener_and_applies_backoff(self) -> None:
        daemon = SyncDaemon(self.config)
        daemon.client.close()
        daemon.client = self.client
        daemon.engine = SyncEngine(self.config, daemon.state, self.client)
        daemon.watcher = LocalSyncWatcher(
            daemon.engine,
            debounce_sec=0.02,
            error_formatter=daemon._format_network_error,
            retry_initial_backoff_sec=0.02,
        )

        # Verify exponential backoff + Retry-After calculation directly
        d1 = daemon._record_remote_failure_backoff(requests.ConnectionError("down"))
        d2 = daemon._record_remote_failure_backoff(requests.ConnectionError("down"))
        d3 = daemon._record_remote_failure_backoff(_http_error(429, "Too Many Requests", {"Retry-After": "120"}))
        self.assertAlmostEqual(d1, 0.05, places=4)
        self.assertAlmostEqual(d2, 0.10, places=4)
        self.assertEqual(d3, 120.0)
        daemon._reset_remote_backoff()
        self.assertAlmostEqual(daemon._next_remote_wait_sec, 0.05, places=4)

        # Simulate offline boot: discover_endpoints fails twice, then succeeds with WebSocket push URL!
        self.client.server_put_file("/Remote/hello.txt", b"from-remote")
        (self.local_dir / "offline_local.txt").write_bytes(b"created-offline")

        discover_calls = 0
        started_push_urls: list[str | None] = []

        def discover_recovering() -> ServerCapabilities:
            nonlocal discover_calls
            discover_calls += 1
            if discover_calls <= 2:
                return ServerCapabilities(discovery_succeeded=False)
            return ServerCapabilities(
                server_product="ownCloud",
                version_string="10.14",
                websocket_push_url="wss://owncloud.example.com/push/ws",
                discovery_succeeded=True,
            )

        orig_sync_from_remote = daemon.engine.sync_from_remote

        def sync_then_stop() -> bool:
            res = orig_sync_from_remote()
            # Stop right after initial sync + reconcile will finish in this iteration
            threading.Timer(0.05, daemon.request_stop).start()
            return res

        def record_push_start(push_self: ServerPushListener) -> None:
            started_push_urls.append(push_self.capabilities.websocket_push_url)

        with (
            self.assertLogs("owncloud_sync", level="INFO"),
            patch.object(self.client, "discover_endpoints", side_effect=discover_recovering),
            patch.object(daemon.engine, "sync_from_remote", side_effect=sync_then_stop),
            patch("owncloud_sync.watcher.Observer", return_value=MagicMock()),
            patch.object(ServerPushListener, "start", record_push_start),
            patch.object(ServerPushListener, "stop"),
        ):
            daemon.run()

        self.assertEqual(discover_calls, 3)
        self.assertIn("wss://owncloud.example.com/push/ws", started_push_urls)
        self.assertTrue(daemon._discovery_completed)
        self.assertTrue(daemon._remote_connected)
        self.assertEqual((self.local_dir / "Remote" / "hello.txt").read_bytes(), b"from-remote")
        self.assertIn("/offline_local.txt", self.client.nodes)

    # =========================================================================
    # 7. Chunked Uploads: Discovery, oCIS TUS, DAV Chunking v2 & Fallback
    # =========================================================================

    def test_discover_endpoints_detects_tus_and_dav_chunking_v2_and_offline_status(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            # 1. Offline probe -> discovery_succeeded=False
            with patch.object(
                real_client.session,
                "request",
                side_effect=requests.ConnectionError("offline"),
            ):
                offline_caps = real_client.discover_endpoints()
            self.assertFalse(offline_caps.discovery_succeeded)

            # 2. Online probe advertising TUS via OPTIONS + DAV chunking v2 via OCS
            propfind_ok = _mock_resp(207, headers={})
            options_tus = _mock_resp(
                200,
                headers={
                    "Tus-Resumable": "1.0.0",
                    "Tus-Extension": "creation,checksum,termination",
                    "Tus-Max-Size": "5368709120",
                },
            )
            ocs_caps = _mock_resp(
                200,
                json_data={
                    "ocs": {
                        "data": {
                            "version": {"string": "10.14.0"},
                            "capabilities": {
                                "core": {"status": {"productname": "ownCloud"}},
                                "dav": {"chunking": "1.0"},
                                "files": {
                                    "tus_support": {
                                        "version": "1.0.0",
                                        "max_chunk_size": 10485760,
                                        "extension": "creation,termination",
                                    }
                                },
                                "notify_push": {
                                    "endpoints": {"websocket": "wss://owncloud.example.com/push/ws"}
                                },
                            },
                        }
                    }
                },
            )
            with (
                patch.object(real_client.session, "request", side_effect=[propfind_ok, options_tus]),
                patch.object(real_client.session, "get", return_value=ocs_caps),
            ):
                caps = real_client.discover_endpoints()

            self.assertTrue(caps.discovery_succeeded)
            self.assertTrue(caps.tus_supported)
            self.assertIn("termination", caps.tus_extensions)
            self.assertEqual(caps.tus_max_size, 5368709120)
            self.assertEqual(caps.tus_max_chunk_size, 10485760)
            self.assertTrue(caps.dav_chunking_v2)
            self.assertEqual(
                caps.dav_uploads_url,
                "https://owncloud.example.com/remote.php/dav/uploads/nasuser",
            )
            self.assertEqual(caps.websocket_push_url, "wss://owncloud.example.com/push/ws")
        finally:
            real_client.close()

    def test_tus_chunked_upload_streams_patches_validates_origin_and_cleans_up_on_error(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            upload_chunk_size_mb=1,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        real_client._capabilities = ServerCapabilities(
            tus_supported=True,
            tus_extensions=("creation", "termination"),
            tus_max_chunk_size=1024 * 512,  # 512 KB cap overrides 1 MB config
        )
        big_file = self.local_dir / "Docs" / "large.bin"
        big_file.parent.mkdir(parents=True, exist_ok=True)
        payload = b"A" * (512 * 1024) + b"B" * (512 * 1024) + b"C" * (200 * 1024)  # 1.2 MB -> 3 chunks
        big_file.write_bytes(payload)
        os.utime(big_file, (1700200000.0, 1700200000.0))

        try:
            # 1. Successful 3-chunk TUS upload
            recorded_requests: list[tuple[str, str, dict, bytes | None]] = []
            assembled = bytearray()

            def fake_tus_request(method: str, url: str, **kwargs):
                headers = dict(kwargs.get("headers") or {})
                data = kwargs.get("data")
                recorded_requests.append((method, url, headers, data))
                if method == "POST":
                    return _mock_resp(201, headers={"Location": "/remote.php/dav/tus/upload-123"})
                if method == "PATCH":
                    offset = int(headers["Upload-Offset"])
                    assert offset == len(assembled)
                    assembled.extend(data)
                    resp_headers = {"Upload-Offset": str(len(assembled))}
                    if len(assembled) == len(payload):
                        resp_headers["OC-ETag"] = '"tus-etag-final"'
                    return _mock_resp(204, headers=resp_headers)
                raise AssertionError(f"Unexpected method {method}")

            with patch.object(real_client.session, "request", side_effect=fake_tus_request):
                etag = real_client.upload_file("/Docs/large.bin", big_file, if_match="old-etag")

            self.assertEqual(etag, "tus-etag-final")
            self.assertEqual(bytes(assembled), payload)
            self.assertEqual(real_client.chunked_uploads, 1)
            self.assertEqual([r[0] for r in recorded_requests], ["POST", "PATCH", "PATCH", "PATCH"])
            post_headers = recorded_requests[0][2]
            self.assertEqual(post_headers["Tus-Resumable"], "1.0.0")
            self.assertEqual(post_headers["Upload-Length"], str(len(payload)))
            self.assertEqual(post_headers["If-Match"], '"old-etag"')
            expected_fn_b64 = base64.b64encode(b"large.bin").decode("ascii")
            self.assertIn(f"filename {expected_fn_b64}", post_headers["Upload-Metadata"])

            # 2. Cross-origin Location must be rejected (no credential leak!)
            evil_post = _mock_resp(201, headers={"Location": "https://evil.attacker.invalid/steal"})
            with patch.object(real_client.session, "request", return_value=evil_post):
                with self.assertRaisesRegex(WebDAVProtocolError, "different origin"):
                    real_client.upload_file("/Docs/large.bin", big_file)

            # 3. Failure mid-PATCH triggers best-effort TUS DELETE cleanup
            cleanup_methods: list[tuple[str, str]] = []

            def fail_second_patch(method: str, url: str, **kwargs):
                cleanup_methods.append((method, url))
                if method == "POST":
                    return _mock_resp(201, headers={"Location": "/remote.php/dav/tus/upload-456"})
                if method == "PATCH":
                    if int(kwargs["headers"]["Upload-Offset"]) > 0:
                        raise _http_error(503, "Service Unavailable")
                    return _mock_resp(204, headers={"Upload-Offset": str(len(kwargs["data"]))})
                if method == "DELETE":
                    return _mock_resp(204)
                raise AssertionError(method)

            with patch.object(real_client.session, "request", side_effect=fail_second_patch):
                with self.assertRaises(requests.HTTPError):
                    real_client.upload_file("/Docs/large.bin", big_file)

            self.assertEqual(cleanup_methods[-1][0], "DELETE")
            self.assertTrue(cleanup_methods[-1][1].endswith("/remote.php/dav/tus/upload-456"))
        finally:
            real_client.close()

    def test_dav_chunking_v2_upload_streams_chunks_moves_and_cleans_up_on_error(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            upload_chunk_size_mb=1,
        )
        real_client = OwnCloudWebDAVClient(cfg)
        real_client._capabilities = ServerCapabilities(
            dav_chunking_v2=True,
            dav_uploads_url="https://owncloud.example.com/remote.php/dav/uploads/nasuser",
        )
        big_file = self.local_dir / "Videos" / "clip.mp4"
        big_file.parent.mkdir(parents=True, exist_ok=True)
        payload = b"X" * (1024 * 1024) + b"Y" * (300 * 1024)  # 1.3 MB -> 2 chunks
        big_file.write_bytes(payload)
        os.utime(big_file, (1700300000.0, 1700300000.0))

        try:
            chunks_received: list[tuple[str, bytes]] = []
            move_headers_seen: dict[str, str] = {}

            def fake_dav_request(method: str, url: str, **kwargs):
                if method == "MKCOL":
                    return _mock_resp(201)
                if method == "MOVE":
                    move_headers_seen.update(kwargs.get("headers") or {})
                    return _mock_resp(201, headers={"ETag": '"dav-v2-etag"'})
                raise AssertionError(method)

            def fake_dav_put(url: str, **kwargs):
                chunks_received.append((url, kwargs["data"]))
                return _mock_resp(201)

            with (
                patch.object(real_client.session, "request", side_effect=fake_dav_request),
                patch.object(real_client.session, "put", side_effect=fake_dav_put),
            ):
                etag = real_client.upload_file("/Videos/clip.mp4", big_file, if_none_match="*")

            self.assertEqual(etag, "dav-v2-etag")
            self.assertEqual(len(chunks_received), 2)
            self.assertTrue(chunks_received[0][0].endswith("/0000000001"))
            self.assertTrue(chunks_received[1][0].endswith("/0000000002"))
            self.assertEqual(chunks_received[0][1] + chunks_received[1][1], payload)
            self.assertEqual(move_headers_seen["Overwrite"], "F")
            self.assertEqual(move_headers_seen["If-None-Match"], "*")
            self.assertEqual(move_headers_seen["OC-Total-Length"], str(len(payload)))
            self.assertEqual(move_headers_seen["X-OC-MTime"], "1700300000")
            self.assertEqual(real_client.chunked_uploads, 1)

            # Failure during MOVE (e.g. HTTP 412) must clean up temporary upload dir via DELETE
            deleted_urls: list[str] = []

            def fail_move(method: str, url: str, **kwargs):
                if method == "MKCOL":
                    return _mock_resp(201)
                if method == "MOVE":
                    raise _http_error(412, "Precondition Failed")
                raise AssertionError(method)

            def track_delete(url: str, **kwargs):
                deleted_urls.append(url)
                return _mock_resp(204)

            with (
                patch.object(real_client.session, "request", side_effect=fail_move),
                patch.object(real_client.session, "put", side_effect=fake_dav_put),
                patch.object(real_client.session, "delete", side_effect=track_delete),
            ):
                with self.assertRaises(requests.HTTPError) as ctx:
                    real_client.upload_file("/Videos/clip.mp4", big_file, if_none_match="*")
            self.assertEqual(ctx.exception.response.status_code, 412)
            self.assertEqual(len(deleted_urls), 1)
            self.assertIn("/remote.php/dav/uploads/nasuser/ocsync-", deleted_urls[0])

            # When upload_chunk_size_mb == 0, falls back cleanly to single PUT even with capabilities
            cfg.upload_chunk_size_mb = 0
            with patch.object(real_client.session, "put", return_value=_mock_resp(201, headers={"ETag": '"single-put"'})) as mock_put:
                single_etag = real_client.upload_file("/Videos/clip.mp4", big_file)
            self.assertEqual(single_etag, "single-put")
            mock_put.assert_called_once()
        finally:
            real_client.close()


if __name__ == "__main__":
    unittest.main()
