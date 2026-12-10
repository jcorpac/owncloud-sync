from __future__ import annotations

import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.webdav import OwnCloudWebDAVClient, ServerCapabilities, WebDAVProtocolError
from tests._fixtures import SeededEngineTestCase, SyncEngineTestCase
from tests._helpers import make_mock_resp as _mock_resp


class EndpointDiscoveryEngineTest(SyncEngineTestCase):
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


class EndpointDiscoverySeededTest(SeededEngineTestCase):
    def test_ocis_libregraph_recovers_env_stripped_dollar_space_url(self) -> None:
        """
        If Docker Compose .env variable expansion stripped '$<8hex>' from an oCIS Space ID
        (causing the initial PROPFIND on /dav/spaces/<truncated> to return 404),
        discover_endpoints() must query /graph/v1.0/me/drives and recover the full Space WebDAV URL.
        """
        truncated_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555-e5f6-7890-abcd-ef1234567890"
        )
        full_space_id = (
            "11111111-2222-3333-4444-555555555555$a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        )
        full_webdav_url = f"https://ocis.example.com/dav/spaces/{full_space_id}"

        cfg = SyncConfig(
            owncloud_url=truncated_url,
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        dav_client = OwnCloudWebDAVClient(cfg)

        propfind_404 = MagicMock(status_code=404)
        drives_200 = MagicMock(status_code=200)
        drives_200.json.return_value = {
            "value": [
                {
                    "id": full_space_id,
                    "driveType": "personal",
                    "root": {
                        "webDavUrl": full_webdav_url,
                    },
                }
            ]
        }
        ocs_404 = MagicMock(status_code=404)

        with (
            patch.object(dav_client.session, "request", return_value=propfind_404),
            patch.object(dav_client.session, "get", side_effect=[drives_200, ocs_404, ocs_404]),
        ):
            dav_client.discover_endpoints()

        self.assertEqual(dav_client._base_dav_url, full_webdav_url)
        self.assertEqual(
            dav_client._href_to_rel_path(f"/dav/spaces/{full_space_id}/Notes.txt", "/"),
            "/Notes.txt",
        )
        # Also verify percent-encoded '%24' in <d:href> matches
        encoded_space_id = full_space_id.replace("$", "%24")
        self.assertEqual(
            dav_client._href_to_rel_path(f"/dav/spaces/{encoded_space_id}/Notes.txt", "/"),
            "/Notes.txt",
        )

    def test_ocis_libregraph_prefix_suffix_fallback_and_personal_drive_discovery(self) -> None:
        """
        Verify all remaining branches of _try_discover_ocis_space_url:
        1. Prefix/suffix match when positional '$5' was stripped from '$5a1b2c3d', plus remote_subpath.
        2. Personal drive auto-discovery when OWNCLOUD_URL is a bare oCIS domain.
        3. Graceful False return when /graph/v1.0/me/drives returns non-200 or raises RequestException.
        """
        # 1. Prefix/suffix recovery with remote_subpath
        partial_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555a1b2c3d-e5f6-7890-abcd-ef1234567890"
        )
        full_space_id = (
            "11111111-2222-3333-4444-555555555555$5a1b2c3d-e5f6-7890-abcd-ef1234567890"
        )
        full_webdav_url = f"https://ocis.example.com/dav/spaces/{full_space_id}"

        cfg_sub = SyncConfig(
            owncloud_url=partial_url,
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            remote_subpath="/Projects/2026",
        )
        client_sub = OwnCloudWebDAVClient(cfg_sub)
        drives_resp = MagicMock(status_code=200)
        drives_resp.json.return_value = {
            "value": [
                {
                    "id": full_space_id,
                    "driveType": "project",
                    "root": {"webDavUrl": full_webdav_url},
                }
            ]
        }
        with patch.object(client_sub.session, "get", return_value=drives_resp):
            ok = client_sub._try_discover_ocis_space_url("https://ocis.example.com")
        self.assertTrue(ok)
        self.assertEqual(client_sub._base_dav_url, f"{full_webdav_url}/Projects/2026")

        # 2. Bare oCIS domain -> personal drive discovery
        cfg_bare = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        client_bare = OwnCloudWebDAVClient(cfg_bare)
        personal_resp = MagicMock(status_code=200)
        personal_resp.json.return_value = {
            "value": [
                {
                    "id": full_space_id,
                    "driveType": "personal",
                    "root": {"webDavUrl": full_webdav_url},
                }
            ]
        }
        with patch.object(client_bare.session, "get", return_value=personal_resp):
            ok_bare = client_bare._try_discover_ocis_space_url("https://ocis.example.com")
        self.assertTrue(ok_bare)
        self.assertEqual(client_bare._base_dav_url, full_webdav_url)

        # 3. Non-200 response returns False cleanly
        non_200 = MagicMock(status_code=401)
        with patch.object(client_bare.session, "get", return_value=non_200):
            self.assertFalse(client_bare._try_discover_ocis_space_url("https://ocis.example.com"))


if __name__ == "__main__":
    unittest.main()
