from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
import tempfile
import time
try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
import types
import unittest
import urllib.error
import urllib.request
import zlib
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.push_listener import ServerPushListener, WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import WATCHED_EVENT_TYPES, LocalSyncWatcher
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem, ServerCapabilities
from _helpers import urlopen_local
from test_sync_engine import FakeOwnCloudWebDAVClient


PROJECT_ROOT = Path(__file__).resolve().parent.parent


class SkillDrivenQATest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        base = Path(self.tmp_dir.name)
        self.local_dir = base / "nas_sync"
        self.state_db_path = base / "state" / "state.db"

        self.config = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_secret="my_webhook_secret_token_456",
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

    # =========================================================================
    # 1. Accidental Data Loss Prevention Audits
    # =========================================================================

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

    # =========================================================================
    # 2. Credentials & Secret Hygiene Audits (`credentials` skill)
    # =========================================================================

    def test_credentials_not_exposed_in_config_repr_or_str(self) -> None:
        """
        Credentials skill audit: SyncConfig repr() and str() must never leak
        OWNCLOUD_PASSWORD or SYNC_WEBHOOK_SECRET in plaintext.
        """
        rendered_repr = repr(self.config)
        rendered_str = str(self.config)
        self.assertNotIn(
            "super_secret_password_123",
            rendered_repr,
            "OWNCLOUD_PASSWORD leaked in repr(SyncConfig)!",
        )
        self.assertNotIn(
            "super_secret_password_123",
            rendered_str,
            "OWNCLOUD_PASSWORD leaked in str(SyncConfig)!",
        )
        self.assertNotIn(
            "my_webhook_secret_token_456",
            rendered_repr,
            "SYNC_WEBHOOK_SECRET leaked in repr(SyncConfig)!",
        )

    def test_env_example_contains_only_placeholders_and_no_live_secrets(self) -> None:
        """
        Credentials skill audit: .env.example must exist, document required variables,
        and contain only safe placeholder values.
        """
        env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("OWNCLOUD_URL='https://cloud.example.com'", env_example)
        self.assertIn("OWNCLOUD_USERNAME='your_username'", env_example)
        self.assertIn("OWNCLOUD_PASSWORD='your_password_or_app_token'", env_example)
        self.assertIn("SYNC_WEBHOOK_PORT=18080", env_example)

    def test_parse_raw_dotenv_preserves_dollar_signs_in_urls_and_passwords(self) -> None:
        """
        Verify SyncConfig.from_env(dotenv_path=...) reads raw .env values literally
        (both unquoted and single-quoted) without expanding '$VAR', recovers '$'
        even when os.environ was mangled by Docker Compose, and percent-encodes '$' -> '%24'
        in webdav_root_url() without double-encoding existing '%24'.
        """
        raw_space_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555$a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        )
        encoded_space_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555%24a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        )

        # 1. Unquoted .env file while os.environ has Docker-Compose-mangled values
        dotenv_unquoted = Path(self.tmp_dir.name) / "unquoted.env"
        dotenv_unquoted.write_text(
            f"OWNCLOUD_URL={raw_space_url}\n"
            "OWNCLOUD_USERNAME=nasuser\n"
            "OWNCLOUD_PASSWORD=p@ss$w0rd$123\n",
            encoding="utf-8",
        )
        mangled_env = {
            "OWNCLOUD_URL": "https://ocis.example.com/dav/spaces/11111111-2222-3333-4444-555555555555-e5f6-7890-abcd-ef1234567890",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "p@ss",
        }
        with patch.dict(os.environ, mangled_env, clear=True):
            cfg1 = SyncConfig.from_env(dotenv_path=dotenv_unquoted)
            self.assertEqual(cfg1.owncloud_url, raw_space_url)
            self.assertEqual(cfg1.password, "p@ss$w0rd$123")
            self.assertEqual(cfg1.webdav_root_url(), encoded_space_url)

        # 2. Single-quoted .env file and already-percent-encoded '%24' URL (no double encoding)
        dotenv_quoted = Path(self.tmp_dir.name) / "quoted.env"
        dotenv_quoted.write_text(
            f"OWNCLOUD_URL='{encoded_space_url}'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='p@ss$$w0rd$123'\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg2 = SyncConfig.from_env(dotenv_path=dotenv_quoted)
            self.assertEqual(cfg2.password, "p@ss$w0rd$123")
            self.assertEqual(cfg2.webdav_root_url(), encoded_space_url)

        # 3. Export prefix, '=' inside values (e.g. base64/query tokens), and comments
        dotenv_complex = Path(self.tmp_dir.name) / "complex.env"
        dotenv_complex.write_text(
            "# Comment line\n"
            f"export OWNCLOUD_URL='{raw_space_url}'\n"
            "export OWNCLOUD_USERNAME=\"nasuser\"\n"
            "OWNCLOUD_PASSWORD='tok=en==with$dollar='\n"
            "SYNC_WEBHOOK_SECRET=sec=ret==1\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg3 = SyncConfig.from_env(dotenv_path=dotenv_complex)
            self.assertEqual(cfg3.owncloud_url, raw_space_url)
            self.assertEqual(cfg3.username, "nasuser")
            self.assertEqual(cfg3.password, "tok=en==with$dollar=")
            self.assertEqual(cfg3.webhook_secret, "sec=ret==1")

        # 4. If os.environ explicitly sets an unrelated URL (not a $-mangled prefix of .env),
        # os.environ should be respected rather than silently overwritten by .env
        unrelated_env = {
            "OWNCLOUD_URL": "https://unrelated-override.example.com",
            "OWNCLOUD_USERNAME": "override_user",
            "OWNCLOUD_PASSWORD": "override_password",
        }
        with patch.dict(os.environ, unrelated_env, clear=True):
            cfg4 = SyncConfig.from_env(dotenv_path=dotenv_unquoted)
            self.assertEqual(
                cfg4.owncloud_url,
                "https://unrelated-override.example.com",
                "Explicit unrelated OWNCLOUD_URL in os.environ was overwritten by .env simply because .env had '$'!",
            )

    def test_webhook_port_default_18080_and_consistent_container_config(self) -> None:
        """
        Verify SYNC_WEBHOOK_PORT defaults to 18080 (avoiding Synology NAS port 8080 conflicts),
        supports custom overrides via SyncConfig.from_env(), and is consistently parameterized
        across Dockerfile and docker-compose.yml.
        """
        self.assertEqual(self.config.webhook_port, 18080)

        base_env = {
            "OWNCLOUD_URL": "https://cloud.example.com",
            "OWNCLOUD_USERNAME": "alice",
            "OWNCLOUD_PASSWORD": "pw",
        }
        with patch.dict(os.environ, base_env, clear=True):
            cfg_default = SyncConfig.from_env()
            self.assertEqual(cfg_default.webhook_port, 18080)

        with patch.dict(os.environ, {**base_env, "SYNC_WEBHOOK_PORT": "28080"}, clear=True):
            cfg_custom = SyncConfig.from_env()
            self.assertEqual(cfg_custom.webhook_port, 28080)

        compose_text = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('"${SYNC_WEBHOOK_PORT:-18080}:${SYNC_WEBHOOK_PORT:-18080}"', compose_text)

        dockerfile_text = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("SYNC_WEBHOOK_PORT=18080", dockerfile_text)
        self.assertIn("EXPOSE 18080", dockerfile_text)
        self.assertIn("http://127.0.0.1:${SYNC_WEBHOOK_PORT:-18080}/health", dockerfile_text)

    # =========================================================================
    # 3. Python Dependency Management Audit (`managing-python-dependencies` skill)
    # =========================================================================

    def test_pyproject_toml_and_requirements_txt_dependencies_in_sync(self) -> None:
        """
        Dependency management audit: pyproject.toml and requirements.txt must
        declare the exact same runtime dependencies so Docker layer caching and
        package metadata never drift.
        """
        pyproject_data = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pyproject_deps = sorted(
            re.sub(r"\s+", "", dep)
            for dep in pyproject_data["project"]["dependencies"]
        )
        req_lines = [
            re.sub(r"\s+", "", line.split("#", 1)[0])
            for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        ]
        req_deps = sorted(line for line in req_lines if line)
        self.assertEqual(pyproject_deps, req_deps)

    # =========================================================================
    # 4. WebDAV URL Encoding & Subpath Edge Cases
    # =========================================================================

    def test_webdav_root_url_encodes_special_chars_in_remote_subpath(self) -> None:
        """
        Protocol edge case: If OWNCLOUD_REMOTE_PATH contains '#', '?', or spaces,
        webdav_root_url() and OwnCloudWebDAVClient must percent-encode the path so
        urlparse() does not truncate at '#' or '?' as a fragment/query.
        """
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            remote_subpath="/NAS Backups/2026 #1",
        )
        dav_client = OwnCloudWebDAVClient(cfg)
        root_url = dav_client._url_for("/")
        self.assertNotIn("#", root_url, "Unencoded '#' in WebDAV URL will be treated as URL fragment!")
        self.assertIn("2026%20%231", root_url)

        rel = dav_client._href_to_rel_path(
            "/remote.php/dav/files/nasuser/NAS%20Backups/2026%20%231/report.pdf",
            requested_rel_path="/",
        )
        self.assertEqual(rel, "/report.pdf")

    def test_ocis_dav_spaces_url_handling_and_href_matching(self) -> None:
        """
        Verify ownCloud Infinite Scale (oCIS) Space WebDAV URLs (/dav/spaces/<id>)
        are preserved directly without appending /remote.php/dav/files/<username>,
        extract server_base_url() properly, and decode <d:href> with or without /remote.php.
        """
        ocis_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555-e5f6-7890-abcd-ef1234567890"
        )
        cfg = SyncConfig(
            owncloud_url=ocis_url,
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        self.assertTrue(SyncConfig._is_direct_dav_url(ocis_url))
        self.assertEqual(cfg.server_base_url(), "https://ocis.example.com")
        self.assertEqual(cfg.webdav_root_url(), ocis_url)

        dav_client = OwnCloudWebDAVClient(cfg)
        self.assertEqual(dav_client._url_for("/"), ocis_url + "/")
        self.assertEqual(
            dav_client._url_for("/Documents/plan.md"),
            f"{ocis_url}/Documents/plan.md",
        )

        # Match <d:href> both without and with /remote.php prefix
        space_path = "/dav/spaces/11111111-2222-3333-4444-555555555555-e5f6-7890-abcd-ef1234567890"
        self.assertEqual(dav_client._href_to_rel_path(space_path + "/", "/"), "/")
        self.assertEqual(
            dav_client._href_to_rel_path(f"{space_path}/Documents/plan.md", "/"),
            "/Documents/plan.md",
        )
        self.assertEqual(
            dav_client._href_to_rel_path(f"/remote.php{space_path}/Documents/plan.md", "/"),
            "/Documents/plan.md",
        )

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

    def test_all_direct_dav_url_and_server_base_url_variants(self) -> None:
        """
        Verify _is_direct_dav_url and server_base_url across classic ownCloud and oCIS endpoints.
        """
        variants = [
            "https://cloud.example.com/remote.php/dav/files/alice",
            "https://cloud.example.com/remote.php/webdav/",
            "https://cloud.example.com/dav/spaces/1234$5678",
            "https://cloud.example.com/dav/files/alice",
            "https://cloud.example.com/dav",
            "https://cloud.example.com/dav/",
            "https://cloud.example.com/webdav",
        ]
        for url in variants:
            self.assertTrue(
                SyncConfig._is_direct_dav_url(url),
                f"_is_direct_dav_url({url!r}) should be True",
            )
            cfg = SyncConfig(
                owncloud_url=url,
                username="alice",
                password="pw",
                local_dir=self.local_dir,
                state_db_path=self.state_db_path,
            )
            self.assertEqual(
                cfg.server_base_url(),
                "https://cloud.example.com",
                f"server_base_url() failed to strip DAV suffix from {url!r}",
            )

    # =========================================================================
    # 5. Webhook & Health HTTP Server Tests (/health, /stats, /notify, auth)
    # =========================================================================

    def test_webhook_and_health_server_endpoints_and_secret_auth(self) -> None:
        self.engine.sync_from_remote()
        triggered_sources: list[str] = []

        self.config.webhook_host = "127.0.0.1"
        self.config.webhook_port = 0  # Let OS assign an ephemeral port
        server = WebhookAndHealthServer(
            self.config,
            self.engine,
            on_trigger=lambda src: triggered_sources.append(src),
        )
        server.start()
        try:
            assert server._server is not None
            port = server._server.server_port
            base_url = f"http://127.0.0.1:{port}"

            # 1. GET /health -> 200 OK
            with urlopen_local(f"{base_url}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                health_data = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health_data["status"], "ok")

            # 2. GET /stats -> 200 OK with telemetry and no leaked secrets
            with urlopen_local(f"{base_url}/stats", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                raw_stats = resp.read().decode("utf-8")
                self.assertNotIn("super_secret_password_123", raw_stats)
                self.assertNotIn("my_webhook_secret_token_456", raw_stats)
                stats_data = json.loads(raw_stats)
                self.assertEqual(stats_data["files_downloaded"], 4)
                self.assertIn("files_linked_existing", stats_data)
                self.assertIn("inotify_overflow_recoveries", stats_data)

            # 3. POST /notify without secret -> 401 Unauthorized
            req_unauth = urllib.request.Request(f"{base_url}/notify", method="POST")
            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urlopen_local(req_unauth, timeout=5)
            self.assertEqual(ctx.exception.code, 401)
            self.assertEqual(len(triggered_sources), 0)

            # 4. POST /notify with wrong secret -> 401 Unauthorized
            req_wrong = urllib.request.Request(
                f"{base_url}/notify",
                method="POST",
                headers={"X-Webhook-Secret": "wrong_secret"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urlopen_local(req_wrong, timeout=5)
            self.assertEqual(ctx2.exception.code, 401)
            self.assertEqual(len(triggered_sources), 0)

            # 5. POST /notify with valid X-Webhook-Secret -> 202 Accepted
            req_valid = urllib.request.Request(
                f"{base_url}/notify",
                method="POST",
                headers={"X-Webhook-Secret": "my_webhook_secret_token_456"},
            )
            with urlopen_local(req_valid, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(triggered_sources, ["webhook"])

            # 6. POST /trigger-sync with 'Bearer ' Authorization header -> 202 Accepted
            req_bearer = urllib.request.Request(
                f"{base_url}/trigger-sync",
                method="POST",
                headers={"Authorization": "Bearer my_webhook_secret_token_456"},
            )
            with urlopen_local(req_bearer, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(len(triggered_sources), 2)

            # 7. POST /trigger-sync with RFC 6750 case-insensitive 'bearer ' scheme -> 202 Accepted
            req_lower_bearer = urllib.request.Request(
                f"{base_url}/trigger-sync",
                method="POST",
                headers={"Authorization": "bearer my_webhook_secret_token_456"},
            )
            with urlopen_local(req_lower_bearer, timeout=5) as resp:
                self.assertEqual(resp.status, 202)
            self.assertEqual(len(triggered_sources), 3)
        finally:
            server.stop()

    # =========================================================================
    # 6. ServerPushListener WebSocket & SSE Tests
    # =========================================================================

    def test_server_push_listener_websocket_handshake_and_notify_event(self) -> None:
        caps = ServerCapabilities(websocket_push_url="wss://owncloud.example.com/push/ws")
        events: list[str] = []
        listener = ServerPushListener(self.config, caps, on_push_event=events.append)
        self.assertTrue(listener.is_configured)

        fake_ws = MagicMock()
        # Simulate authentication success, a file notification, and then empty close
        fake_ws.recv.side_effect = ["authenticated", "notify_file", ""]
        fake_ws_module = MagicMock()
        fake_ws_module.create_connection.return_value = fake_ws

        with patch("owncloud_sync.push_listener.websocket", fake_ws_module):
            listener._listen_websocket("wss://owncloud.example.com/push/ws")

        fake_ws.send.assert_any_call(self.config.username)
        fake_ws.send.assert_any_call(self.config.password)
        self.assertEqual(events, ["notify_file"])
        fake_ws.close.assert_called_once()

    # =========================================================================
    # 7. Non-Empty Pre-Synced Folder Reconnection & Checksum Verification Tests
    # =========================================================================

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

    def test_checksum_algorithms_sha256_sha1_md5_adler32_fallback_and_xml_parsing(self) -> None:
        """
        Verify PROPFIND <oc:checksums> XML parsing, all 4 checksum algorithms
        (SHA256, SHA1, MD5, ADLER32 including leading-zero-stripped hex), and
        size+mtime fallback when a server provides no checksums.
        """
        payload = b"a"  # adler32(b"a") == 0x00620001 (has leading zeroes in 8-hex-digit representation)
        sha256_hex = hashlib.sha256(payload).hexdigest()
        sha1_hex = hashlib.sha1(payload).hexdigest()
        md5_hex = hashlib.md5(payload).hexdigest()
        adler_padded = f"{zlib.adler32(payload) & 0xFFFFFFFF:08x}"
        adler_unpadded = f"{zlib.adler32(payload) & 0xFFFFFFFF:x}"
        self.assertTrue(adler_padded.startswith("00"))

        # 1. Verify PROPFIND XML parsing of <oc:checksums><oc:checksum>...</oc:checksum></oc:checksums>
        xml_body = f"""<?xml version="1.0"?>
        <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
          <d:response>
            <d:href>/remote.php/dav/files/nasuser/doc.txt</d:href>
            <d:propstat>
              <d:prop>
                <d:getetag>"etag-doc-1"</d:getetag>
                <d:getcontentlength>1</d:getcontentlength>
                <d:getlastmodified>Tue, 14 Nov 2023 22:13:20 GMT</d:getlastmodified>
                <oc:id>file-doc-1</oc:id>
                <oc:permissions>RGDNVW</oc:permissions>
                <oc:checksums>
                  <oc:checksum>SHA256:{sha256_hex} SHA1:{sha1_hex}</oc:checksum>
                  <oc:checksum>MD5:{md5_hex} ADLER32:{adler_padded}</oc:checksum>
                </oc:checksums>
              </d:prop>
              <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
          </d:response>
        </d:multistatus>"""

        real_client = OwnCloudWebDAVClient(self.config)
        items = real_client._parse_propfind_xml(xml_body, "/doc.txt")
        self.assertEqual(len(items), 1)
        self.assertIsNotNone(items[0].checksum)
        parsed_map = SyncEngine.parse_remote_checksums(items[0].checksum)
        self.assertEqual(parsed_map["sha256"], sha256_hex)
        self.assertEqual(parsed_map["sha1"], sha1_hex)
        self.assertEqual(parsed_map["md5"], md5_hex)
        self.assertEqual(parsed_map["adler32"], adler_padded)

        # 2. Verify _local_file_matches_remote_checksum across each algorithm + mismatch + None
        sample_file = self.local_dir / "sample.bin"
        sample_file.parent.mkdir(parents=True, exist_ok=True)
        sample_file.write_bytes(payload)

        self.assertTrue(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"SHA256:{sha256_hex}")
        )
        self.assertFalse(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"SHA256:{'0' * 64}")
        )
        self.assertTrue(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"SHA1:{sha1_hex}")
        )
        self.assertFalse(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"SHA1:{'0' * 40}")
        )
        self.assertTrue(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"MD5:{md5_hex}")
        )
        self.assertFalse(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"MD5:{'0' * 32}")
        )
        self.assertTrue(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"ADLER32:{adler_padded}")
        )
        self.assertTrue(
            SyncEngine._local_file_matches_remote_checksum(sample_file, f"ADLER32:{adler_unpadded}")
        )
        self.assertFalse(
            SyncEngine._local_file_matches_remote_checksum(sample_file, "ADLER32:deadbeef")
        )
        self.assertIsNone(SyncEngine._local_file_matches_remote_checksum(sample_file, None))
        self.assertIsNone(
            SyncEngine._local_file_matches_remote_checksum(sample_file, "UNKNOWN:123456")
        )

        # 3. Verify fallback size + mtime matching when server omits <oc:checksums> (checksum=None)
        no_cksum_local = self.local_dir / "no_cksum.txt"
        no_cksum_local.write_bytes(b"fallback-ok")
        os.utime(no_cksum_local, (1700000500.0, 1700000500.0))

        remote_no_cksum = RemoteItem(
            rel_path="/no_cksum.txt",
            is_dir=False,
            etag='"etag-no-cksum"',
            file_id="id-no-cksum",
            size=len(b"fallback-ok"),
            mtime=1700000500.0,
            checksum=None,
        )
        before_linked = self.engine.stats.files_linked_existing
        self.engine._reconcile_remote_file(remote_no_cksum, None)
        self.assertEqual(self.engine.stats.files_linked_existing, before_linked + 1)
        self.assertIsNotNone(self.state.get("/no_cksum.txt"))

    def test_sync_daemon_starts_http_server_before_initial_sync_and_exposes_files_linked_existing(self) -> None:
        """
        Verify SyncDaemon.run() starts WebhookAndHealthServer BEFORE discover_endpoints(),
        sync_from_remote(), and reconcile_local_untracked() so /health and /stats are reachable
        while initial sync of a pre-populated folder is still in progress.
        """
        # Pre-populate one existing file so files_linked_existing increments during initial sync
        api_local = self.local_dir / "Engineering" / "Backend" / "api.py"
        api_local.parent.mkdir(parents=True, exist_ok=True)
        api_local.write_bytes(b"print('v1')")

        daemon_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,  # ephemeral port
        )
        daemon = SyncDaemon(daemon_cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, self.client)

        health_status_during_sync: list[int] = []
        stats_during_sync: list[dict] = []

        orig_sync_from_remote = daemon.engine.sync_from_remote

        def wrapped_sync_from_remote() -> bool:
            try:
                # Verify HTTP server is already started and serving /health BEFORE initial sync finishes
                assert daemon._http_server is not None
                assert daemon._http_server._server is not None
                port = daemon._http_server._server.server_port
                with urlopen_local(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                    health_status_during_sync.append(resp.status)

                result = orig_sync_from_remote()

                # Query /stats right after sync_from_remote (while still inside initial startup)
                with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=5) as resp:
                    stats_during_sync.append(json.loads(resp.read().decode("utf-8")))
                return result
            finally:
                # Always signal daemon to stop after initial startup completes so run() exits cleanly
                daemon._stop_event.set()
                daemon._remote_wake_event.set()

        with (
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=wrapped_sync_from_remote),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.state.close()

        self.assertEqual(health_status_during_sync, [200])
        self.assertEqual(len(stats_during_sync), 1)
        self.assertEqual(stats_during_sync[0]["files_linked_existing"], 1)
        self.assertEqual(stats_during_sync[0]["files_downloaded"], 3)

    # =========================================================================
    # 8. Inotify Queue Overflow Prevention & Recovery Tests
    # =========================================================================

    def test_watcher_schedules_with_watched_event_types_excluding_open_and_close_nowrite(self) -> None:
        """
        Verify WATCHED_EVENT_TYPES excludes FileOpenedEvent and FileClosedNoWriteEvent,
        and LocalSyncWatcher.start() passes event_filter=WATCHED_EVENT_TYPES to Observer.schedule().
        """
        self.assertIsNotNone(WATCHED_EVENT_TYPES)
        assert WATCHED_EVENT_TYPES is not None
        event_names = {cls.__name__ for cls in WATCHED_EVENT_TYPES}
        self.assertNotIn("FileOpenedEvent", event_names)
        self.assertNotIn("FileClosedNoWriteEvent", event_names)
        self.assertIn("FileCreatedEvent", event_names)
        self.assertIn("FileModifiedEvent", event_names)
        self.assertIn("FileClosedEvent", event_names)

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)
        fake_observer = MagicMock()
        with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
            watcher.start()
            try:
                fake_observer.schedule.assert_called_once()
                _, kwargs = fake_observer.schedule.call_args
                self.assertEqual(kwargs.get("event_filter"), WATCHED_EVENT_TYPES)
                self.assertTrue(kwargs.get("recursive"))
            finally:
                watcher.stop()

    def test_inotify_overflow_log_handler_triggers_reconcile_local_untracked_and_increments_stats(self) -> None:
        """
        Verify that when watchdog logs 'Inotify queue overflowed; filesystem events were lost.',
        _InotifyOverflowLogHandler records the overflow, and the watcher runs
        reconcile_local_untracked() after debounce to upload any local files missed during overflow.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)
        fake_observer = MagicMock()

        with patch("owncloud_sync.watcher.Observer", return_value=fake_observer):
            watcher.start()
            try:
                # Create a new local file WITHOUT notifying watcher.record_fs_path()
                # to simulate an inotify event dropped due to kernel queue overflow.
                missed_file = self.local_dir / "Engineering" / "Backend" / "missed_overflow.py"
                missed_file.write_bytes(b"print('recovered after overflow')")

                # Emit the exact warning logged by watchdog's InotifyBuffer on IN_Q_OVERFLOW
                logging.getLogger("watchdog.observers").warning(
                    "Inotify queue overflowed; filesystem events were lost."
                )

                # Wait for debounce_loop to process the overflow reconciliation
                deadline = time.monotonic() + 2.0
                while (
                    (
                        self.engine.stats.inotify_overflow_recoveries == 0
                        or "/Engineering/Backend/missed_overflow.py" not in self.client.nodes
                    )
                    and time.monotonic() < deadline
                ):
                    time.sleep(0.05)

                self.assertEqual(self.engine.stats.inotify_overflow_recoveries, 1)
                self.assertIn("/Engineering/Backend/missed_overflow.py", self.client.nodes)
                self.assertEqual(
                    self.client.nodes["/Engineering/Backend/missed_overflow.py"].content,
                    b"print('recovered after overflow')",
                )
            finally:
                watcher.stop()

    def test_install_inotify_ignore_pruner_skips_synology_eadir_recycle_and_ocis_space_dirs(self) -> None:
        """
        Verify LocalSyncWatcher._install_inotify_ignore_pruner() patches Inotify._add_dir_watch
        so recursive os.walk prunes @eaDir, #recycle, @tmp, and .space directories instead of
        registering kernel inotify watches on them or their subdirectories.
        """
        # Create valid directories and ignored Synology/oCIS directories
        (self.local_dir / "Engineering" / "Backend").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "@eaDir" / "SYNO@thumb" / "nested").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "#recycle" / "trashed_dir").mkdir(parents=True, exist_ok=True)
        (self.local_dir / "@tmp" / "scratch").mkdir(parents=True, exist_ok=True)
        (self.local_dir / ".space" / "meta").mkdir(parents=True, exist_ok=True)

        watched_paths: list[str] = []

        class DummyInotify:
            def _add_watch(self, path: bytes, mask: int) -> int:
                watched_paths.append(os.fsdecode(path))
                return len(watched_paths)

            def _add_dir_watch(self, path: bytes, mask: int, *, recursive: bool) -> None:
                pass

        fake_inotify_c = types.ModuleType("watchdog.observers.inotify_c")
        fake_inotify_c.Inotify = DummyInotify  # type: ignore[attr-defined]

        watcher = LocalSyncWatcher(self.engine)
        try:
            with patch.dict(sys.modules, {"watchdog.observers.inotify_c": fake_inotify_c}):
                watcher._install_inotify_ignore_pruner()
                dummy = DummyInotify()
                dummy._add_dir_watch(os.fsencode(str(self.local_dir)), 0xFFF, recursive=True)
        finally:
            watcher.stop()

        watched_rels = {
            self.engine.rel_path_for(Path(p))
            for p in watched_paths
        }
        self.assertIn("/", watched_rels)
        self.assertIn("/Engineering", watched_rels)
        self.assertIn("/Engineering/Backend", watched_rels)
        # Verify none of the ignored directories or their nested subdirectories were watched
        for rel in watched_rels:
            assert rel is not None
            self.assertFalse(rel.startswith("/@eaDir"), f"Should not watch @eaDir path: {rel}")
            self.assertFalse(rel.startswith("/#recycle"), f"Should not watch #recycle path: {rel}")
            self.assertFalse(rel.startswith("/@tmp"), f"Should not watch @tmp path: {rel}")
            self.assertFalse(rel.startswith("/.space"), f"Should not watch .space path: {rel}")

    # =========================================================================
    # 9. SyncDaemon Network Disconnection, Reconnection & Formatting Tests
    # =========================================================================

    def test_sync_daemon_format_network_error_all_variants(self) -> None:
        """
        Verify SyncDaemon._format_network_error produces clean, human-readable
        messages without leaking credentials or raw stack traces across:
        1. DNS lookup failure (NameResolutionError, gaierror, Temporary failure in name resolution)
        2. Connection timeout (ConnectTimeout, Connection timed out)
        3. Connection refused (ConnectionRefusedError, Connection refused)
        4. TLS/SSL handshake failure (SSLError, CERTIFICATE_VERIFY_FAILED)
        5. Generic network errors (Connection reset, RemoteDisconnected)
        6. URLs with custom ports, subpaths, and bare hostnames
        """
        daemon = SyncDaemon(self.config)
        try:
            # 1. DNS resolution failures
            err_dns1 = requests.ConnectionError(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): "
                "Max retries exceeded with url: /dav (Caused by NameResolutionError('<obj>: Failed to resolve'))"
            )
            msg_dns1 = daemon._format_network_error(err_dns1)
            self.assertEqual(
                msg_dns1,
                "DNS lookup failed for 'owncloud.example.com' (temporary name resolution failure). Will retry automatically.",
            )

            err_dns2 = requests.ConnectionError("[Errno -3] Temporary failure in name resolution")
            msg_dns2 = daemon._format_network_error(err_dns2)
            self.assertEqual(
                msg_dns2,
                "DNS lookup failed for 'owncloud.example.com' (temporary name resolution failure). Will retry automatically.",
            )

            err_dns3 = requests.ConnectionError("Failed to establish a new connection: [Errno 11001] getaddrinfo failed (gaierror)")
            msg_dns3 = daemon._format_network_error(err_dns3)
            self.assertEqual(
                msg_dns3,
                "DNS lookup failed for 'owncloud.example.com' (temporary name resolution failure). Will retry automatically.",
            )

            # 2. Connection timeouts
            err_timeout1 = requests.ConnectTimeout("HTTPSConnectionPool: ConnectTimeout: Connection timed out after 30s")
            msg_timeout1 = daemon._format_network_error(err_timeout1)
            self.assertEqual(
                msg_timeout1,
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )

            err_timeout2 = requests.Timeout("Connection timed out waiting for server response")
            msg_timeout2 = daemon._format_network_error(err_timeout2)
            self.assertEqual(
                msg_timeout2,
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )

            # 3. Connection refused
            err_refused1 = requests.ConnectionError("ConnectionRefusedError: [Errno 111] Connection refused")
            msg_refused1 = daemon._format_network_error(err_refused1)
            self.assertEqual(
                msg_refused1,
                "Connection refused by 'owncloud.example.com'. Will retry automatically.",
            )

            err_refused2 = requests.ConnectionError("Failed to establish connection: Connection refused by target machine")
            msg_refused2 = daemon._format_network_error(err_refused2)
            self.assertEqual(
                msg_refused2,
                "Connection refused by 'owncloud.example.com'. Will retry automatically.",
            )

            # 4. TLS/SSL handshake failures
            err_ssl1 = requests.exceptions.SSLError("SSLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
            msg_ssl1 = daemon._format_network_error(err_ssl1)
            self.assertIn("TLS/SSL handshake failed connecting to 'owncloud.example.com':", msg_ssl1)
            self.assertIn("CERTIFICATE_VERIFY_FAILED", msg_ssl1)

            err_ssl2 = requests.ConnectionError("CERTIFICATE_VERIFY_FAILED: self-signed certificate in chain")
            msg_ssl2 = daemon._format_network_error(err_ssl2)
            self.assertIn("TLS/SSL handshake failed connecting to 'owncloud.example.com':", msg_ssl2)

            # 5. Generic network error fallback
            err_generic = requests.ConnectionError("RemoteDisconnected: Remote end closed connection without response")
            msg_generic = daemon._format_network_error(err_generic)
            self.assertEqual(
                msg_generic,
                "Network error connecting to 'owncloud.example.com': RemoteDisconnected: Remote end closed connection without response",
            )

            # 6. Host extraction from custom port and bare hostnames
            daemon.config.owncloud_url = "https://nas.internal:8443/dav/spaces/my-space"
            msg_port = daemon._format_network_error(err_timeout1)
            self.assertEqual(
                msg_port,
                "Connection timed out reaching 'nas.internal:8443'. Will retry automatically.",
            )

            daemon.config.owncloud_url = "bare-hostname-no-scheme"
            msg_bare = daemon._format_network_error(err_dns1)
            self.assertEqual(
                msg_bare,
                "DNS lookup failed for 'bare-hostname-no-scheme' (temporary name resolution failure). Will retry automatically.",
            )
        finally:
            daemon.state.close()

    def test_sync_daemon_remote_disconnect_reconnect_cycle_and_log_deduplication(self) -> None:
        """
        Verify the coordinator loop in SyncDaemon.run():
        1. When requests.ConnectionError / requests.Timeout occurs during remote Root ETag checks,
           the daemon logs a WARNING with the clean formatted error without crashing.
        2. _remote_connected transitions from True to False.
        3. Subsequent failed checks are logged at DEBUG (no duplicate warning spam).
        4. Once sync_from_remote succeeds again, daemon transitions _remote_connected back to True
           and logs 'Reconnected successfully to ownCloud server.'.
        5. Further successful checks do NOT log duplicate reconnection messages.
        6. Unexpected non-network exceptions (e.g. RuntimeError) are caught and logged at
           EXCEPTION/ERROR level without crashing the loop.
        """
        daemon_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_net_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon = SyncDaemon(daemon_cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, self.client)

        calls: list[str] = []
        cycle_count = 0

        def controlled_sync_from_remote() -> bool:
            nonlocal cycle_count
            cycle_count += 1
            daemon._remote_wake_event.set()  # keep loop executing immediately

            if cycle_count == 1:
                # Initial sync before loop starts
                calls.append("initial_sync")
                return True
            elif cycle_count == 2:
                # Loop iteration 1: First network disconnect (DNS NameResolutionError)
                calls.append("loop_dns_fail_1")
                raise requests.ConnectionError("NameResolutionError: Failed to resolve 'owncloud.example.com'")
            elif cycle_count == 3:
                # Loop iteration 2: Second network failure (DNS temporary failure) -> suppressed to DEBUG
                calls.append("loop_dns_fail_2")
                raise requests.ConnectionError("Temporary failure in name resolution")
            elif cycle_count == 4:
                # Loop iteration 3: Third network failure (ConnectTimeout) -> suppressed to DEBUG
                calls.append("loop_timeout_3")
                raise requests.ConnectTimeout("ConnectTimeout: connection timed out")
            elif cycle_count == 5:
                # Loop iteration 4: Reconnected successfully
                calls.append("loop_reconnected_4")
                return False
            elif cycle_count == 6:
                # Loop iteration 5: Subsequent successful cycle (no duplicate reconnection log)
                calls.append("loop_still_ok_5")
                return False
            elif cycle_count == 7:
                # Loop iteration 6: Unexpected runtime error caught gracefully
                calls.append("loop_unexpected_exc_6")
                raise RuntimeError("simulated transient local error")
            else:
                daemon._stop_event.set()
                return False

        with (
            self.assertLogs("owncloud_sync.main", level="DEBUG") as log_ctx,
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=controlled_sync_from_remote),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.watcher.stop()
                daemon.state.close()

        # Verify all cycles were hit in order
        expected_calls = [
            "initial_sync",
            "loop_dns_fail_1",
            "loop_dns_fail_2",
            "loop_timeout_3",
            "loop_reconnected_4",
            "loop_still_ok_5",
            "loop_unexpected_exc_6",
        ]
        self.assertEqual(calls, expected_calls)

        # Inspect logged messages
        warnings = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.WARNING]
        infos = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.INFO]
        debugs = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.DEBUG]
        errors = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.ERROR]

        # 1. Warning logged exactly once for the initial disconnect
        disconnect_warnings = [m for m in warnings if "Remote connection lost during Root ETag check" in m]
        self.assertEqual(
            len(disconnect_warnings),
            1,
            f"Expected exactly 1 disconnect warning, found {len(disconnect_warnings)}: {disconnect_warnings}",
        )
        self.assertIn("DNS lookup failed for 'owncloud.example.com'", disconnect_warnings[0])

        # 2. Subsequent failures logged at DEBUG to prevent log spam
        subsequent_debugs = [m for m in debugs if "Still unable to reach remote server" in m]
        self.assertEqual(
            len(subsequent_debugs),
            2,
            f"Expected 2 suppressed debug logs, found {len(subsequent_debugs)}: {subsequent_debugs}",
        )
        self.assertIn("DNS lookup failed for 'owncloud.example.com'", subsequent_debugs[0])
        self.assertIn("Connection timed out reaching 'owncloud.example.com'", subsequent_debugs[1])

        # 3. Exactly one reconnection INFO message logged upon recovery
        reconnect_infos = [m for m in infos if "Reconnected successfully to ownCloud server." in m]
        self.assertEqual(
            len(reconnect_infos),
            1,
            f"Expected exactly 1 reconnect info message, found {len(reconnect_infos)}: {reconnect_infos}",
        )

        # 4. Unexpected RuntimeError logged at ERROR/EXCEPTION level without terminating daemon
        loop_errors = [m for m in errors if "Error during remote Root ETag check" in m]
        self.assertEqual(len(loop_errors), 1)
        self.assertIn("simulated transient local error", loop_errors[0])

    def test_sync_daemon_format_http_and_read_timeout_errors(self) -> None:
        """
        Verify SyncDaemon._format_network_error formats HTTPError (both with Response
        and message-only) and ReadTimeout cleanly without leaking full URLs or stack traces.
        """
        daemon = SyncDaemon(self.config)
        try:
            # 1. HTTPError with attached requests.Response (503 Service Unavailable)
            resp_503 = requests.Response()
            resp_503.status_code = 503
            resp_503.reason = "Service Unavailable"
            resp_503.url = "https://owncloud.example.com/dav/spaces/11111111%2422222222/"
            err_http_resp = requests.HTTPError(
                f"503 Server Error: Service Unavailable for url: {resp_503.url}",
                response=resp_503,
            )
            self.assertEqual(
                daemon._format_network_error(err_http_resp),
                "Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'. Will retry automatically.",
            )

            # 2. HTTPError without response object (string parsing fallback)
            err_http_msg = requests.HTTPError(
                "503 Server Error: Service Unavailable for url: "
                "https://owncloud.example.com/dav/spaces/11111111%2422222222/"
            )
            self.assertEqual(
                daemon._format_network_error(err_http_msg),
                "Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'. Will retry automatically.",
            )

            # 3. HTTPError 401 Unauthorized includes auth guidance
            resp_401 = requests.Response()
            resp_401.status_code = 401
            resp_401.reason = "Unauthorized"
            err_http_401 = requests.HTTPError("401 Client Error: Unauthorized", response=resp_401)
            msg_401 = daemon._format_network_error(err_http_401)
            self.assertIn("HTTP 401 (Unauthorized)", msg_401)
            self.assertIn("(authentication/authorization failed)", msg_401)

            # 4. ReadTimeout formats as connection timeout
            err_read_timeout = requests.ReadTimeout(
                "HTTPSConnectionPool(host='owncloud.example.com', port=443): "
                "Read timed out. (read timeout=60.0)"
            )
            self.assertEqual(
                daemon._format_network_error(err_read_timeout),
                "Connection timed out reaching 'owncloud.example.com'. Will retry automatically.",
            )
        finally:
            daemon.state.close()

    def test_sync_daemon_handles_http_503_gracefully_without_stack_trace(self) -> None:
        """
        Verify SyncDaemon.run() catches requests.HTTPError (e.g. HTTP 503) in both initial
        reconciliation and the main coordinator loop without logging a Python stack trace
        (rec.exc_info is None), deduplicates warnings, and recovers upon 200 OK.
        """
        # Case A: HTTP 503 during main loop, then recovery
        daemon_cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_http503_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon = SyncDaemon(daemon_cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, self.client)

        resp_503 = requests.Response()
        resp_503.status_code = 503
        resp_503.reason = "Service Unavailable"
        http_503 = requests.HTTPError(
            "503 Server Error: Service Unavailable for url: https://owncloud.example.com/dav/spaces/secret-space/",
            response=resp_503,
        )

        cycle_count = 0

        def loop_503_then_recover() -> bool:
            nonlocal cycle_count
            cycle_count += 1
            daemon._remote_wake_event.set()
            if cycle_count == 1:
                return True
            if cycle_count in (2, 3):
                raise http_503
            if cycle_count == 4:
                return False
            daemon._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="DEBUG") as log_ctx,
            patch.object(
                daemon.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=loop_503_then_recover),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon.run()
            finally:
                if daemon._http_server:
                    daemon._http_server.stop()
                daemon.watcher.stop()
                daemon.state.close()

        warnings = [rec for rec in log_ctx.records if rec.levelno == logging.WARNING]
        debugs = [rec for rec in log_ctx.records if rec.levelno == logging.DEBUG]
        errors = [rec for rec in log_ctx.records if rec.levelno >= logging.ERROR]
        infos = [rec.getMessage() for rec in log_ctx.records if rec.levelno == logging.INFO]

        self.assertEqual(errors, [], f"Expected no ERROR/traceback logs for HTTP 503, got: {errors}")
        self.assertEqual(len(warnings), 1)
        self.assertIsNone(warnings[0].exc_info)
        self.assertIn("Server returned HTTP 503 (Service Unavailable) for 'owncloud.example.com'", warnings[0].getMessage())
        self.assertNotIn("secret-space", warnings[0].getMessage())

        suppressed = [r for r in debugs if "Still unable to reach remote server" in r.getMessage()]
        self.assertEqual(len(suppressed), 1)
        self.assertIsNone(suppressed[0].exc_info)
        self.assertIn("Reconnected successfully to ownCloud server.", infos)

        # Case B: HTTP 503 during initial sync logs WARNING without exc_info and sets _remote_connected = False
        daemon_cfg_init = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="super_secret_password_123",
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / "daemon_http503_init_state" / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon_init = SyncDaemon(daemon_cfg_init)
        init_calls = 0

        def initial_503_then_ok() -> bool:
            nonlocal init_calls
            init_calls += 1
            daemon_init._remote_wake_event.set()
            if init_calls == 1:
                raise http_503
            daemon_init._stop_event.set()
            return False

        with (
            self.assertLogs("owncloud_sync.main", level="INFO") as init_log_ctx,
            patch.object(
                daemon_init.client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon_init.engine, "sync_from_remote", side_effect=initial_503_then_ok),
            patch.object(daemon_init.watcher, "start"),
            patch.object(daemon_init.watcher, "stop"),
            patch.object(ServerPushListener, "start"),
            patch.object(ServerPushListener, "stop"),
        ):
            try:
                daemon_init.run()
            finally:
                if daemon_init._http_server:
                    daemon_init._http_server.stop()
                daemon_init.watcher.stop()
                daemon_init.state.close()

        init_warnings = [rec for rec in init_log_ctx.records if rec.levelno == logging.WARNING]
        init_errors = [rec for rec in init_log_ctx.records if rec.levelno >= logging.ERROR]
        init_infos = [rec.getMessage() for rec in init_log_ctx.records if rec.levelno == logging.INFO]
        self.assertEqual(init_errors, [])
        self.assertEqual(len(init_warnings), 1)
        self.assertIsNone(init_warnings[0].exc_info)
        self.assertIn("Initial sync deferred due to remote error", init_warnings[0].getMessage())
        self.assertIn("HTTP 503 (Service Unavailable)", init_warnings[0].getMessage())
        self.assertIn("Reconnected successfully to ownCloud server.", init_infos)

    def test_watcher_debounce_loop_catches_http_error_without_traceback_and_retries(self) -> None:
        """
        Verify LocalSyncWatcher._debounce_loop() catches requests.HTTPError cleanly at
        WARNING level without a stack trace (exc_info is None) and re-queues pending paths
        so they are pushed automatically once the server recovers.
        """
        self.engine.sync_from_remote()
        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.05)

        local_file = self.local_dir / "Finance" / "retry_after_503.txt"
        local_file.write_bytes(b"important local edit")

        resp_503 = requests.Response()
        resp_503.status_code = 503
        resp_503.reason = "Service Unavailable"
        err_503 = requests.HTTPError("503 Server Error: Service Unavailable", response=resp_503)

        orig_sync_local_paths = self.engine.sync_local_paths
        attempts = 0

        def fail_once_then_succeed(rel_paths: set[str] | list[str]) -> int:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise err_503
            return orig_sync_local_paths(rel_paths)

        fake_observer = MagicMock()
        with (
            self.assertLogs("owncloud_sync.watcher", level="INFO") as log_ctx,
            patch("owncloud_sync.watcher.Observer", return_value=fake_observer),
            patch.object(self.engine, "sync_local_paths", side_effect=fail_once_then_succeed),
        ):
            watcher.start()
            try:
                watcher.record_fs_path(local_file)
                deadline = time.monotonic() + 3.0
                while "/Finance/retry_after_503.txt" not in self.client.nodes and time.monotonic() < deadline:
                    time.sleep(0.05)
            finally:
                watcher.stop()

        self.assertEqual(attempts, 2)
        self.assertIn("/Finance/retry_after_503.txt", self.client.nodes)
        self.assertEqual(self.client.nodes["/Finance/retry_after_503.txt"].content, b"important local edit")

        watcher_warnings = [rec for rec in log_ctx.records if rec.levelno == logging.WARNING]
        watcher_errors = [rec for rec in log_ctx.records if rec.levelno >= logging.ERROR]
        self.assertEqual(watcher_errors, [])
        self.assertEqual(len(watcher_warnings), 1)
        self.assertIsNone(watcher_warnings[0].exc_info)
        self.assertIn("Error pushing local changes to ownCloud (will retry)", watcher_warnings[0].getMessage())

    def test_sync_direction_env_parsing_and_validation(self) -> None:
        """Verify SYNC_DIRECTION (and SYNC_MODE fallback) parsing, aliases, and invalid value handling."""
        empty_dotenv = Path(self.tmp_dir.name) / "empty.env"
        empty_dotenv.write_text("", encoding="utf-8")
        base_env = {
            "OWNCLOUD_URL": "https://ocis.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
            "SYNC_DOTENV_PATH": str(empty_dotenv),
        }

        with patch.dict(os.environ, base_env, clear=True):
            cfg_default = SyncConfig.from_env()
            self.assertEqual(cfg_default.sync_direction, "two_way")
            self.assertTrue(cfg_default.allows_remote_to_local)
            self.assertTrue(cfg_default.allows_local_to_remote)

        cases = [
            ("two_way", "two_way", True, True),
            ("bidirectional", "two_way", True, True),
            ("download_only", "download_only", True, False),
            ("one_way", "download_only", True, False),
            ("one-way", "download_only", True, False),
            ("remote_to_local", "download_only", True, False),
            ("pull", "download_only", True, False),
            ("upload_only", "upload_only", False, True),
            ("local_to_remote", "upload_only", False, True),
            ("push", "upload_only", False, True),
        ]
        for raw, expected, allow_down, allow_up in cases:
            with self.subTest(raw=raw):
                with patch.dict(os.environ, {**base_env, "SYNC_DIRECTION": raw}, clear=True):
                    cfg = SyncConfig.from_env()
                    self.assertEqual(cfg.sync_direction, expected)
                    self.assertEqual(cfg.allows_remote_to_local, allow_down)
                    self.assertEqual(cfg.allows_local_to_remote, allow_up)

        with patch.dict(os.environ, {**base_env, "SYNC_MODE": "one_way"}, clear=True):
            cfg_mode = SyncConfig.from_env()
            self.assertEqual(cfg_mode.sync_direction, "download_only")

        with patch.dict(
            os.environ,
            {**base_env, "SYNC_DIRECTION": "upload_only", "SYNC_MODE": "download_only"},
            clear=True,
        ):
            cfg_precedence = SyncConfig.from_env()
            self.assertEqual(cfg_precedence.sync_direction, "upload_only")

        with patch.dict(os.environ, {**base_env, "SYNC_DIRECTION": "invalid_dir"}, clear=True):
            with self.assertRaises(ValueError):
                SyncConfig.from_env()

        # .env parsing test
        dotenv_file = Path(self.tmp_dir.name) / "direction.env"
        dotenv_file.write_text(
            "OWNCLOUD_URL='https://ocis.example.com'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='pw'\n"
            "SYNC_DIRECTION='download_only'\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg_dotenv = SyncConfig.from_env(dotenv_path=dotenv_file)
            self.assertEqual(cfg_dotenv.sync_direction, "download_only")

    def test_sync_direction_download_only_behavior(self) -> None:
        """
        Verify download_only mode pulls remote creations/updates/deletions, never pushes
        local changes or conflict copies to remote, preserves locally modified files on
        remote deletion, disables local watcher in SyncDaemon, and reports sync_direction in /stats.
        """
        local_dir = Path(self.tmp_dir.name) / "dl_only_sync"
        state_path = Path(self.tmp_dir.name) / "dl_only_state" / "state.db"
        cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=local_dir,
            state_db_path=state_path,
            sync_direction="download_only",
            conflict_policy="keep_both",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        state = StateDB(state_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/Docs/readme.txt", b"remote-v1", mtime=1700000100.0)
        client.server_put_file("/Docs/delete_me.txt", b"bye", mtime=1700000100.0)
        client.server_put_file("/OldDir/item.txt", b"old-item", mtime=1700000100.0)
        engine = SyncEngine(cfg, state, client)

        try:
            self.assertTrue(engine.sync_from_remote())
            self.assertEqual((local_dir / "Docs" / "readme.txt").read_bytes(), b"remote-v1")
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.mkcol_requests, 0)
            self.assertEqual(client.delete_requests, 0)

            # Local-only additions, edits, and deletions must NOT push to remote
            (local_dir / "Docs" / "local_only.txt").write_bytes(b"stay-local")
            (local_dir / "Docs" / "delete_me.txt").unlink()
            watcher = LocalSyncWatcher(engine, debounce_sec=0.05)
            watcher.record_fs_path(local_dir / "Docs" / "local_only.txt")
            watcher.record_overflow()
            self.assertEqual(watcher.flush_now(), 0)
            self.assertEqual(engine.reconcile_local_untracked(), 0)
            self.assertEqual(engine.sync_local_paths(["/Docs/local_only.txt", "/Docs/delete_me.txt"]), 0)
            self.assertNotIn("/Docs/local_only.txt", client.nodes)
            self.assertIn("/Docs/delete_me.txt", client.nodes)

            # Conflict on keep_both: remote overwrites original path and conflict copy stays local-only
            (local_dir / "Docs" / "readme.txt").write_bytes(b"local-conflict-edit")
            client.server_put_file("/Docs/readme.txt", b"remote-v2", mtime=1700000200.0)
            self.assertTrue(engine.sync_from_remote())
            self.assertEqual((local_dir / "Docs" / "readme.txt").read_bytes(), b"remote-v2")
            conflict_copies = list((local_dir / "Docs").glob("readme (conflict *).txt"))
            self.assertEqual(len(conflict_copies), 1)
            self.assertEqual(client.put_requests, 0)

            # Remote deletion of modified local file/dir preserves modified/untracked files without re-uploading
            (local_dir / "Docs" / "readme.txt").write_bytes(b"keep-after-remote-delete")
            (local_dir / "OldDir" / "untracked.txt").write_bytes(b"keep-untracked")
            client.server_delete("/Docs/readme.txt")
            client.server_delete("/OldDir")
            self.assertTrue(engine.sync_from_remote())
            self.assertTrue((local_dir / "Docs" / "readme.txt").exists())
            self.assertTrue((local_dir / "OldDir" / "untracked.txt").exists())
            self.assertNotIn("/Docs/readme.txt", client.nodes)
            self.assertNotIn("/OldDir/untracked.txt", client.nodes)
            self.assertEqual(client.put_requests, 0)
            self.assertEqual(client.mkcol_requests, 0)
            self.assertEqual(client.delete_requests, 0)
        finally:
            state.close()

        # SyncDaemon check for download_only
        daemon_state_path = Path(self.tmp_dir.name) / "dl_daemon_state" / "state.db"
        daemon_cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=Path(self.tmp_dir.name) / "dl_daemon_sync",
            state_db_path=daemon_state_path,
            sync_direction="download_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        daemon_cfg.local_dir.mkdir(parents=True, exist_ok=True)
        (daemon_cfg.local_dir / "should_not_upload.txt").write_bytes(b"local-only")
        daemon = SyncDaemon(daemon_cfg)
        fake_client = FakeOwnCloudWebDAVClient(daemon_cfg)
        fake_client.server_put_file("/remote.txt", b"from-remote")
        daemon.client = fake_client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, fake_client)
        daemon.watcher = LocalSyncWatcher(daemon.engine, debounce_sec=0.05)

        fake_caps = ServerCapabilities(server_product="ownCloud Infinite Scale", version_string="5.0")
        stats_payload: dict[str, object] = {}

        def poll_and_stop() -> None:
            deadline = time.monotonic() + 3.0
            while daemon._http_server is None or daemon._http_server._server is None:
                if time.monotonic() > deadline:
                    return
                time.sleep(0.01)
            port = daemon._http_server._server.server_address[1]
            while time.monotonic() < deadline:
                if daemon.engine.stats.root_etag_checks >= 2:
                    with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=2) as resp:
                        stats_payload.update(json.loads(resp.read().decode("utf-8")))
                    daemon.stop()
                    return
                time.sleep(0.02)
            daemon.stop()

        import threading as _threading
        t = _threading.Thread(target=poll_and_stop, daemon=True)
        t.start()
        with (
            patch.object(fake_client, "discover_endpoints", return_value=fake_caps),
            patch.object(daemon.watcher, "start") as mock_watcher_start,
            patch("owncloud_sync.main.ServerPushListener") as mock_push_cls,
        ):
            daemon.run()
        t.join(timeout=3)
        self.assertEqual(mock_watcher_start.call_count, 0)
        self.assertEqual(mock_push_cls.call_count, 1)
        self.assertEqual(stats_payload.get("sync_direction"), "download_only")
        self.assertTrue((daemon_cfg.local_dir / "remote.txt").exists())
        self.assertNotIn("/should_not_upload.txt", fake_client.nodes)

    def test_sync_direction_upload_only_behavior(self) -> None:
        """
        Verify upload_only mode pushes local creations/edits/deletions to remote,
        never downloads remote files or applies remote deletions locally (0 GET / Depth:1 requests),
        disables ServerPushListener in SyncDaemon, and reports sync_direction in /stats.
        """
        local_dir = Path(self.tmp_dir.name) / "ul_only_sync"
        local_dir.mkdir(parents=True, exist_ok=True)
        state_path = Path(self.tmp_dir.name) / "ul_only_state" / "state.db"
        cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=local_dir,
            state_db_path=state_path,
            sync_direction="upload_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        state = StateDB(state_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        client.server_put_file("/RemoteOnly/secret.txt", b"remote-only", mtime=1700000100.0)
        engine = SyncEngine(cfg, state, client)

        try:
            # Local file created before startup
            (local_dir / "NasDocs").mkdir(parents=True, exist_ok=True)
            (local_dir / "NasDocs" / "report.txt").write_bytes(b"v1-nas")

            # sync_from_remote returns False without downloading remote files or scanning subdirs
            self.assertFalse(engine.sync_from_remote())
            self.assertEqual(client.get_requests, 0)
            self.assertEqual(client.depth1_requests, 0)
            self.assertFalse((local_dir / "RemoteOnly" / "secret.txt").exists())

            # reconcile_local_untracked pushes local file to remote
            actions = engine.reconcile_local_untracked()
            self.assertGreaterEqual(actions, 1)
            self.assertEqual(client.nodes["/NasDocs/report.txt"].content, b"v1-nas")
            self.assertEqual(client.get_requests, 0)

            # Edit locally -> sync_local_paths uploads update
            (local_dir / "NasDocs" / "report.txt").write_bytes(b"v2-nas-updated")
            pushed = engine.sync_local_paths(["/NasDocs/report.txt"])
            self.assertEqual(pushed, 1)
            self.assertEqual(client.nodes["/NasDocs/report.txt"].content, b"v2-nas-updated")

            # Remote deletion of /NasDocs/report.txt must NOT delete local file in upload_only mode
            client.server_delete("/NasDocs/report.txt")
            self.assertFalse(engine.sync_from_remote())
            self.assertTrue((local_dir / "NasDocs" / "report.txt").exists())
            self.assertEqual(client.get_requests, 0)
            self.assertEqual(client.depth1_requests, 0)
        finally:
            state.close()

        # SyncDaemon check for upload_only
        daemon_state_path = Path(self.tmp_dir.name) / "ul_daemon_state" / "state.db"
        daemon_cfg = SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="pw",
            local_dir=Path(self.tmp_dir.name) / "ul_daemon_sync",
            state_db_path=daemon_state_path,
            sync_direction="upload_only",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.05,
        )
        daemon_cfg.local_dir.mkdir(parents=True, exist_ok=True)
        (daemon_cfg.local_dir / "nas_created.txt").write_bytes(b"hello-remote")
        daemon = SyncDaemon(daemon_cfg)
        fake_client = FakeOwnCloudWebDAVClient(daemon_cfg)
        fake_client.server_put_file("/other_remote.txt", b"should-not-download")
        daemon.client = fake_client
        daemon.engine = SyncEngine(daemon_cfg, daemon.state, fake_client)
        daemon.watcher = LocalSyncWatcher(daemon.engine, debounce_sec=0.05)

        fake_caps = ServerCapabilities(server_product="ownCloud Infinite Scale", version_string="5.0")
        stats_payload: dict[str, object] = {}

        import threading as _threading
        def poll_and_stop() -> None:
            deadline = time.monotonic() + 3.0
            while daemon._http_server is None or daemon._http_server._server is None:
                if time.monotonic() > deadline:
                    return
                time.sleep(0.01)
            port = daemon._http_server._server.server_address[1]
            while time.monotonic() < deadline:
                if daemon.engine.stats.root_etag_checks >= 2:
                    with urlopen_local(f"http://127.0.0.1:{port}/stats", timeout=2) as resp:
                        stats_payload.update(json.loads(resp.read().decode("utf-8")))
                    daemon.stop()
                    return
                time.sleep(0.02)
            daemon.stop()

        t = _threading.Thread(target=poll_and_stop, daemon=True)
        t.start()
        with (
            patch.object(fake_client, "discover_endpoints", return_value=fake_caps),
            patch.object(daemon.watcher, "start") as mock_watcher_start,
            patch("owncloud_sync.main.ServerPushListener") as mock_push_cls,
        ):
            daemon.run()
        t.join(timeout=3)
        self.assertEqual(mock_watcher_start.call_count, 1)
        self.assertEqual(mock_push_cls.call_count, 0)
        self.assertEqual(stats_payload.get("sync_direction"), "upload_only")
        self.assertIn("/nas_created.txt", fake_client.nodes)
        self.assertFalse((daemon_cfg.local_dir / "other_remote.txt").exists())
        self.assertEqual(fake_client.get_requests, 0)


if __name__ == "__main__":
    unittest.main()
