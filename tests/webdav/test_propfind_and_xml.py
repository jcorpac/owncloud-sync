from __future__ import annotations

import hashlib
import os
import unittest
import zlib
from unittest.mock import patch

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem, WebDAVProtocolError
from tests._fixtures import DaemonResilienceTestCase, SeededEngineTestCase, SyncEngineTestCase
from tests._helpers import make_mock_response as _make_mock_response


class PropfindAndXmlSeededTest(SeededEngineTestCase):
    def test_webdav_propfind_xml_parser_handles_dav_response(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        sample_xml = """<?xml version="1.0"?>
        <d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
          <d:response>
            <d:href>/remote.php/dav/files/nasuser/</d:href>
            <d:propstat>
              <d:prop>
                <d:getetag>"672e9f10a8b42"</d:getetag>
                <d:resourcetype><d:collection/></d:resourcetype>
                <oc:id>00000001ocxyz</oc:id>
              </d:prop>
              <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
          </d:response>
          <d:response>
            <d:href>/remote.php/dav/files/nasuser/Notes%202026.md</d:href>
            <d:propstat>
              <d:prop>
                <d:getetag>"etag-file-99"</d:getetag>
                <d:getlastmodified>Sun, 08 Nov 2026 23:00:00 GMT</d:getlastmodified>
                <d:getcontentlength>128</d:getcontentlength>
                <d:resourcetype/>
                <oc:id>00000002ocxyz</oc:id>
              </d:prop>
              <d:status>HTTP/1.1 200 OK</d:status>
            </d:propstat>
          </d:response>
        </d:multistatus>
        """
        items = real_client._parse_propfind_xml(sample_xml, requested_rel_path="/")
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0].rel_path, "/")
        self.assertTrue(items[0].is_dir)
        self.assertEqual(items[0].etag, "672e9f10a8b42")
        self.assertEqual(items[1].rel_path, "/Notes 2026.md")
        self.assertFalse(items[1].is_dir)
        self.assertEqual(items[1].etag, "etag-file-99")
        self.assertEqual(items[1].size, 128)

    def test_webdav_url_encoding_and_href_decoding_special_chars(self) -> None:
        from owncloud_sync.webdav import OwnCloudWebDAVClient

        real_client = OwnCloudWebDAVClient(self.config)
        encoded_url = real_client._url_for("/Marketing/2026/Q4 & Q1/100% #1.pdf")
        self.assertEqual(
            encoded_url,
            "https://owncloud.example.com/remote.php/dav/files/nasuser/Marketing/2026/Q4%20%26%20Q1/100%25%20%231.pdf",
        )
        decoded_rel = real_client._href_to_rel_path(
            "/remote.php/dav/files/nasuser/Marketing/2026/Q4%20%26%20Q1/100%25%20%231.pdf",
            requested_rel_path="/Marketing/2026/Q4 & Q1",
        )
        self.assertEqual(decoded_rel, "/Marketing/2026/Q4 & Q1/100% #1.pdf")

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


class PropfindAndXmlDaemonResilienceTest(DaemonResilienceTestCase):
    def test_unicode_plus_and_percent_filenames_webdav_and_sync_roundtrip(self) -> None:
        """URL encoding/decoding and sync handle Unicode, '+', '#', '&', and literal '%20' without corruption."""
        real_client = OwnCloudWebDAVClient(self.config)
        special_rel = "/Docs + Notes/café 日本語 100% #1 & 2.txt"
        encoded_url = real_client._url_for(special_rel)
        self.assertIn("%2B", encoded_url)
        self.assertIn("%25", encoded_url)
        self.assertIn("%23", encoded_url)
        self.assertIn("%26", encoded_url)
        parsed_back = real_client._href_to_rel_path(
            encoded_url.replace("https://owncloud.example.com", ""),
            requested_rel_path="/Docs + Notes",
        )
        self.assertEqual(parsed_back, special_rel)

        # End-to-end sync with FakeOwnCloudWebDAVClient
        self.client.server_put_file(special_rel, b"unicode-content")
        self.engine.sync_from_remote()
        local_special = self.engine.local_path_for(special_rel)
        self.assertTrue(local_special.is_file())
        self.assertEqual(local_special.read_bytes(), b"unicode-content")

        before_d1 = self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth1_requests, before_d1)


class PropfindAndXmlEngineTest(SyncEngineTestCase):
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


if __name__ == "__main__":
    unittest.main()
