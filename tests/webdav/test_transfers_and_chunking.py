from __future__ import annotations

import base64
import hashlib
import os
import unittest
import zlib
from unittest.mock import MagicMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem, ServerCapabilities, WebDAVProtocolError
from tests._fixtures import SyncEngineTestCase, TempDirTestCase
from tests._helpers import (
    make_http_error as _http_error,
    make_mock_resp as _mock_resp,
    make_mock_response as _make_mock_response,
)


class TransfersAndChunkingTempDirTest(TempDirTestCase):
    def test_webdav_client_close_closes_requests_session(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        client = OwnCloudWebDAVClient(cfg)
        with patch.object(client.session, "close", wraps=client.session.close) as mock_close:
            client.close()
        mock_close.assert_called_once()


class TransfersAndChunkingEngineTest(SyncEngineTestCase):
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

    def test_webdav_client_move_headers_etag_fallback_and_errors(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            with self.assertRaises(ValueError):
                real_client.move("/", "/dst")

            seen_calls: list[tuple[str, str, dict]] = []

            def fake_req(method: str, url: str, **kwargs):
                seen_calls.append((method, url, dict(kwargs.get("headers") or {})))
                resp = MagicMock()
                resp.status_code = 201
                resp.headers = {"ETag": '"moved-etag-1"'}
                resp.raise_for_status.return_value = None
                return resp

            with patch.object(real_client.session, "request", side_effect=fake_req):
                etag = real_client.move("/Docs/a #1.txt", "/Archive/b #2.txt", overwrite=False, if_match="etag-old")
            self.assertEqual(etag, "moved-etag-1")
            self.assertEqual(real_client.move_requests, 1)
            method, url, hdrs = seen_calls[0]
            self.assertEqual(method, "MOVE")
            self.assertTrue(url.endswith("/Docs/a%20%231.txt"))
            self.assertEqual(hdrs["Overwrite"], "F")
            self.assertEqual(hdrs["If-Match"], '"etag-old"')
            self.assertTrue(hdrs["Destination"].endswith("/Archive/b%20%232.txt"))

            # Missing ETag header falls back to propfind_depth0
            def fake_req_no_etag(method: str, url: str, **kwargs):
                resp = MagicMock()
                resp.status_code = 204
                resp.headers = {}
                resp.raise_for_status.return_value = None
                return resp

            with (
                patch.object(real_client.session, "request", side_effect=fake_req_no_etag),
                patch.object(
                    real_client,
                    "propfind_depth0",
                    return_value=RemoteItem(rel_path="/Archive/c.txt", is_dir=False, etag="fallback-etag"),
                ) as mock_d0,
            ):
                etag2 = real_client.move("/Docs/c.txt", "/Archive/c.txt", overwrite=True)
            self.assertEqual(etag2, "fallback-etag")
            mock_d0.assert_called_once_with("/Archive/c.txt")
        finally:
            real_client.close()

    def test_webdav_move_protocol_errors_weak_oc_etag_and_root_dst_guard(self) -> None:
        real_client = OwnCloudWebDAVClient(self.config)
        try:
            with self.assertRaises(ValueError):
                real_client.move("/src", "/")

            # 207 Multi-Status (partial move failure) must raise WebDAVProtocolError
            resp_207 = MagicMock()
            resp_207.status_code = 207
            resp_207.headers = {}
            resp_207.raise_for_status.return_value = None
            with (
                patch.object(real_client.session, "request", return_value=resp_207),
                self.assertRaises(WebDAVProtocolError),
            ):
                real_client.move("/DirA", "/DirB")

            # Weak OC-ETag header should be cleaned properly without extra propfind_depth0
            resp_204 = MagicMock()
            resp_204.status_code = 204
            resp_204.headers = {"OC-ETag": 'W/"weak-etag-99"'}
            resp_204.raise_for_status.return_value = None
            with (
                patch.object(real_client.session, "request", return_value=resp_204),
                patch.object(real_client, "propfind_depth0") as mock_d0,
            ):
                etag = real_client.move("/a.txt", "/b.txt")
            self.assertEqual(etag, "weak-etag-99")
            mock_d0.assert_not_called()
        finally:
            real_client.close()


if __name__ == "__main__":
    unittest.main()
