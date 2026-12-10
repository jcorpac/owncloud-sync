from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import unittest
import zlib
from pathlib import Path
from unittest.mock import MagicMock, PropertyMock, patch

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.webdav import (
    OwnCloudWebDAVClient,
    RemoteItem,
    ServerCapabilities,
    WebDAVProtocolError,
    parse_remote_checksums,
    verify_file_checksum,
)


def _mock_response(
    status_code: int = 200,
    *,
    text: str = "",
    content: bytes | None = None,
    headers: dict[str, str] | None = None,
    json_data: object = None,
    reason: str = "OK",
    chunks: list[bytes] | None = None,
) -> MagicMock:
    resp = MagicMock(spec=requests.Response)
    resp.status_code = status_code
    resp.reason = reason
    resp.headers = dict(headers or {})
    if content is None:
        content = text.encode("utf-8")
    resp.text = text
    resp.content = content
    if json_data is not None:
        resp.json.return_value = json_data
    else:
        resp.json.side_effect = ValueError("No JSON payload")
    if chunks is not None:
        resp.iter_content.return_value = iter(chunks)
    else:
        resp.iter_content.return_value = iter([content] if content else [])
    resp.__enter__.return_value = resp
    resp.__exit__.return_value = False

    if status_code >= 400:
        real_resp = requests.Response()
        real_resp.status_code = status_code
        real_resp.reason = reason
        real_resp.headers.update(resp.headers)
        resp.raise_for_status.side_effect = requests.HTTPError(
            f"{status_code} Error: {reason}", response=real_resp
        )
    else:
        resp.raise_for_status.return_value = None
    return resp


def _propfind_xml(entries: list[str]) -> str:
    body = "\n".join(entries)
    return (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">'
        f"{body}"
        "</d:multistatus>"
    )


def _dav_response_entry(
    href: str,
    *,
    is_dir: bool = False,
    etag: str = '"etag-1"',
    file_id: str | None = "fid-1",
    size: int | None = None,
    oc_size: int | None = None,
    last_modified: str | None = "Wed, 21 Oct 2025 07:28:00 GMT",
    checksums: list[str] | None = None,
    status: str = "HTTP/1.1 200 OK",
    extra_propstat: str = "",
    response_status: str | None = None,
) -> str:
    res_type = "<d:resourcetype><d:collection/></d:resourcetype>" if is_dir else "<d:resourcetype/>"
    etag_xml = f"<d:getetag>{etag}</d:getetag>" if etag is not None else ""
    id_xml = f"<oc:id>{file_id}</oc:id>" if file_id is not None else ""
    cl_xml = f"<d:getcontentlength>{size}</d:getcontentlength>" if size is not None else ""
    oc_size_xml = f"<oc:size>{oc_size}</oc:size>" if oc_size is not None else ""
    lm_xml = f"<d:getlastmodified>{last_modified}</d:getlastmodified>" if last_modified else ""
    cs_xml = ""
    if checksums is not None:
        inner = "".join(f"<oc:checksum>{c}</oc:checksum>" for c in checksums)
        cs_xml = f"<oc:checksums>{inner}</oc:checksums>"
    resp_stat_xml = f"<d:status>{response_status}</d:status>" if response_status else ""
    return (
        f"<d:response>"
        f"<d:href>{href}</d:href>"
        f"{resp_stat_xml}"
        f"<d:propstat><d:prop>{res_type}{etag_xml}{id_xml}{cl_xml}{oc_size_xml}{lm_xml}{cs_xml}</d:prop>"
        f"<d:status>{status}</d:status></d:propstat>"
        f"{extra_propstat}"
        f"</d:response>"
    )


class WebDAVClientUnitTest(unittest.TestCase):
    """Comprehensive unit tests exercising real OwnCloudWebDAVClient methods and edge cases."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "local"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.config = SyncConfig(
            owncloud_url="https://cloud.example.com",
            username="alice",
            password="unit-test-secret-password",
            local_dir=self.local_dir,
            state_db_path=self.base / "state.db",
            request_timeout_sec=10,
        )
        self.client = OwnCloudWebDAVClient(self.config)

    def tearDown(self) -> None:
        self.client.close()
        self.tmp_dir.cleanup()

    # ------------------------------------------------------------------
    # Checksum helpers
    # ------------------------------------------------------------------

    def test_parse_and_verify_checksums_all_algorithms_and_edge_cases(self) -> None:
        self.assertEqual(parse_remote_checksums(None), {})
        self.assertEqual(parse_remote_checksums("  malformed_token  "), {})
        parsed = parse_remote_checksums("SHA1:AABB  MD5:ccdd  ADLER32:00010002")
        self.assertEqual(parsed, {"sha1": "aabb", "md5": "ccdd", "adler32": "00010002"})

        payload = b"hello owncloud checksum verification!"
        fpath = self.local_dir / "check.bin"
        fpath.write_bytes(payload)

        sha256 = hashlib.sha256(payload).hexdigest()
        sha1 = hashlib.sha1(payload).hexdigest()
        md5 = hashlib.md5(payload).hexdigest()
        adler = f"{zlib.adler32(payload) & 0xFFFFFFFF:08x}"

        self.assertTrue(verify_file_checksum(fpath, f"SHA256:{sha256.upper()}"))
        self.assertTrue(verify_file_checksum(fpath, f"SHA1:{sha1}"))
        self.assertTrue(verify_file_checksum(fpath, f"MD5:{md5}"))
        self.assertTrue(verify_file_checksum(fpath, f"ADLER32:{adler}"))
        self.assertFalse(verify_file_checksum(fpath, f"SHA256:{'0' * 64}"))
        self.assertIsNone(verify_file_checksum(fpath, "UNKNOWN:1234"))
        self.assertIsNone(verify_file_checksum(self.local_dir / "missing.bin", f"SHA256:{sha256}"))

        # Empty file has adler32 == 1 -> leading zeros normalized cleanly
        empty_path = self.local_dir / "empty.bin"
        empty_path.write_bytes(b"")
        self.assertTrue(verify_file_checksum(empty_path, "ADLER32:00000001"))
        self.assertTrue(verify_file_checksum(empty_path, "ADLER32:1"))

    # ------------------------------------------------------------------
    # PROPFIND Depth:0 & Depth:1
    # ------------------------------------------------------------------

    def test_propfind_depth0_success_404_and_protocol_errors(self) -> None:
        xml = _propfind_xml(
            [
                _dav_response_entry(
                    "/remote.php/dav/files/alice/Docs/report%20%231.pdf",
                    is_dir=False,
                    etag='W/"weak-etag-1"',
                    file_id="00012345oc",
                    size=4096,
                    oc_size=4096,
                    checksums=["SHA1:abc", "MD5:def"],
                    extra_propstat=(
                        "<d:propstat><d:prop><oc:missing/></d:prop>"
                        "<d:status>HTTP/1.1 404 Not Found</d:status></d:propstat>"
                    ),
                )
            ]
        )
        with patch.object(self.client.session, "request", return_value=_mock_response(207, text=xml)):
            item = self.client.propfind_depth0("/Docs/report #1.pdf")
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item.rel_path, "/Docs/report #1.pdf")
        self.assertFalse(item.is_dir)
        self.assertEqual(item.etag, "weak-etag-1")
        self.assertEqual(item.file_id, "00012345oc")
        self.assertEqual(item.size, 4096)
        self.assertTrue(item.size_known)
        self.assertGreater(item.mtime, 0.0)
        self.assertEqual(item.checksum, "SHA1:abc MD5:def")
        self.assertEqual(self.client.depth0_requests, 1)

        # 404 returns None cleanly
        with patch.object(self.client.session, "request", return_value=_mock_response(404)):
            self.assertIsNone(self.client.propfind_depth0("/Docs/missing.pdf"))

        # HTTP 200 HTML proxy/login page raises WebDAVProtocolError
        with (
            patch.object(
                self.client.session, "request", return_value=_mock_response(200, text="<html>Login</html>")
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth0("/")

        # Malformed XML raises WebDAVProtocolError
        with (
            patch.object(self.client.session, "request", return_value=_mock_response(207, text="<broken")),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth0("/")

        # Wrong XML root tag raises WebDAVProtocolError
        with (
            patch.object(
                self.client.session, "request", return_value=_mock_response(207, text="<error/>")
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth0("/")

        # 207 response missing the requested entry raises WebDAVProtocolError
        empty_xml = _propfind_xml([])
        with (
            patch.object(self.client.session, "request", return_value=_mock_response(207, text=empty_xml)),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth0("/Docs")

        # 5xx inside <d:propstat> or <d:response> raises WebDAVProtocolError
        err_propstat_xml = _propfind_xml(
            [
                _dav_response_entry(
                    "/remote.php/dav/files/alice/Docs",
                    is_dir=True,
                    extra_propstat=(
                        "<d:propstat><d:prop><d:getetag/></d:prop>"
                        "<d:status>HTTP/1.1 503 Service Unavailable</d:status></d:propstat>"
                    ),
                )
            ]
        )
        with (
            patch.object(
                self.client.session, "request", return_value=_mock_response(207, text=err_propstat_xml)
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth0("/Docs")

        err_response_xml = _propfind_xml(
            [
                _dav_response_entry(
                    "/remote.php/dav/files/alice/Docs",
                    is_dir=True,
                    response_status="HTTP/1.1 500 Internal Server Error",
                )
            ]
        )
        with (
            patch.object(
                self.client.session, "request", return_value=_mock_response(207, text=err_response_xml)
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth0("/Docs")

    def test_propfind_depth1_multi_propstat_special_chars_and_protocol_guards(self) -> None:
        # Multi-propstat merging where etag and size live in separate 200 propstats + absolute URL href
        xml = _propfind_xml(
            [
                _dav_response_entry(
                    "https://cloud.example.com/remote.php/dav/files/alice/Proj/",
                    is_dir=True,
                    etag='"dir-etag"',
                    file_id="fid-dir",
                ),
                (
                    "<d:response>"
                    "<d:href>/remote.php/dav/files/alice/Proj/a%2Bb%20%2520%20%E6%97%A5%E6%9C%AC.txt</d:href>"
                    "<d:propstat><d:prop><d:resourcetype/><d:getetag>\"f-etag\"</d:getetag></d:prop>"
                    "<d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
                    "<d:propstat><d:prop><d:getcontentlength>12</d:getcontentlength>"
                    "<oc:checksums>SHA1:deadbeef</oc:checksums></d:prop>"
                    "<d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
                    "</d:response>"
                ),
            ]
        )
        with patch.object(self.client.session, "request", return_value=_mock_response(207, text=xml)):
            target, children = self.client.propfind_depth1("/Proj")

        self.assertEqual(target.rel_path, "/Proj")
        self.assertTrue(target.is_dir)
        self.assertEqual(target.etag, "dir-etag")
        self.assertEqual(len(children), 1)
        self.assertEqual(children[0].rel_path, "/Proj/a+b %20 日本.txt")
        self.assertEqual(children[0].etag, "f-etag")
        self.assertEqual(children[0].size, 12)
        self.assertEqual(children[0].checksum, "SHA1:deadbeef")
        self.assertEqual(self.client.depth1_requests, 1)

        # Missing target collection in Depth:1 -> WebDAVProtocolError
        missing_self_xml = _propfind_xml(
            [_dav_response_entry("/remote.php/dav/files/alice/Proj/child.txt", is_dir=False)]
        )
        with (
            patch.object(
                self.client.session, "request", return_value=_mock_response(207, text=missing_self_xml)
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth1("/Proj")

        # Target is not a directory -> WebDAVProtocolError
        file_self_xml = _propfind_xml(
            [_dav_response_entry("/remote.php/dav/files/alice/Proj", is_dir=False)]
        )
        with (
            patch.object(
                self.client.session, "request", return_value=_mock_response(207, text=file_self_xml)
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth1("/Proj")

        # Non-207 status -> WebDAVProtocolError
        with (
            patch.object(self.client.session, "request", return_value=_mock_response(200, text="ok")),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.propfind_depth1("/Proj")

    # ------------------------------------------------------------------
    # Download integrity & atomic temp cleanup
    # ------------------------------------------------------------------

    def test_download_file_atomic_replace_oc_etag_mtime_and_failure_cleanup(self) -> None:
        target = self.local_dir / "Docs" / "hello.txt"
        payload = b"verified-download-payload"
        sha = hashlib.sha256(payload).hexdigest()
        expected_mtime = 1700001234.0

        resp = _mock_response(
            200,
            chunks=[payload[:10], payload[10:]],
            headers={"OC-ETag": 'W/"oc-dl-etag"', "Content-Length": str(len(payload))},
        )
        with patch.object(self.client.session, "get", return_value=resp):
            etag, mtime, size = self.client.download_file(
                "/Docs/hello.txt",
                target,
                expected_mtime=expected_mtime,
                expected_size=len(payload),
                expected_checksum=f"SHA256:{sha}",
                expected_etag="oc-dl-etag",
            )
        self.assertEqual(etag, "oc-dl-etag")
        self.assertEqual(size, len(payload))
        self.assertAlmostEqual(mtime, expected_mtime, delta=2.0)
        self.assertEqual(target.read_bytes(), payload)
        self.assertEqual(list(target.parent.glob("*.ocsync.tmp.*")), [])

        # Truncated Content-Length raises WebDAVProtocolError and leaves existing file untouched + cleans tmp
        truncated = _mock_response(
            200,
            chunks=[b"short"],
            headers={"ETag": '"oc-dl-etag"', "Content-Length": "999"},
        )
        with (
            patch.object(self.client.session, "get", return_value=truncated),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.download_file("/Docs/hello.txt", target)
        self.assertEqual(target.read_bytes(), payload)
        self.assertEqual(list(target.parent.glob("*.ocsync.tmp.*")), [])

        # Checksum mismatch raises WebDAVProtocolError and cleans tmp
        bad_cs = _mock_response(
            200,
            chunks=[b"corrupted-bytes-of-same-len!!"[0 : len(payload)]],
            headers={"ETag": '"oc-dl-etag"', "Content-Length": str(len(payload))},
        )
        with (
            patch.object(self.client.session, "get", return_value=bad_cs),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.download_file(
                "/Docs/hello.txt",
                target,
                expected_size=len(payload),
                expected_checksum=f"SHA256:{sha}",
                expected_etag="oc-dl-etag",
            )
        self.assertEqual(target.read_bytes(), payload)
        self.assertEqual(list(target.parent.glob("*.ocsync.tmp.*")), [])

        # Non-200 status (e.g. 204 No Content) raises WebDAVProtocolError
        with (
            patch.object(self.client.session, "get", return_value=_mock_response(204)),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.download_file("/Docs/hello.txt", target)

        # Mid-download ETag change on chunked response (no Content-Length) rejected
        drifted_chunked = _mock_response(200, chunks=[b"new-version"], headers={"ETag": '"newer-etag"'})
        with (
            patch.object(self.client.session, "get", return_value=drifted_chunked),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.download_file("/Docs/hello.txt", target, expected_etag="oc-dl-etag")

        # Mid-download ETag change WITH matching Content-Length succeeds and returns new ETag
        drifted_len = _mock_response(
            200,
            chunks=[b"new-version"],
            headers={"ETag": '"newer-etag"', "Content-Length": "11"},
        )
        with patch.object(self.client.session, "get", return_value=drifted_len):
            new_etag, _, new_size = self.client.download_file(
                "/Docs/hello.txt", target, expected_size=len(payload), expected_etag="oc-dl-etag"
            )
        self.assertEqual(new_etag, "newer-etag")
        self.assertEqual(new_size, 11)
        self.assertEqual(target.read_bytes(), b"new-version")

    # ------------------------------------------------------------------
    # Upload: Single PUT, TUS, and DAV chunking v2
    # ------------------------------------------------------------------

    def test_upload_file_single_put_headers_etag_fallback_and_412(self) -> None:
        src = self.local_dir / "small.txt"
        src.write_bytes(b"small-data")
        os.utime(src, (1700002222.0, 1700002222.0))

        seen_headers: list[dict[str, str]] = []

        def fake_put(url, *, data, headers, timeout):
            seen_headers.append(dict(headers))
            self.assertEqual(data.read(), b"small-data")
            return _mock_response(201, headers={"ETag": 'W/"put-etag-1"'})

        with patch.object(self.client.session, "put", side_effect=fake_put):
            etag = self.client.upload_file(
                "/small.txt", src, if_match="prev-etag", if_none_match="*"
            )
        self.assertEqual(etag, "put-etag-1")
        # If-Match takes precedence over If-None-Match
        self.assertEqual(seen_headers[0]["If-Match"], '"prev-etag"')
        self.assertNotIn("If-None-Match", seen_headers[0])
        self.assertEqual(seen_headers[0]["X-OC-MTime"], "1700002222")

        # Missing ETag header falls back to propfind_depth0
        with (
            patch.object(self.client.session, "put", return_value=_mock_response(204, headers={})),
            patch.object(
                self.client,
                "propfind_depth0",
                return_value=RemoteItem(rel_path="/small.txt", is_dir=False, etag="d0-fallback"),
            ),
        ):
            etag2 = self.client.upload_file("/small.txt", src, if_none_match="*")
        self.assertEqual(etag2, "d0-fallback")

        # HTTP 412 propagates HTTPError
        with (
            patch.object(self.client.session, "put", return_value=_mock_response(412, reason="Precondition Failed")),
            self.assertRaises(requests.HTTPError) as ctx,
        ):
            self.client.upload_file("/small.txt", src, if_match="stale")
        self.assertEqual(ctx.exception.response.status_code, 412)

    def test_upload_file_tus_chunked_success_clamping_and_security_abort(self) -> None:
        self.client._capabilities = ServerCapabilities(
            tus_supported=True,
            tus_extensions=("creation", "termination"),
            tus_max_size=1024,
            tus_max_chunk_size=10,
        )
        big = self.local_dir / "big.bin"
        payload = b"0123456789abcdefghijklmno"  # 25 bytes -> 3 chunks of 10, 10, 5
        big.write_bytes(payload)

        requests_log: list[tuple[str, str, dict[str, str], bytes | None]] = []

        def fake_tus_req(method, url, *, headers=None, data=None, timeout=None):
            hdrs = dict(headers or {})
            requests_log.append((method, url, hdrs, data))
            if method == "POST":
                return _mock_response(201, headers={"Location": "/uploads/tus-job-1"})
            if method == "PATCH":
                offset = int(hdrs["Upload-Offset"])
                nxt = offset + len(data)
                resp_hdrs = {"Upload-Offset": str(nxt)}
                if nxt == len(payload):
                    resp_hdrs["OC-ETag"] = '"tus-final-etag"'
                return _mock_response(204, headers=resp_hdrs)
            raise AssertionError(f"Unexpected method {method}")

        with (
            patch.object(SyncConfig, "upload_chunk_size_bytes", new_callable=PropertyMock, return_value=16),
            patch.object(self.client.session, "request", side_effect=fake_tus_req),
        ):
            etag = self.client.upload_file("/Docs/big.bin", big, if_match="old-etag")

        self.assertEqual(etag, "tus-final-etag")
        self.assertEqual(self.client.chunked_uploads, 1)
        self.assertEqual([r[0] for r in requests_log], ["POST", "PATCH", "PATCH", "PATCH"])
        # Verify base64 filename metadata and trailing slash on parent collection create URL
        self.assertTrue(requests_log[0][1].endswith("/Docs/"))
        expected_b64 = base64.b64encode(b"big.bin").decode("ascii")
        self.assertIn(f"filename {expected_b64}", requests_log[0][2]["Upload-Metadata"])
        # Verify final PATCH carried If-Match and concatenated chunks match payload
        self.assertEqual(requests_log[-1][2]["If-Match"], '"old-etag"')
        self.assertEqual(b"".join(r[3] for r in requests_log[1:]), payload)

        # Cross-origin Location header rejected before sending PATCH
        with (
            patch.object(SyncConfig, "upload_chunk_size_bytes", new_callable=PropertyMock, return_value=16),
            patch.object(
                self.client.session,
                "request",
                return_value=_mock_response(201, headers={"Location": "https://evil.example.net/steal"}),
            ),
            self.assertRaises(WebDAVProtocolError),
        ):
            self.client.upload_file("/Docs/big.bin", big)

        # Mid-upload PATCH failure issues TUS DELETE abort cleanup
        abort_methods: list[str] = []

        def fail_second_patch(method, url, *, headers=None, data=None, timeout=None):
            abort_methods.append(method)
            if method == "POST":
                return _mock_response(201, headers={"Location": "/uploads/tus-job-2"})
            if method == "PATCH" and int(headers["Upload-Offset"]) > 0:
                return _mock_response(500, reason="Server Error")
            if method == "PATCH":
                return _mock_response(204, headers={"Upload-Offset": str(len(data))})
            if method == "DELETE":
                return _mock_response(204)
            raise AssertionError(method)

        with (
            patch.object(SyncConfig, "upload_chunk_size_bytes", new_callable=PropertyMock, return_value=16),
            patch.object(self.client.session, "request", side_effect=fail_second_patch),
            self.assertRaises(requests.HTTPError),
        ):
            self.client.upload_file("/Docs/big.bin", big)
        self.assertEqual(abort_methods, ["POST", "PATCH", "PATCH", "DELETE"])

    def test_upload_file_dav_v2_chunked_success_and_abort_cleanup(self) -> None:
        self.client._capabilities = ServerCapabilities(
            dav_chunking_v2=True,
            dav_uploads_url="https://cloud.example.com/remote.php/dav/uploads/alice",
        )
        big = self.local_dir / "dav_big.bin"
        payload = b"A" * 16 + b"B" * 10  # 26 bytes -> 2 chunks (16 + 10)
        big.write_bytes(payload)

        seen_calls: list[tuple[str, str, dict[str, str]]] = []

        def fake_req(method, url, *, headers=None, timeout=None):
            seen_calls.append((method, url, dict(headers or {})))
            if method == "MKCOL":
                return _mock_response(201)
            if method == "MOVE":
                return _mock_response(201, headers={"ETag": '"dav-v2-etag"'})
            raise AssertionError(method)

        def fake_put(url, *, data, headers, timeout):
            seen_calls.append(("PUT", url, dict(headers or {})))
            return _mock_response(201)

        with (
            patch.object(SyncConfig, "upload_chunk_size_bytes", new_callable=PropertyMock, return_value=16),
            patch.object(self.client.session, "request", side_effect=fake_req),
            patch.object(self.client.session, "put", side_effect=fake_put),
        ):
            etag = self.client.upload_file("/dav_big.bin", big, if_none_match="*")

        self.assertEqual(etag, "dav-v2-etag")
        self.assertEqual([c[0] for c in seen_calls], ["MKCOL", "PUT", "PUT", "MOVE"])
        self.assertTrue(seen_calls[1][1].endswith("/0000000001"))
        self.assertTrue(seen_calls[2][1].endswith("/0000000002"))
        self.assertEqual(seen_calls[3][2]["Overwrite"], "F")
        self.assertEqual(seen_calls[3][2]["If-None-Match"], "*")

        # Failure on MOVE triggers staging directory DELETE cleanup
        with (
            patch.object(SyncConfig, "upload_chunk_size_bytes", new_callable=PropertyMock, return_value=16),
            patch.object(
                self.client.session,
                "request",
                side_effect=[_mock_response(201), _mock_response(412, reason="Precondition Failed")],
            ),
            patch.object(self.client.session, "put", return_value=_mock_response(201)),
            patch.object(self.client.session, "delete", return_value=_mock_response(204)) as mock_del,
            self.assertRaises(requests.HTTPError),
        ):
            self.client.upload_file("/dav_big.bin", big, if_none_match="*")
        mock_del.assert_called_once()

    # ------------------------------------------------------------------
    # MKCOL, DELETE, MOVE
    # ------------------------------------------------------------------

    def test_mkcol_delete_and_move_paths(self) -> None:
        # MKCOL 405 on existing dir succeeds and returns ETag
        with (
            patch.object(self.client.session, "request", return_value=_mock_response(405)),
            patch.object(
                self.client,
                "propfind_depth0",
                return_value=RemoteItem(rel_path="/Dir", is_dir=True, etag="dir-e"),
            ),
        ):
            self.assertEqual(self.client.mkcol("/Dir"), "dir-e")

        # MKCOL 405 when remote path is actually a FILE raises HTTP 409
        with (
            patch.object(self.client.session, "request", return_value=_mock_response(405)),
            patch.object(
                self.client,
                "propfind_depth0",
                return_value=RemoteItem(rel_path="/FileCollision", is_dir=False, etag="file-e"),
            ),
            self.assertRaises(requests.HTTPError) as ctx_409,
        ):
            self.client.mkcol("/FileCollision")
        self.assertEqual(ctx_409.exception.response.status_code, 409)

        # DELETE tolerates 404, sends If-Match, propagates 412
        with patch.object(self.client.session, "delete", return_value=_mock_response(404)) as mock_del:
            self.client.delete("/gone.txt", if_match="e-1")
        self.assertEqual(mock_del.call_args.kwargs["headers"], {"If-Match": '"e-1"'})

        with (
            patch.object(
                self.client.session,
                "delete",
                return_value=_mock_response(412, reason="Precondition Failed"),
            ),
            self.assertRaises(requests.HTTPError),
        ):
            self.client.delete("/changed.txt", if_match="stale")

        # MOVE validates root, sends Destination/Overwrite/If-Match, and handles fallback/errors
        with self.assertRaises(ValueError):
            self.client.move("/", "/dest")
        with (
            patch.object(self.client.session, "request", return_value=_mock_response(201, headers={})) as mock_mv,
            patch.object(
                self.client,
                "propfind_depth0",
                return_value=RemoteItem(rel_path="/b.txt", is_dir=False, etag="mv-etag"),
            ),
        ):
            mv_etag = self.client.move("/a.txt", "/b.txt", overwrite=True, if_match="src-e")
        self.assertEqual(mv_etag, "mv-etag")
        mv_hdrs = mock_mv.call_args.kwargs["headers"]
        self.assertEqual(mv_hdrs["Overwrite"], "T")
        self.assertEqual(mv_hdrs["If-Match"], '"src-e"')
        self.assertTrue(mv_hdrs["Destination"].endswith("/b.txt"))

    # ------------------------------------------------------------------
    # Endpoint & capability discovery branches
    # ------------------------------------------------------------------

    def test_discover_endpoints_legacy_fallback_ocs_v1_and_push_override(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://legacy.example.com",
            username="alice",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.base / "legacy.db",
            remote_subpath="/Team Docs",
            push_endpoint_override="https://legacy.example.com/sse/events",
        )
        cli = OwnCloudWebDAVClient(cfg)
        try:
            def fake_req(method, url, **kwargs):
                if method == "PROPFIND" and "/remote.php/dav/files/" in url:
                    return _mock_response(404)
                if method == "PROPFIND" and "/remote.php/webdav/Team%20Docs/" in url:
                    return _mock_response(207, text="<d:multistatus xmlns:d='DAV:'/>")
                if method == "OPTIONS":
                    return _mock_response(
                        200,
                        headers={
                            "Tus-Resumable": "1.0.0",
                            "Tus-Extension": "creation,termination",
                            "Tus-Max-Size": "52428800",
                        },
                    )
                raise AssertionError(f"Unexpected {method} {url}")

            ocs_v1_payload = {
                "ocs": {
                    "data": {
                        "version": {"string": "10.14.0"},
                        "capabilities": {
                            "core": {"status": {"productname": "ownCloud Classic"}},
                            "dav": {"chunking": "1.0"},
                            "notify_push": {"endpoints": {"websocket": "wss://legacy.example.com/push"}},
                        },
                    }
                }
            }

            def fake_get(url, **kwargs):
                if "/graph/v1.0/me/drives" in url:
                    return _mock_response(404)
                if "/ocs/v2.php/" in url:
                    return _mock_response(404)
                if "/ocs/v1.php/" in url:
                    return _mock_response(200, json_data=ocs_v1_payload)
                raise AssertionError(f"Unexpected GET {url}")

            with (
                patch.object(cli.session, "request", side_effect=fake_req),
                patch.object(cli.session, "get", side_effect=fake_get),
            ):
                caps = cli.discover_endpoints()

            self.assertTrue(caps.discovery_succeeded)
            self.assertEqual(caps.server_product, "ownCloud Classic")
            self.assertEqual(caps.version_string, "10.14.0")
            self.assertTrue(caps.tus_supported)
            self.assertEqual(caps.tus_extensions, ("creation", "termination"))
            self.assertEqual(caps.tus_max_size, 52428800)
            self.assertTrue(caps.dav_chunking_v2)
            self.assertTrue(cli._base_dav_url.endswith("/remote.php/webdav/Team%20Docs"))
            # push_endpoint_override (https://) sets SSE and clears auto-discovered WS
            self.assertEqual(caps.sse_push_url, "https://legacy.example.com/sse/events")
            self.assertIsNone(caps.websocket_push_url)
        finally:
            cli.close()

    def test_discover_endpoints_ocis_space_dollar_recovery_and_ws_override(self) -> None:
        # Simulate Docker Compose stripping `$9abc` from `prov-1111$9abc-2222`
        cfg = SyncConfig(
            owncloud_url="https://ocis.example.com/dav/spaces/prov-1111-2222",
            username="alice",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.base / "ocis.db",
            push_endpoint_override="wss://ocis.example.com/custom-ws",
        )
        cli = OwnCloudWebDAVClient(cfg)
        try:
            drives_payload = {
                "value": [
                    {
                        "driveType": "project",
                        "root": {
                            "webDavUrl": "https://ocis.example.com/dav/spaces/prov-1111$spaceVar-2222"
                        },
                    }
                ]
            }
            ocs_v2_payload = {
                "ocs": {
                    "data": {
                        "version": {"string": "5.0.0"},
                        "capabilities": {
                            "dav": {"chunking": "0"},
                            "files": {
                                "tus_support": {
                                    "version": "1.0.0",
                                    "extension": "creation",
                                    "max_chunk_size": "10485760",
                                }
                            },
                        },
                    }
                }
            }

            with (
                patch.object(
                    cli.session,
                    "request",
                    side_effect=[_mock_response(404), _mock_response(200, headers={})],
                ),
                patch.object(
                    cli.session,
                    "get",
                    side_effect=[
                        _mock_response(200, json_data=drives_payload),
                        _mock_response(200, json_data=ocs_v2_payload),
                    ],
                ),
                self.assertLogs("owncloud_sync.webdav", level="WARNING"),
            ):
                caps = cli.discover_endpoints()

            self.assertTrue(caps.discovery_succeeded)
            self.assertEqual(
                cli._base_dav_url,
                "https://ocis.example.com/dav/spaces/prov-1111$spaceVar-2222",
            )
            self.assertFalse(caps.dav_chunking_v2)  # "0" must NOT be treated as truthy
            self.assertTrue(caps.tus_supported)
            self.assertEqual(caps.tus_max_chunk_size, 10485760)
            self.assertEqual(caps.websocket_push_url, "wss://ocis.example.com/custom-ws")
            self.assertIsNone(caps.sse_push_url)
        finally:
            cli.close()

    def test_discover_endpoints_handles_offline_server_and_503_gracefully(self) -> None:
        with (
            patch.object(
                self.client.session, "request", side_effect=requests.ConnectionError("unreachable")
            ),
            self.assertLogs("owncloud_sync.webdav", level="WARNING"),
        ):
            caps_conn = self.client.discover_endpoints()
        self.assertFalse(caps_conn.discovery_succeeded)

        with (
            patch.object(self.client.session, "request", return_value=_mock_response(503)),
            self.assertLogs("owncloud_sync.webdav", level="WARNING"),
        ):
            caps_503 = self.client.discover_endpoints()
        self.assertFalse(caps_503.discovery_succeeded)


if __name__ == "__main__":
    unittest.main()
