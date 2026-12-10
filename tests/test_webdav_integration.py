from __future__ import annotations

import base64
import email.utils
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
import uuid
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import PropertyMock, patch
from urllib.parse import quote, unquote, urlparse
from xml.sax.saxutils import escape as xml_escape

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from owncloud_sync.webdav import OwnCloudWebDAVClient


@dataclass
class _ServerNode:
    rel_path: str
    is_dir: bool
    etag: str
    file_id: str
    content: bytes = b""
    mtime: float = 0.0


class _EmbeddedWebDAVServer:
    """
    Minimal RFC 4918 WebDAV + ownCloud OCS + oCIS TUS HTTP server running on 127.0.0.1
    for full-stack integration tests against the real OwnCloudWebDAVClient.
    """

    def __init__(self, username: str = "alice", password: str = "integration-secret") -> None:
        self.username = username
        self.password = password
        self.dav_prefix = f"/remote.php/dav/files/{quote(username, safe='')}"
        self._lock = threading.RLock()
        self._etag_counter = 1
        self._id_counter = 1
        self.nodes: dict[str, _ServerNode] = {
            "/": _ServerNode(rel_path="/", is_dir=True, etag="etag-1", file_id="fid-root", mtime=time.time())
        }
        self._tus_uploads: dict[str, dict[str, object]] = {}
        self.request_log: list[tuple[str, str]] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def _next_etag(self) -> str:
        self._etag_counter += 1
        return f"etag-{self._etag_counter}"

    def _next_id(self) -> str:
        self._id_counter += 1
        return f"fid-{self._id_counter}"

    @staticmethod
    def _clean_etag(raw: str | None) -> str:
        if not raw:
            return ""
        val = raw.strip()
        if val.startswith(("W/", "w/")):
            val = val[2:].strip()
        return val.strip('"')

    def _bump_ancestors(self, rel_path: str) -> None:
        curr = StateDB.parent_of(rel_path)
        while curr is not None:
            if curr in self.nodes:
                self.nodes[curr].etag = self._next_etag()
            curr = StateDB.parent_of(curr)

    def _ensure_parents(self, rel_path: str) -> None:
        parent = StateDB.parent_of(rel_path)
        if not parent or parent == "/":
            return
        parts = parent.lstrip("/").split("/")
        curr = ""
        for part in parts:
            curr = f"{curr}/{part}"
            if curr not in self.nodes:
                self.nodes[curr] = _ServerNode(
                    rel_path=curr, is_dir=True, etag=self._next_etag(), file_id=self._next_id(), mtime=time.time()
                )

    def seed_file(self, rel_path: str, content: bytes, mtime: float | None = None) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        with self._lock:
            self._ensure_parents(norm)
            existing = self.nodes.get(norm)
            fid = existing.file_id if existing else self._next_id()
            self.nodes[norm] = _ServerNode(
                rel_path=norm,
                is_dir=False,
                etag=self._next_etag(),
                file_id=fid,
                content=content,
                mtime=mtime if mtime is not None else time.time(),
            )
            self._bump_ancestors(norm)

    def server_move(self, src_rel: str, dst_rel: str) -> None:
        src = SyncConfig.normalize_rel_path(src_rel)
        dst = SyncConfig.normalize_rel_path(dst_rel)
        with self._lock:
            self._ensure_parents(dst)
            to_move = [
                p for p in sorted(self.nodes.keys()) if p == src or p.startswith(src + "/")
            ]
            for old_p in to_move:
                node = self.nodes.pop(old_p)
                new_p = dst + old_p[len(src) :]
                node.rel_path = new_p
                self.nodes[new_p] = node
            self._bump_ancestors(src)
            self._bump_ancestors(dst)

    def server_delete(self, rel_path: str) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        with self._lock:
            for k in [p for p in list(self.nodes.keys()) if p == norm or p.startswith(norm + "/")]:
                del self.nodes[k]
            self._bump_ancestors(norm)

    def _href_for(self, rel_path: str, is_dir: bool) -> str:
        if rel_path == "/":
            return self.dav_prefix + "/"
        encoded = "/".join(quote(part, safe="") for part in rel_path.lstrip("/").split("/"))
        suffix = "/" if is_dir else ""
        return f"{self.dav_prefix}/{encoded}{suffix}"

    def _rel_from_url_path(self, raw_path: str) -> str | None:
        decoded_prefix = unquote(self.dav_prefix).rstrip("/")
        decoded = unquote(raw_path).rstrip("/")
        if decoded == decoded_prefix:
            return "/"
        if decoded.startswith(decoded_prefix + "/"):
            return SyncConfig.normalize_rel_path(decoded[len(decoded_prefix) :])
        return None

    def _render_propfind_xml(self, nodes: list[_ServerNode]) -> bytes:
        parts = ['<?xml version="1.0" encoding="utf-8"?><d:multistatus xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">']
        for n in nodes:
            href = xml_escape(self._href_for(n.rel_path, n.is_dir))
            res_type = "<d:resourcetype><d:collection/></d:resourcetype>" if n.is_dir else "<d:resourcetype/>"
            lm = email.utils.formatdate(n.mtime or time.time(), usegmt=True)
            size_xml = ""
            cs_xml = ""
            if not n.is_dir:
                size_xml = f"<d:getcontentlength>{len(n.content)}</d:getcontentlength><oc:size>{len(n.content)}</oc:size>"
                sha256 = hashlib.sha256(n.content).hexdigest()
                cs_xml = f"<oc:checksums><oc:checksum>SHA256:{sha256}</oc:checksum></oc:checksums>"
            parts.append(
                f"<d:response>"
                f"<d:href>{href}</d:href>"
                f"<d:propstat><d:prop>"
                f"{res_type}"
                f"<d:getetag>&quot;{xml_escape(n.etag)}&quot;</d:getetag>"
                f"<d:getlastmodified>{xml_escape(lm)}</d:getlastmodified>"
                f"<oc:id>{xml_escape(n.file_id)}</oc:id>"
                f"{size_xml}{cs_xml}"
                f"</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat>"
                f"</d:response>"
            )
        parts.append("</d:multistatus>")
        return "".join(parts).encode("utf-8")

    def start(self) -> str:
        srv_obj = self
        expected_auth = "Basic " + base64.b64encode(
            f"{self.username}:{self.password}".encode("utf-8")
        ).decode("ascii")

        class DavHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 10

            def _read_body(self) -> bytes:
                raw_len = self.headers.get("Content-Length")
                if not raw_len:
                    return b""
                n = int(raw_len.strip())
                return self.rfile.read(n) if n > 0 else b""

            def _send(
                self,
                status: int,
                body: bytes = b"",
                *,
                content_type: str | None = None,
                headers: dict[str, str] | None = None,
            ) -> None:
                self.send_response(status)
                if content_type:
                    self.send_header("Content-Type", content_type)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _check_auth(self) -> bool:
                if self.headers.get("Authorization") != expected_auth:
                    self._read_body()
                    self._send(401, b"Unauthorized", headers={"WWW-Authenticate": 'Basic realm="dav"'})
                    return False
                return True

            def do_OPTIONS(self) -> None:
                if not self._check_auth():
                    return
                self._read_body()
                srv_obj.request_log.append(("OPTIONS", self.path))
                self._send(
                    200,
                    b"",
                    headers={
                        "DAV": "1, 2",
                        "Tus-Resumable": "1.0.0",
                        "Tus-Extension": "creation,termination",
                        "Tus-Max-Size": "104857600",
                    },
                )

            def do_PROPFIND(self) -> None:
                if not self._check_auth():
                    return
                self._read_body()
                parsed = urlparse(self.path)
                rel = srv_obj._rel_from_url_path(parsed.path)
                srv_obj.request_log.append(("PROPFIND", f"Depth={self.headers.get('Depth', '0')} {rel}"))
                if rel is None:
                    self._send(404)
                    return
                depth = (self.headers.get("Depth") or "0").strip()
                with srv_obj._lock:
                    target = srv_obj.nodes.get(rel)
                    if target is None:
                        self._send(404)
                        return
                    items = [target]
                    if depth == "1" and target.is_dir:
                        for p, node in sorted(srv_obj.nodes.items()):
                            if p != rel and StateDB.parent_of(p) == rel:
                                items.append(node)
                    xml_bytes = srv_obj._render_propfind_xml(items)
                self._send(
                    207,
                    xml_bytes,
                    content_type="application/xml; charset=utf-8",
                    headers={"Tus-Resumable": "1.0.0"},
                )

            def do_GET(self) -> None:
                if not self._check_auth():
                    return
                parsed = urlparse(self.path)
                srv_obj.request_log.append(("GET", parsed.path))
                if parsed.path == "/ocs/v2.php/cloud/capabilities":
                    payload = {
                        "ocs": {
                            "data": {
                                "version": {"string": "5.0.0-test"},
                                "capabilities": {
                                    "core": {"status": {"productname": "ownCloud Test"}},
                                    "files": {
                                        "tus_support": {
                                            "version": "1.0.0",
                                            "extension": "creation,termination",
                                            "max_chunk_size": 1024,
                                        }
                                    },
                                },
                            }
                        }
                    }
                    self._send(
                        200,
                        json.dumps(payload).encode("utf-8"),
                        content_type="application/json",
                    )
                    return
                rel = srv_obj._rel_from_url_path(parsed.path)
                if rel is None:
                    self._send(404)
                    return
                with srv_obj._lock:
                    node = srv_obj.nodes.get(rel)
                    if node is None or node.is_dir:
                        self._send(404)
                        return
                    data = node.content
                    etag = node.etag
                    lm = email.utils.formatdate(node.mtime or time.time(), usegmt=True)
                self._send(
                    200,
                    data,
                    content_type="application/octet-stream",
                    headers={"ETag": f'"{etag}"', "Last-Modified": lm},
                )

            def do_PUT(self) -> None:
                if not self._check_auth():
                    return
                body = self._read_body()
                rel = srv_obj._rel_from_url_path(urlparse(self.path).path)
                srv_obj.request_log.append(("PUT", str(rel)))
                if rel is None or rel == "/":
                    self._send(405)
                    return
                if_match = srv_obj._clean_etag(self.headers.get("If-Match"))
                if_none_match = (self.headers.get("If-None-Match") or "").strip()
                oc_mtime = self.headers.get("X-OC-MTime")
                mtime = float(oc_mtime) if oc_mtime and oc_mtime.isdigit() else time.time()
                with srv_obj._lock:
                    parent = StateDB.parent_of(rel) or "/"
                    if parent not in srv_obj.nodes or not srv_obj.nodes[parent].is_dir:
                        self._send(409)
                        return
                    existing = srv_obj.nodes.get(rel)
                    if if_match and (existing is None or existing.etag != if_match):
                        self._send(412)
                        return
                    if if_none_match == "*" and existing is not None:
                        self._send(412)
                        return
                    fid = existing.file_id if existing else srv_obj._next_id()
                    new_etag = srv_obj._next_etag()
                    srv_obj.nodes[rel] = _ServerNode(
                        rel_path=rel,
                        is_dir=False,
                        etag=new_etag,
                        file_id=fid,
                        content=body,
                        mtime=mtime,
                    )
                    srv_obj._bump_ancestors(rel)
                    status = 204 if existing else 201
                self._send(status, b"", headers={"ETag": f'"{new_etag}"'})

            def do_MKCOL(self) -> None:
                if not self._check_auth():
                    return
                self._read_body()
                rel = srv_obj._rel_from_url_path(urlparse(self.path).path)
                srv_obj.request_log.append(("MKCOL", str(rel)))
                if rel is None or rel == "/":
                    self._send(405)
                    return
                with srv_obj._lock:
                    if rel in srv_obj.nodes:
                        self._send(405)
                        return
                    parent = StateDB.parent_of(rel) or "/"
                    if parent not in srv_obj.nodes or not srv_obj.nodes[parent].is_dir:
                        self._send(409)
                        return
                    new_etag = srv_obj._next_etag()
                    srv_obj.nodes[rel] = _ServerNode(
                        rel_path=rel,
                        is_dir=True,
                        etag=new_etag,
                        file_id=srv_obj._next_id(),
                        mtime=time.time(),
                    )
                    srv_obj._bump_ancestors(rel)
                self._send(201, b"", headers={"ETag": f'"{new_etag}"'})

            def do_DELETE(self) -> None:
                if not self._check_auth():
                    return
                self._read_body()
                parsed_path = urlparse(self.path).path
                srv_obj.request_log.append(("DELETE", parsed_path))
                if parsed_path.startswith("/tus/"):
                    upload_id = parsed_path[len("/tus/") :]
                    with srv_obj._lock:
                        srv_obj._tus_uploads.pop(upload_id, None)
                    self._send(204)
                    return
                rel = srv_obj._rel_from_url_path(parsed_path)
                if rel is None or rel == "/":
                    self._send(404)
                    return
                if_match = srv_obj._clean_etag(self.headers.get("If-Match"))
                with srv_obj._lock:
                    existing = srv_obj.nodes.get(rel)
                    if existing is None:
                        self._send(404)
                        return
                    if if_match and existing.etag != if_match:
                        self._send(412)
                        return
                    for k in [p for p in list(srv_obj.nodes.keys()) if p == rel or p.startswith(rel + "/")]:
                        del srv_obj.nodes[k]
                    srv_obj._bump_ancestors(rel)
                self._send(204)

            def do_MOVE(self) -> None:
                if not self._check_auth():
                    return
                self._read_body()
                src_rel = srv_obj._rel_from_url_path(urlparse(self.path).path)
                dest_hdr = self.headers.get("Destination", "")
                dst_rel = srv_obj._rel_from_url_path(urlparse(dest_hdr).path) if dest_hdr else None
                srv_obj.request_log.append(("MOVE", f"{src_rel}->{dst_rel}"))
                if not src_rel or not dst_rel or src_rel == "/" or dst_rel == "/":
                    self._send(400)
                    return
                overwrite = (self.headers.get("Overwrite") or "T").strip().upper() != "F"
                if_match = srv_obj._clean_etag(self.headers.get("If-Match"))
                with srv_obj._lock:
                    src_node = srv_obj.nodes.get(src_rel)
                    if src_node is None:
                        self._send(404)
                        return
                    if if_match and src_node.etag != if_match:
                        self._send(412)
                        return
                    dst_parent = StateDB.parent_of(dst_rel) or "/"
                    if dst_parent not in srv_obj.nodes or not srv_obj.nodes[dst_parent].is_dir:
                        self._send(409)
                        return
                    dst_existed = dst_rel in srv_obj.nodes
                    if dst_existed and not overwrite:
                        self._send(412)
                        return
                    if dst_existed:
                        for k in [p for p in list(srv_obj.nodes.keys()) if p == dst_rel or p.startswith(dst_rel + "/")]:
                            del srv_obj.nodes[k]
                    for old_p in [p for p in sorted(srv_obj.nodes.keys()) if p == src_rel or p.startswith(src_rel + "/")]:
                        node = srv_obj.nodes.pop(old_p)
                        new_p = dst_rel + old_p[len(src_rel) :]
                        node.rel_path = new_p
                        srv_obj.nodes[new_p] = node
                    srv_obj._bump_ancestors(src_rel)
                    srv_obj._bump_ancestors(dst_rel)
                    moved_etag = srv_obj.nodes[dst_rel].etag
                self._send(204 if dst_existed else 201, b"", headers={"ETag": f'"{moved_etag}"'})

            def do_POST(self) -> None:
                """Handles oCIS TUS 1.0.0 upload creation."""
                if not self._check_auth():
                    return
                self._read_body()
                parent_rel = srv_obj._rel_from_url_path(urlparse(self.path).path)
                srv_obj.request_log.append(("POST", str(parent_rel)))
                if parent_rel is None or self.headers.get("Tus-Resumable") != "1.0.0":
                    self._send(400)
                    return
                total_len = int(self.headers.get("Upload-Length", "0"))
                meta: dict[str, str] = {}
                for item in (self.headers.get("Upload-Metadata") or "").split(","):
                    parts = item.strip().split(" ", 1)
                    if len(parts) == 2:
                        meta[parts[0]] = base64.b64decode(parts[1]).decode("utf-8")
                filename = meta.get("filename", "")
                if not filename:
                    self._send(400)
                    return
                target_rel = f"{parent_rel.rstrip('/')}/{filename}" if parent_rel != "/" else f"/{filename}"
                mtime = float(meta["mtime"]) if meta.get("mtime", "").isdigit() else time.time()
                with srv_obj._lock:
                    if parent_rel not in srv_obj.nodes or not srv_obj.nodes[parent_rel].is_dir:
                        self._send(409)
                        return
                    upload_id = uuid.uuid4().hex
                    srv_obj._tus_uploads[upload_id] = {
                        "target_rel": target_rel,
                        "total_len": total_len,
                        "mtime": mtime,
                        "buf": bytearray(),
                        "if_match": srv_obj._clean_etag(self.headers.get("If-Match")),
                        "if_none_match": (self.headers.get("If-None-Match") or "").strip(),
                    }
                self._send(
                    201,
                    b"",
                    headers={
                        "Tus-Resumable": "1.0.0",
                        "Location": f"/tus/{upload_id}",
                    },
                )

            def do_PATCH(self) -> None:
                """Handles oCIS TUS 1.0.0 chunked PATCH uploads."""
                if not self._check_auth():
                    return
                chunk = self._read_body()
                parsed_path = urlparse(self.path).path
                srv_obj.request_log.append(("PATCH", parsed_path))
                if not parsed_path.startswith("/tus/"):
                    self._send(404)
                    return
                upload_id = parsed_path[len("/tus/") :]
                offset = int(self.headers.get("Upload-Offset", "-1"))
                with srv_obj._lock:
                    job = srv_obj._tus_uploads.get(upload_id)
                    if job is None:
                        self._send(404)
                        return
                    buf: bytearray = job["buf"]  # type: ignore[assignment]
                    if offset != len(buf):
                        self._send(409)
                        return
                    buf.extend(chunk)
                    new_offset = len(buf)
                    resp_headers = {"Tus-Resumable": "1.0.0", "Upload-Offset": str(new_offset)}
                    if new_offset == job["total_len"]:
                        target_rel: str = job["target_rel"]  # type: ignore[assignment]
                        if_match = srv_obj._clean_etag(self.headers.get("If-Match")) or str(job["if_match"])
                        if_none_match = (self.headers.get("If-None-Match") or "").strip() or str(
                            job["if_none_match"]
                        )
                        existing = srv_obj.nodes.get(target_rel)
                        if if_match and (existing is None or existing.etag != if_match):
                            del srv_obj._tus_uploads[upload_id]
                            self._send(412)
                            return
                        if if_none_match == "*" and existing is not None:
                            del srv_obj._tus_uploads[upload_id]
                            self._send(412)
                            return
                        fid = existing.file_id if existing else srv_obj._next_id()
                        new_etag = srv_obj._next_etag()
                        srv_obj.nodes[target_rel] = _ServerNode(
                            rel_path=target_rel,
                            is_dir=False,
                            etag=new_etag,
                            file_id=fid,
                            content=bytes(buf),
                            mtime=float(job["mtime"]),
                        )
                        srv_obj._bump_ancestors(target_rel)
                        del srv_obj._tus_uploads[upload_id]
                        resp_headers["ETag"] = f'"{new_etag}"'
                self._send(204, b"", headers=resp_headers)

            def log_message(self, format: str, *args) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), DavHandler)
        self.port = self._server.server_port
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return f"http://127.0.0.1:{self.port}"

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None


class FullStackWebDAVIntegrationTest(unittest.TestCase):
    """End-to-end integration tests with real SyncEngine, real OwnCloudWebDAVClient, real HTTP, and live Observer."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.server = _EmbeddedWebDAVServer(username="alice", password="integration-secret")
        self.base_url = self.server.start()
        self.config = SyncConfig(
            owncloud_url=self.base_url,
            username="alice",
            password="integration-secret",
            local_dir=self.local_dir,
            state_db_path=self.base / "state" / "state.db",
            local_debounce_sec=0.08,
            request_timeout_sec=10,
        )
        self.state = StateDB(self.config.state_db_path)
        self.client = OwnCloudWebDAVClient(self.config)
        # Ensure local loopback HTTP never routes through ambient corporate/system proxies
        self.client.session.trust_env = False
        self.engine = SyncEngine(self.config, self.state, self.client)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.server.stop()
        self.tmp_dir.cleanup()

    def test_end_to_end_bidirectional_zero_churn_conflicts_renames_and_tus_chunked_upload(self) -> None:
        # 1. Real HTTP endpoint & capability discovery (PROPFIND + OPTIONS + OCS v2)
        caps = self.client.discover_endpoints()
        self.assertTrue(caps.discovery_succeeded)
        self.assertTrue(caps.tus_supported)
        self.assertEqual(caps.server_product, "ownCloud Test")

        # 2. Seed remote tree with multiple branches & special characters
        self.server.seed_file("/BranchA/alpha.txt", b"alpha-v1")
        self.server.seed_file("/BranchB/Sub/beta #1 & 日本語.txt", b"beta-unicode-v1")
        self.server.seed_file("/BranchC/unchanged.txt", b"branch-c-steady")

        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual((self.local_dir / "BranchA" / "alpha.txt").read_bytes(), b"alpha-v1")
        self.assertEqual(
            (self.local_dir / "BranchB" / "Sub" / "beta #1 & 日本語.txt").read_bytes(),
            b"beta-unicode-v1",
        )

        # 3. Idle zero-churn invariant over real HTTP: 1 Depth:0, 0 Depth:1
        d0, d1 = self.client.depth0_requests, self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0, 1)
        self.assertEqual(self.client.depth1_requests - d1, 0)

        # 4. Single deep edit prunes unchanged branches (/BranchB, /BranchC not scanned!)
        self.server.seed_file("/BranchA/alpha.txt", b"alpha-v2")
        d1 = self.client.depth1_requests
        self.assertTrue(self.engine.sync_from_remote())
        # Only "/" and "/BranchA" needed Depth:1 (2 scans total, not /BranchB or /BranchC)
        self.assertEqual(self.client.depth1_requests - d1, 2)
        self.assertEqual((self.local_dir / "BranchA" / "alpha.txt").read_bytes(), b"alpha-v2")

        # 5. Remote rename detected via oc:id over real HTTP -> 0 GETs!
        self.engine._suppressed_paths.clear()
        self.engine._suppressed_subtrees.clear()
        gets_before = self.client.get_requests
        self.server.server_move("/BranchC/unchanged.txt", "/BranchC/renamed_remote.txt")
        self.assertTrue(self.engine.sync_from_remote())
        self.assertEqual(self.client.get_requests, gets_before)
        self.assertEqual(self.engine.stats.files_moved_locally, 1)
        self.assertEqual((self.local_dir / "BranchC" / "renamed_remote.txt").read_bytes(), b"branch-c-steady")
        self.assertFalse((self.local_dir / "BranchC" / "unchanged.txt").exists())

        # 6. Local rename pushes real HTTP WebDAV MOVE -> 0 PUTs, 0 DELETEs, 0 Depth:1 afterwards
        self.engine._suppressed_paths.clear()
        self.engine._suppressed_subtrees.clear()
        puts_before = self.client.put_requests
        dels_before = self.client.delete_requests
        os.rename(
            self.local_dir / "BranchC" / "renamed_remote.txt",
            self.local_dir / "BranchC" / "renamed_local.txt",
        )
        self.engine.sync_local_paths([], moves=[("/BranchC/renamed_remote.txt", "/BranchC/renamed_local.txt")])
        self.assertEqual(self.client.move_requests, 1)
        self.assertEqual(self.client.put_requests, puts_before)
        self.assertEqual(self.client.delete_requests, dels_before)
        self.assertIn("/BranchC/renamed_local.txt", self.server.nodes)
        self.assertNotIn("/BranchC/renamed_remote.txt", self.server.nodes)

        d0, d1 = self.client.depth0_requests, self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0, 1)
        self.assertEqual(self.client.depth1_requests - d1, 0)

        # 7. Real HTTP 412 If-Match conflict resolves via keep_both without data loss
        self.server.seed_file("/BranchA/alpha.txt", b"remote-concurrent-v3")
        local_alpha = self.local_dir / "BranchA" / "alpha.txt"
        local_alpha.write_bytes(b"local-concurrent-edit")
        os.utime(local_alpha, (time.time() + 10.0, time.time() + 10.0))
        self.engine.sync_local_paths(["/BranchA/alpha.txt"])
        self.assertEqual(local_alpha.read_bytes(), b"remote-concurrent-v3")
        conflict_copies = list((self.local_dir / "BranchA").glob("alpha (conflict *).txt"))
        self.assertEqual(len(conflict_copies), 1)
        self.assertEqual(conflict_copies[0].read_bytes(), b"local-concurrent-edit")
        self.assertTrue(any("(conflict " in p for p in self.server.nodes))

        # 8. Large local file (>512B chunk size) uploads end-to-end via real HTTP TUS (POST + PATCHes)
        large_payload = os.urandom(1600)  # 4 chunks: 512 + 512 + 512 + 64
        large_local = self.local_dir / "BranchA" / "large_tus.bin"
        large_local.write_bytes(large_payload)
        with patch.object(SyncConfig, "upload_chunk_size_bytes", new_callable=PropertyMock, return_value=512):
            self.engine.sync_local_paths(["/BranchA/large_tus.bin"])
        self.assertEqual(self.client.chunked_uploads, 1)
        self.assertEqual(self.server.nodes["/BranchA/large_tus.bin"].content, large_payload)
        patch_calls = [entry for entry in self.server.request_log if entry[0] == "PATCH"]
        self.assertEqual(len(patch_calls), 4)

        # After a reconciling sync for the 412 conflict branch, idle check returns to 0 Depth:1
        self.engine.sync_from_remote()
        d0, d1 = self.client.depth0_requests, self.client.depth1_requests
        self.assertFalse(self.engine.sync_from_remote())
        self.assertEqual(self.client.depth0_requests - d0, 1)
        self.assertEqual(self.client.depth1_requests - d1, 0)

    def test_live_watchdog_observer_create_modify_move_ignore_and_delete_over_real_http(self) -> None:
        self.client.discover_endpoints()
        self.engine.sync_from_remote()

        watcher = LocalSyncWatcher(self.engine, debounce_sec=0.08)
        watcher.start()
        try:
            self.assertTrue(watcher.is_alive)
            time.sleep(0.1)

            def wait_until(predicate, desc: str, timeout: float = 5.0) -> None:
                deadline = time.monotonic() + timeout
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    time.sleep(0.03)
                self.fail(f"Timed out waiting for: {desc}")

            # 1. Create a real file on disk -> live Observer -> HTTP PUT
            live_dir = self.local_dir / "LiveDocs"
            live_dir.mkdir()
            f1 = live_dir / "note.txt"
            f1.write_bytes(b"live-create-v1")
            wait_until(
                lambda: "/LiveDocs/note.txt" in self.server.nodes
                and self.server.nodes["/LiveDocs/note.txt"].content == b"live-create-v1",
                "live create upload",
            )

            # 2. Modify the file on disk -> live Observer -> HTTP PUT v2
            f1.write_bytes(b"live-modified-v2-longer")
            wait_until(
                lambda: self.server.nodes.get("/LiveDocs/note.txt") is not None
                and self.server.nodes["/LiveDocs/note.txt"].content == b"live-modified-v2-longer",
                "live modify upload",
            )

            # 3. Rename the file on disk -> live Observer -> HTTP WebDAV MOVE
            f2 = live_dir / "note_renamed.txt"
            moves_before = self.client.move_requests
            os.rename(f1, f2)
            wait_until(
                lambda: "/LiveDocs/note_renamed.txt" in self.server.nodes
                and "/LiveDocs/note.txt" not in self.server.nodes,
                "live rename move",
            )
            self.assertGreaterEqual(self.client.move_requests - moves_before, 1)
            self.assertEqual(self.server.nodes["/LiveDocs/note_renamed.txt"].content, b"live-modified-v2-longer")

            # 4. Ignored Synology @eaDir file must NEVER reach server
            ea_dir = self.local_dir / "@eaDir"
            ea_dir.mkdir(exist_ok=True)
            (ea_dir / "SYNOPHOTO_THUMB_M.jpg").write_bytes(b"ignore-me")
            time.sleep(0.25)
            self.assertFalse(any("@eaDir" in p for p in self.server.nodes))
            emitters = getattr(watcher._observer, "_emitters", None) or ()
            for emitter in list(emitters):
                inotify_obj = getattr(emitter, "_inotify", None)
                active_by_path = getattr(inotify_obj, "_active_callbacks_by_path", None)
                if isinstance(active_by_path, dict):
                    self.assertFalse(
                        any(b"@eaDir" in p for p in active_by_path),
                        f"@eaDir was unexpectedly watched: {list(active_by_path)}",
                    )

            # 5. Delete file on disk -> live Observer -> HTTP DELETE
            f2.unlink()
            wait_until(
                lambda: "/LiveDocs/note_renamed.txt" not in self.server.nodes
                and self.state.get("/LiveDocs/note_renamed.txt") is None
                and self.state.get("/") is not None
                and self.state.get("/").remote_etag == self.server.nodes["/"].etag
                and not watcher.has_pending_events(),
                "live delete push",
            )
            with self.engine._sync_lock:
                pass

            # 6. Zero-churn check after live watcher operations
            d0, d1 = self.client.depth0_requests, self.client.depth1_requests
            self.assertFalse(self.engine.sync_from_remote())
            self.assertEqual(self.client.depth0_requests - d0, 1)
            self.assertEqual(self.client.depth1_requests - d1, 0)
        finally:
            watcher.stop()
        self.assertFalse(watcher.is_alive)


if __name__ == "__main__":
    unittest.main()
