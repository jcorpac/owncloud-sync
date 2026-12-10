from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.state import StateDB
from owncloud_sync.webdav import OwnCloudWebDAVClient, RemoteItem


@dataclass
class FakeNode:
    rel_path: str
    is_dir: bool
    etag: str
    file_id: str = ""
    content: bytes = b""
    mtime: float = 1700000000.0
    children: dict[str, FakeNode] = field(default_factory=dict)


class FakeOwnCloudWebDAVClient(OwnCloudWebDAVClient):
    """
    In-memory simulation of an ownCloud WebDAV server with upward ETag propagation.
    Every mutation on a file or directory updates its ETag and bubbles a new ETag
    up through every ancestor directory to '/'.
    """

    def __init__(self, config: SyncConfig) -> None:
        super().__init__(config)
        self._etag_counter = 100
        self._file_id_counter = 1000
        self.nodes: dict[str, FakeNode] = {
            "/": FakeNode(rel_path="/", is_dir=True, etag="etag-100", file_id="fid-root")
        }

    def _next_etag(self) -> str:
        self._etag_counter += 1
        return f"etag-{self._etag_counter}"

    def _next_file_id(self) -> str:
        self._file_id_counter += 1
        return f"fid-{self._file_id_counter}"

    def _bubble_etag(self, rel_path: str) -> str:
        norm = SyncConfig.normalize_rel_path(rel_path)
        new_tag = self._next_etag()
        curr: str | None = norm
        while curr is not None:
            node = self.nodes.get(curr)
            if node is not None:
                node.etag = self._next_etag() if curr != norm else new_tag
            curr = StateDB.parent_of(curr)
        return new_tag

    def server_mkdir(self, rel_path: str) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        if norm == "/":
            return
        parts = norm.lstrip("/").split("/")
        curr = ""
        for part in parts:
            parent = curr or "/"
            curr = f"{curr}/{part}"
            if curr not in self.nodes:
                node = FakeNode(
                    rel_path=curr,
                    is_dir=True,
                    etag=self._next_etag(),
                    file_id=self._next_file_id(),
                )
                self.nodes[curr] = node
                self.nodes[parent].children[curr] = node
                self._bubble_etag(curr)

    def server_put_file(self, rel_path: str, content: bytes, mtime: float = 1700000100.0) -> str:
        norm = SyncConfig.normalize_rel_path(rel_path)
        parent = StateDB.parent_of(norm) or "/"
        self.server_mkdir(parent)
        node = self.nodes.get(norm)
        if node is None:
            node = FakeNode(
                rel_path=norm,
                is_dir=False,
                etag="initial",
                file_id=self._next_file_id(),
                content=content,
                mtime=mtime,
            )
            self.nodes[norm] = node
            self.nodes[parent].children[norm] = node
        else:
            node.content = content
            node.mtime = mtime
        return self._bubble_etag(norm)

    def server_move(self, src_rel: str, dst_rel: str) -> str:
        """Simulates a remote server-side rename/move preserving oc:id and node ETag while bubbling parent ETags."""
        src_norm = SyncConfig.normalize_rel_path(src_rel)
        dst_norm = SyncConfig.normalize_rel_path(dst_rel)
        if src_norm == "/" or dst_norm == "/" or src_norm not in self.nodes:
            raise KeyError(f"Missing source node: {src_norm}")
        src_parent = StateDB.parent_of(src_norm) or "/"
        dst_parent = StateDB.parent_of(dst_norm) or "/"
        self.server_mkdir(dst_parent)

        subtree_keys = sorted(
            [k for k in self.nodes if k == src_norm or k.startswith(src_norm + "/")],
            key=lambda p: (p.count("/"), p),
        )
        moved_nodes: list[tuple[str, FakeNode]] = []
        for old_k in subtree_keys:
            node = self.nodes.pop(old_k)
            new_k = dst_norm + old_k[len(src_norm) :]
            node.rel_path = new_k
            moved_nodes.append((new_k, node))

        if src_parent in self.nodes:
            self.nodes[src_parent].children.pop(src_norm, None)

        for new_k, node in moved_nodes:
            node.children = {
                dst_norm + child_k[len(src_norm) :]: child_node
                for child_k, child_node in node.children.items()
            }
            self.nodes[new_k] = node

        moved_root = self.nodes[dst_norm]
        self.nodes[dst_parent].children[dst_norm] = moved_root
        self._bubble_etag(src_parent)
        self._bubble_etag(dst_parent)
        return moved_root.etag

    def server_delete(self, rel_path: str) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        if norm == "/" or norm not in self.nodes:
            return
        parent = StateDB.parent_of(norm) or "/"
        if parent in self.nodes:
            self.nodes[parent].children.pop(norm, None)
        for key in [k for k in self.nodes if k == norm or k.startswith(norm + "/")]:
            self.nodes.pop(key, None)
        self._bubble_etag(parent)

    # --- WebDAV interface overrides ---

    def propfind_depth0(self, rel_path: str = "/") -> RemoteItem | None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.depth0_requests += 1
        node = self.nodes.get(norm)
        if node is None:
            return None
        return RemoteItem(
            rel_path=node.rel_path,
            is_dir=node.is_dir,
            etag=node.etag,
            size=len(node.content),
            mtime=node.mtime,
            file_id=node.file_id or None,
            checksum=None if node.is_dir else f"SHA1:{hashlib.sha1(node.content).hexdigest()}",
            size_known=not node.is_dir,
        )

    def propfind_depth1(self, rel_path: str = "/") -> tuple[RemoteItem, list[RemoteItem]]:
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.depth1_requests += 1
        node = self.nodes[norm]
        target = RemoteItem(
            rel_path=node.rel_path,
            is_dir=node.is_dir,
            etag=node.etag,
            size=len(node.content),
            mtime=node.mtime,
            file_id=node.file_id or None,
            checksum=None if node.is_dir else f"SHA1:{hashlib.sha1(node.content).hexdigest()}",
            size_known=not node.is_dir,
        )
        children = [
            RemoteItem(
                rel_path=c.rel_path,
                is_dir=c.is_dir,
                etag=c.etag,
                size=len(c.content),
                mtime=c.mtime,
                file_id=c.file_id or None,
                checksum=None if c.is_dir else f"SHA1:{hashlib.sha1(c.content).hexdigest()}",
                size_known=not c.is_dir,
            )
            for c in node.children.values()
        ]
        return target, children

    @staticmethod
    def _raise_412(rel_path: str) -> None:
        resp = requests.Response()
        resp.status_code = 412
        resp.reason = "Precondition Failed"
        resp.url = f"https://owncloud.example.com/dav{rel_path}"
        raise requests.HTTPError("412 Client Error: Precondition Failed", response=resp)

    def download_file(
        self,
        rel_path: str,
        local_target: Path,
        expected_mtime: float = 0.0,
        *,
        expected_size: int | None = None,
        expected_checksum: str | None = None,
        expected_etag: str | None = None,
    ) -> tuple[str, float, int]:
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.get_requests += 1
        node = self.nodes[norm]
        local_target.parent.mkdir(parents=True, exist_ok=True)
        local_target.write_bytes(node.content)
        if expected_mtime > 0:
            os.utime(local_target, (expected_mtime, expected_mtime))
        stat = local_target.stat()
        return node.etag, stat.st_mtime, stat.st_size

    def upload_file(
        self,
        rel_path: str,
        local_source: Path,
        *,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.put_requests += 1
        existing = self.nodes.get(norm)
        if if_match:
            expected = self._clean_etag(if_match)
            if existing is None or (expected != "*" and existing.etag != expected):
                self._raise_412(norm)
        elif if_none_match:
            if if_none_match == "*" and existing is not None:
                self._raise_412(norm)
            elif existing is not None and existing.etag == self._clean_etag(if_none_match):
                self._raise_412(norm)
        stat = local_source.stat()
        return self.server_put_file(norm, local_source.read_bytes(), mtime=stat.st_mtime)

    def mkcol(self, rel_path: str) -> str:
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.mkcol_requests += 1
        self.server_mkdir(norm)
        return self.nodes[norm].etag

    def delete(self, rel_path: str, *, if_match: str | None = None) -> None:
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.delete_requests += 1
        existing = self.nodes.get(norm)
        if if_match and existing is not None:
            expected = self._clean_etag(if_match)
            if expected != "*" and existing.etag != expected:
                self._raise_412(norm)
        self.server_delete(norm)

    def move(
        self,
        src_rel: str,
        dst_rel: str,
        *,
        overwrite: bool = False,
        if_match: str | None = None,
    ) -> str:
        src_norm = SyncConfig.normalize_rel_path(src_rel)
        dst_norm = SyncConfig.normalize_rel_path(dst_rel)
        self.move_requests += 1
        src_node = self.nodes.get(src_norm)
        if src_node is None:
            resp = requests.Response()
            resp.status_code = 404
            resp.reason = "Not Found"
            raise requests.HTTPError("404 Client Error: Not Found", response=resp)
        if if_match:
            expected = self._clean_etag(if_match)
            if expected != "*" and src_node.etag != expected:
                self._raise_412(src_norm)
        dst_parent = StateDB.parent_of(dst_norm) or "/"
        if dst_parent not in self.nodes or not self.nodes[dst_parent].is_dir:
            resp = requests.Response()
            resp.status_code = 409
            resp.reason = "Conflict"
            raise requests.HTTPError("409 Client Error: Conflict", response=resp)
        if dst_norm in self.nodes and not overwrite:
            self._raise_412(dst_norm)
        if dst_norm in self.nodes:
            self.server_delete(dst_norm)
        return self.server_move(src_norm, dst_norm)
