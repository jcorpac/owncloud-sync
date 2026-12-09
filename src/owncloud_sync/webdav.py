from __future__ import annotations

import email.utils
import logging
import os
import re
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

import requests
from requests.auth import HTTPBasicAuth

from .config import SyncConfig

logger = logging.getLogger(__name__)

PROPFIND_BODY = """<?xml version="1.0" encoding="utf-8" ?>
<d:propfind xmlns:d="DAV:" xmlns:oc="http://owncloud.org/ns">
  <d:prop>
    <d:getetag/>
    <d:getlastmodified/>
    <d:getcontentlength/>
    <d:resourcetype/>
    <oc:id/>
    <oc:size/>
    <oc:checksums/>
  </d:prop>
</d:propfind>
"""

NS = {
    "d": "DAV:",
    "oc": "http://owncloud.org/ns",
}


@dataclass
class RemoteItem:
    rel_path: str
    is_dir: bool
    etag: str
    file_id: str | None = None
    size: int = 0
    mtime: float = 0.0
    checksum: str | None = None


@dataclass
class ServerCapabilities:
    server_product: str = "ownCloud"
    version_string: str = ""
    websocket_push_url: str | None = None
    sse_push_url: str | None = None


class OwnCloudWebDAVClient:
    """WebDAV + OCS client optimized for Root ETag checks and minimal tree traversal."""

    def __init__(self, config: SyncConfig) -> None:
        self.config = config
        self.session = requests.Session()
        self.session.auth = HTTPBasicAuth(config.username, config.password)
        self.session.verify = config.verify_tls
        self.session.headers.update(
            {
                "User-Agent": "owncloud-smart-sync/1.0 (Synology-NAS; Zero-Churn-ETag-Engine)",
            }
        )
        self._base_dav_url: str = config.webdav_root_url()
        self._base_dav_path: str = urlparse(self._base_dav_url).path.rstrip("/")

        # Telemetry counters to verify zero-churn behavior
        self.depth0_requests: int = 0
        self.depth1_requests: int = 0
        self.put_requests: int = 0
        self.get_requests: int = 0
        self.delete_requests: int = 0
        self.mkcol_requests: int = 0

    def close(self) -> None:
        """Closes the underlying HTTP session and releases pooled connections."""
        self.session.close()

    def _url_for(self, rel_path: str) -> str:
        norm = SyncConfig.normalize_rel_path(rel_path)
        if norm == "/":
            return self._base_dav_url + "/"
        encoded = "/".join(quote(part, safe="") for part in norm.lstrip("/").split("/"))
        return f"{self._base_dav_url}/{encoded}"

    def discover_endpoints(self) -> ServerCapabilities:
        """Auto-detects WebDAV root path (dav/files/<user> vs webdav) and server push capabilities."""
        caps = ServerCapabilities()
        base_server = self.config.server_base_url()

        # 1. Verify WebDAV root or fallback to oCIS LibreGraph / legacy /remote.php/webdav
        try:
            resp = self.session.request(
                "PROPFIND",
                self._url_for("/"),
                headers={"Depth": "0", "Content-Type": "application/xml; charset=utf-8"},
                data=PROPFIND_BODY,
                timeout=self.config.request_timeout_sec,
            )
            if resp.status_code == 404:
                if not self._try_discover_ocis_space_url(base_server):
                    if not self.config._is_direct_dav_url(self.config.owncloud_url):
                        fallback = f"{base_server}/remote.php/webdav"
                        sub = self.config.normalize_rel_path(self.config.remote_subpath)
                        if sub != "/":
                            encoded_sub = "/".join(quote(part, safe="") for part in sub.lstrip("/").split("/"))
                            fallback = f"{fallback}/{encoded_sub}"
                        test_resp = self.session.request(
                            "PROPFIND",
                            fallback + "/",
                            headers={"Depth": "0", "Content-Type": "application/xml; charset=utf-8"},
                            data=PROPFIND_BODY,
                            timeout=self.config.request_timeout_sec,
                        )
                        if test_resp.status_code in (200, 207):
                            logger.info("Using legacy ownCloud WebDAV root: %s", fallback)
                            self._base_dav_url = fallback
                            self._base_dav_path = urlparse(self._base_dav_url).path.rstrip("/")
        except requests.RequestException as exc:
            logger.warning("Initial WebDAV endpoint probe warning: %s", exc)

        # 2. Probe OCS capabilities for server-push endpoints (notify_push WebSocket / oCIS SSE)
        if self.config.push_endpoint_override:
            override = self.config.push_endpoint_override
            if override.startswith(("ws://", "wss://")):
                caps.websocket_push_url = override
            else:
                caps.sse_push_url = override
            return caps

        for ocs_ver in ("v2.php", "v1.php"):
            ocs_url = f"{base_server}/ocs/{ocs_ver}/cloud/capabilities?format=json"
            try:
                resp = self.session.get(
                    ocs_url,
                    headers={"OCS-APIRequest": "true", "Accept": "application/json"},
                    timeout=15,
                )
                if resp.status_code != 200:
                    continue
                payload = resp.json()
                ocs_data = payload.get("ocs", {}).get("data", {})
                version_info = ocs_data.get("version", {})
                caps.version_string = str(version_info.get("string", ""))
                capability_map = ocs_data.get("capabilities", {})

                core_info = capability_map.get("core", {})
                if isinstance(core_info, dict) and core_info.get("status", {}).get("productname"):
                    caps.server_product = str(core_info["status"]["productname"])

                notify_push = capability_map.get("notify_push", {})
                if isinstance(notify_push, dict):
                    endpoints = notify_push.get("endpoints", {})
                    ws_url = endpoints.get("websocket")
                    if ws_url:
                        caps.websocket_push_url = str(ws_url)
                        logger.info("Discovered server push WebSocket endpoint: %s", ws_url)
                break
            except Exception as exc:
                logger.debug("Capabilities probe on %s skipped: %s", ocs_url, exc)

        return caps

    def _try_discover_ocis_space_url(self, base_server: str) -> bool:
        """
        Queries oCIS LibreGraph (/graph/v1.0/me/drives) to discover or recover the Space WebDAV URL.
        Specifically handles the common Docker Compose .env pitfall where an unescaped '$' in an oCIS
        Space ID ('<provider-uuid>$<space-uuid>') gets stripped by env variable expansion.
        """
        drives_url = f"{base_server}/graph/v1.0/me/drives"
        try:
            resp = self.session.get(
                drives_url,
                headers={"Accept": "application/json"},
                timeout=15,
            )
            if resp.status_code != 200:
                return False
            data = resp.json()
            drives = data.get("value", [])
            if not isinstance(drives, list) or not drives:
                return False

            current_decoded_path = unquote(self._base_dav_path).rstrip("/")
            chosen_webdav_url: str | None = None

            if "/dav/spaces/" in current_decoded_path:
                partial_space_id = current_decoded_path.split("/dav/spaces/", 1)[1].split("/", 1)[0]
                for drv in drives:
                    webdav_url = drv.get("root", {}).get("webDavUrl", "")
                    if not webdav_url:
                        continue
                    drv_path = unquote(urlparse(webdav_url).path).rstrip("/")
                    if "/dav/spaces/" not in drv_path:
                        continue
                    full_space_id = drv_path.split("/dav/spaces/", 1)[1].split("/", 1)[0]
                    # Check if Docker/shell env expansion stripped '$<var>' from full_space_id
                    env_stripped_id = re.sub(r"\$[A-Za-z_][A-Za-z0-9_]*", "", full_space_id)
                    if full_space_id == partial_space_id or env_stripped_id == partial_space_id:
                        chosen_webdav_url = webdav_url.rstrip("/")
                        logger.warning(
                            "Recovered full oCIS Space WebDAV URL (Docker .env '$' expansion had stripped part of Space ID): %s",
                            chosen_webdav_url,
                        )
                        break
                    # Also match if provider UUID prefix and trailing UUID groups match
                    if "$" in full_space_id:
                        prov_prefix = full_space_id.split("$", 1)[0]
                        tail_groups = "-".join(full_space_id.split("-")[5:])
                        if (
                            partial_space_id.startswith(prov_prefix)
                            and tail_groups
                            and partial_space_id.endswith(tail_groups)
                        ):
                            chosen_webdav_url = webdav_url.rstrip("/")
                            logger.warning(
                                "Recovered full oCIS Space WebDAV URL via prefix/suffix match: %s",
                                chosen_webdav_url,
                            )
                            break

            if chosen_webdav_url is None and not self.config._is_direct_dav_url(self.config.owncloud_url):
                for drv in drives:
                    if drv.get("driveType") == "personal":
                        webdav_url = drv.get("root", {}).get("webDavUrl", "")
                        if webdav_url:
                            chosen_webdav_url = webdav_url.rstrip("/")
                            break

            if not chosen_webdav_url:
                return False

            sub = self.config.normalize_rel_path(self.config.remote_subpath)
            if sub != "/":
                encoded_sub = "/".join(quote(part, safe="") for part in sub.lstrip("/").split("/"))
                chosen_webdav_url = f"{chosen_webdav_url}/{encoded_sub}"

            self._base_dav_url = chosen_webdav_url
            self._base_dav_path = urlparse(self._base_dav_url).path.rstrip("/")
            logger.info("Using oCIS Space WebDAV root: %s", self._base_dav_url)
            return True
        except Exception as exc:
            logger.debug("oCIS LibreGraph drive discovery skipped: %s", exc)
            return False

    def propfind_depth0(self, rel_path: str = "/") -> RemoteItem | None:
        """Performs a single Depth:0 PROPFIND request to read the ETag of one folder/file."""
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.depth0_requests += 1
        resp = self.session.request(
            "PROPFIND",
            self._url_for(norm),
            headers={"Depth": "0", "Content-Type": "application/xml; charset=utf-8"},
            data=PROPFIND_BODY,
            timeout=self.config.request_timeout_sec,
        )
        if resp.status_code == 404:
            return None
        resp.raise_for_status()
        items = self._parse_propfind_xml(resp.text, requested_rel_path=norm)
        return items[0] if items else None

    def propfind_depth1(self, rel_path: str = "/") -> tuple[RemoteItem, list[RemoteItem]]:
        """Performs a Depth:1 PROPFIND request on a single dirty directory."""
        norm = SyncConfig.normalize_rel_path(rel_path)
        self.depth1_requests += 1
        resp = self.session.request(
            "PROPFIND",
            self._url_for(norm),
            headers={"Depth": "1", "Content-Type": "application/xml; charset=utf-8"},
            data=PROPFIND_BODY,
            timeout=self.config.request_timeout_sec,
        )
        resp.raise_for_status()
        items = self._parse_propfind_xml(resp.text, requested_rel_path=norm)
        target: RemoteItem | None = None
        children: list[RemoteItem] = []
        for item in items:
            if item.rel_path == norm:
                target = item
            else:
                children.append(item)
        if target is None:
            target = RemoteItem(rel_path=norm, is_dir=True, etag="")
        return target, children

    def download_file(self, rel_path: str, local_target: Path, expected_mtime: float = 0.0) -> tuple[str, float, int]:
        """Atomically downloads a remote file via a temporary file and preserves mtime."""
        self.get_requests += 1
        local_target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = local_target.with_name(f".{local_target.name}.ocsync.tmp.{os.getpid()}")
        try:
            with self.session.get(
                self._url_for(rel_path),
                stream=True,
                timeout=self.config.request_timeout_sec,
            ) as resp:
                resp.raise_for_status()
                etag = self._clean_etag(resp.headers.get("ETag", ""))
                with open(tmp_path, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=1024 * 256):
                        if chunk:
                            f.write(chunk)

            if expected_mtime > 0:
                os.utime(tmp_path, (expected_mtime, expected_mtime))

            os.replace(tmp_path, local_target)
            stat = local_target.stat()
            return etag, stat.st_mtime, stat.st_size
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass

    def upload_file(self, rel_path: str, local_source: Path) -> str:
        """Uploads a local file to ownCloud with X-OC-MTime and returns its new remote ETag."""
        self.put_requests += 1
        stat = local_source.stat()
        mtime_int = int(stat.st_mtime)
        headers = {
            "X-OC-MTime": str(mtime_int),
            "Content-Type": "application/octet-stream",
        }
        with open(local_source, "rb") as f:
            resp = self.session.put(
                self._url_for(rel_path),
                data=f,
                headers=headers,
                timeout=self.config.request_timeout_sec,
            )
        resp.raise_for_status()
        etag = self._clean_etag(resp.headers.get("ETag", "") or resp.headers.get("OC-ETag", ""))
        if not etag:
            item = self.propfind_depth0(rel_path)
            etag = item.etag if item else str(int(time.time()))
        return etag

    def mkcol(self, rel_path: str) -> str:
        """Creates a remote directory (MKCOL) and returns its ETag."""
        self.mkcol_requests += 1
        resp = self.session.request(
            "MKCOL",
            self._url_for(rel_path),
            timeout=self.config.request_timeout_sec,
        )
        # 405 Method Not Allowed in WebDAV MKCOL means the collection already exists
        if resp.status_code not in (200, 201, 204, 405):
            resp.raise_for_status()
        item = self.propfind_depth0(rel_path)
        return item.etag if item else ""

    def delete(self, rel_path: str) -> None:
        """Deletes a remote file or directory."""
        self.delete_requests += 1
        resp = self.session.delete(
            self._url_for(rel_path),
            timeout=self.config.request_timeout_sec,
        )
        if resp.status_code not in (200, 204, 404):
            resp.raise_for_status()

    def _parse_propfind_xml(self, xml_text: str, requested_rel_path: str) -> list[RemoteItem]:
        root = ET.fromstring(xml_text)
        results: list[RemoteItem] = []

        for response_el in root.findall("d:response", NS):
            href_el = response_el.find("d:href", NS)
            if href_el is None or not href_el.text:
                continue

            rel_path = self._href_to_rel_path(href_el.text, requested_rel_path)
            if rel_path is None:
                continue

            prop_el = None
            for propstat in response_el.findall("d:propstat", NS):
                status_el = propstat.find("d:status", NS)
                if status_el is not None and status_el.text and " 200 " in status_el.text:
                    prop_el = propstat.find("d:prop", NS)
                    break
            if prop_el is None:
                propstat = response_el.find("d:propstat", NS)
                if propstat is not None:
                    prop_el = propstat.find("d:prop", NS)
            if prop_el is None:
                continue

            resourcetype_el = prop_el.find("d:resourcetype", NS)
            is_dir = (
                resourcetype_el is not None
                and resourcetype_el.find("d:collection", NS) is not None
            )

            etag_el = prop_el.find("d:getetag", NS)
            etag = self._clean_etag(etag_el.text if etag_el is not None and etag_el.text else "")

            id_el = prop_el.find("oc:id", NS)
            file_id = id_el.text.strip() if id_el is not None and id_el.text else None

            size = 0
            size_el = prop_el.find("oc:size", NS)
            if size_el is None or not size_el.text:
                size_el = prop_el.find("d:getcontentlength", NS)
            if size_el is not None and size_el.text:
                try:
                    size = int(size_el.text.strip())
                except ValueError:
                    size = 0

            mtime = 0.0
            lastmod_el = prop_el.find("d:getlastmodified", NS)
            if lastmod_el is not None and lastmod_el.text:
                try:
                    dt = email.utils.parsedate_to_datetime(lastmod_el.text.strip())
                    mtime = dt.timestamp()
                except Exception:
                    mtime = 0.0

            checksum: str | None = None
            checksums_el = prop_el.find("oc:checksums", NS)
            if checksums_el is not None:
                cs_parts: list[str] = []
                for cs_el in checksums_el.findall("oc:checksum", NS):
                    if cs_el.text and cs_el.text.strip():
                        cs_parts.append(cs_el.text.strip())
                if not cs_parts and checksums_el.text and checksums_el.text.strip():
                    cs_parts.append(checksums_el.text.strip())
                if cs_parts:
                    checksum = " ".join(cs_parts)

            results.append(
                RemoteItem(
                    rel_path=rel_path,
                    is_dir=is_dir,
                    etag=etag,
                    file_id=file_id,
                    size=size,
                    mtime=mtime,
                    checksum=checksum,
                )
            )
        return results

    def _href_to_rel_path(self, raw_href: str, requested_rel_path: str) -> str | None:
        parsed_path = unquote(urlparse(raw_href).path).rstrip("/")
        base_decoded = unquote(self._base_dav_path).rstrip("/")

        for candidate_path, candidate_base in (
            (parsed_path, base_decoded),
            (parsed_path.removeprefix("/remote.php"), base_decoded.removeprefix("/remote.php")),
        ):
            if candidate_path == candidate_base:
                return "/"
            if candidate_path.startswith(candidate_base + "/"):
                sub = candidate_path[len(candidate_base) :]
                return SyncConfig.normalize_rel_path(sub)

        # Fallback if server uses relative hrefs
        if raw_href.strip("/") == "":
            return requested_rel_path
        return None

    @staticmethod
    def _clean_etag(raw: str) -> str:
        return raw.strip().strip('"').strip("'")
