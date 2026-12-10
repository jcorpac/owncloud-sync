from __future__ import annotations

import base64
import email.utils
import hashlib
import logging
import os
import re
import time
import uuid
import xml.etree.ElementTree as ET
import zlib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlparse

import requests
from requests.auth import HTTPBasicAuth

from .config import SyncConfig

logger = logging.getLogger(__name__)


class WebDAVProtocolError(requests.RequestException):
    """Raised when the WebDAV server returns malformed, inconsistent, or unsafe protocol responses."""


def parse_remote_checksums(checksum_str: str | None) -> dict[str, str]:
    """Parses ownCloud/oCIS '<oc:checksum>SHA1:hex MD5:hex ADLER32:hex</oc:checksum>' into {algo: hex}."""
    if not checksum_str:
        return {}
    parsed: dict[str, str] = {}
    for token in checksum_str.strip().split():
        if ":" not in token:
            continue
        algo, digest = token.split(":", 1)
        algo_clean = algo.strip().lower()
        digest_clean = digest.strip().lower()
        if algo_clean and digest_clean:
            parsed[algo_clean] = digest_clean
    return parsed


def verify_file_checksum(local_file: Path, remote_checksum_str: str | None) -> bool | None:
    """
    Compares a local file against ownCloud/oCIS remote checksums (SHA256, SHA1, MD5, ADLER32).
    Returns True if identical, False if content differs, or None if no supported checksum is available.
    """
    checksums = parse_remote_checksums(remote_checksum_str)
    if not checksums:
        return None

    for algo in ("sha256", "sha1", "md5"):
        if algo in checksums:
            expected = checksums[algo]
            hasher = hashlib.new(algo)
            try:
                with open(local_file, "rb") as f:
                    while chunk := f.read(1024 * 256):
                        hasher.update(chunk)
            except OSError:
                return None
            return hasher.hexdigest().lower() == expected

    if "adler32" in checksums:
        expected = checksums["adler32"].lstrip("0") or "0"
        adler = 1
        try:
            with open(local_file, "rb") as f:
                while chunk := f.read(1024 * 256):
                    adler = zlib.adler32(chunk, adler)
        except OSError:
            return None
        actual = f"{adler & 0xFFFFFFFF:08x}".lstrip("0") or "0"
        return actual.lower() == expected

    return None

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
    size_known: bool = False


@dataclass
class ServerCapabilities:
    server_product: str = "ownCloud"
    version_string: str = ""
    websocket_push_url: str | None = None
    sse_push_url: str | None = None
    tus_supported: bool = False
    tus_extensions: tuple[str, ...] = ()
    tus_max_size: int | None = None
    tus_max_chunk_size: int | None = None
    dav_chunking_v2: bool = False
    dav_uploads_url: str | None = None
    discovery_succeeded: bool = True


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
        self._capabilities: ServerCapabilities = ServerCapabilities()

        # Telemetry counters to verify zero-churn behavior
        self.depth0_requests: int = 0
        self.depth1_requests: int = 0
        self.put_requests: int = 0
        self.get_requests: int = 0
        self.delete_requests: int = 0
        self.mkcol_requests: int = 0
        self.move_requests: int = 0
        self.chunked_uploads: int = 0

    def close(self) -> None:
        """Closes the underlying HTTP session and releases pooled connections."""
        self.session.close()

    def _url_for(self, rel_path: str) -> str:
        norm = SyncConfig.normalize_rel_path(rel_path)
        if norm == "/":
            return self._base_dav_url + "/"
        encoded = "/".join(quote(part, safe="") for part in norm.lstrip("/").split("/"))
        return f"{self._base_dav_url}/{encoded}"

    @staticmethod
    def _header_str(headers: object, key: str) -> str:
        if not hasattr(headers, "get"):
            return ""
        val = headers.get(key)
        return val.strip() if isinstance(val, str) else ""

    @staticmethod
    def _sanitize_url_for_log(url: str) -> str:
        """Strips embedded userinfo and query parameters from a URL before logging."""
        try:
            parsed = urlparse(url)
            if not parsed.scheme or not parsed.hostname:
                return "<url>"
            host = parsed.hostname
            if ":" in host:
                host = f"[{host}]"
            port = parsed.port
            if port is not None:
                return f"{parsed.scheme}://{host}:{port}{parsed.path}"
            return f"{parsed.scheme}://{host}{parsed.path}"
        except Exception:
            return "<url>"

    @staticmethod
    def _origin_key(parsed_url) -> tuple[str, str, int | None]:
        """Returns normalized (scheme, hostname, effective_port) for same-origin checks."""
        scheme = (parsed_url.scheme or "").lower()
        hostname = (parsed_url.hostname or "").lower()
        port = parsed_url.port
        if port is None:
            if scheme == "https":
                port = 443
            elif scheme == "http":
                port = 80
        return (scheme, hostname, port)

    @staticmethod
    def _is_truthy_capability(val: object) -> bool:
        """Interprets OCS capability flags while rejecting string '0'/'false' and non-positive numbers."""
        if isinstance(val, bool):
            return val
        if isinstance(val, (int, float)):
            return val > 0
        if isinstance(val, str):
            norm = val.strip().lower()
            if norm in {"", "0", "false", "no", "off", "none", "null"}:
                return False
            try:
                return float(norm) > 0
            except ValueError:
                return True
        return False

    @classmethod
    def _parse_tus_headers(cls, headers: object, caps: ServerCapabilities) -> None:
        tus_ver = cls._header_str(headers, "Tus-Resumable")
        if tus_ver:
            caps.tus_supported = True
        if not caps.tus_supported:
            return
        ext_raw = cls._header_str(headers, "Tus-Extension")
        if ext_raw:
            exts = tuple(e.strip().lower() for e in ext_raw.split(",") if e.strip())
            if exts:
                caps.tus_extensions = exts
        max_size_raw = cls._header_str(headers, "Tus-Max-Size")
        if max_size_raw:
            try:
                parsed_max = int(max_size_raw)
                if parsed_max > 0:
                    caps.tus_max_size = parsed_max
            except ValueError:
                pass

    def discover_endpoints(self) -> ServerCapabilities:
        """Auto-detects WebDAV root path, chunked upload support (TUS / DAV v2), and push capabilities."""
        caps = ServerCapabilities()
        base_server = self.config.server_base_url()
        webdav_probe_ok = False

        # 1. Verify WebDAV root or fallback to oCIS LibreGraph / legacy /remote.php/webdav
        try:
            resp = self.session.request(
                "PROPFIND",
                self._url_for("/"),
                headers={"Depth": "0", "Content-Type": "application/xml; charset=utf-8"},
                data=PROPFIND_BODY,
                timeout=self.config.request_timeout_sec,
            )
            if resp.status_code in (200, 207):
                webdav_probe_ok = True
                self._parse_tus_headers(getattr(resp, "headers", None), caps)
            elif resp.status_code == 404:
                if self._try_discover_ocis_space_url(base_server):
                    webdav_probe_ok = True
                elif not self.config._is_direct_dav_url(self.config.owncloud_url):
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
                        logger.info(
                            "Using legacy ownCloud WebDAV root: %s",
                            self._sanitize_url_for_log(fallback),
                        )
                        self._base_dav_url = fallback
                        self._base_dav_path = urlparse(self._base_dav_url).path.rstrip("/")
                        webdav_probe_ok = True
                        self._parse_tus_headers(getattr(test_resp, "headers", None), caps)
                    else:
                        logger.warning(
                            "Fallback WebDAV endpoint probe returned HTTP %s (discovery incomplete).",
                            test_resp.status_code,
                        )
                else:
                    logger.warning(
                        "Direct WebDAV endpoint probe returned HTTP 404 and oCIS space recovery failed (discovery incomplete)."
                    )
            else:
                logger.warning(
                    "Initial WebDAV endpoint probe returned HTTP %s (discovery incomplete).",
                    resp.status_code,
                )
        except requests.RequestException as exc:
            webdav_probe_ok = False
            logger.warning("Initial WebDAV endpoint probe failed (server may be offline): %s", type(exc).__name__)

        caps.discovery_succeeded = webdav_probe_ok

        # 1b. Probe OPTIONS on WebDAV root for TUS resumable upload headers (oCIS / ownCloud)
        # Always run OPTIONS when extensions or max size were not already advertised on PROPFIND.
        if webdav_probe_ok and (
            not caps.tus_supported or not caps.tus_extensions or caps.tus_max_size is None
        ):
            try:
                opt_resp = self.session.request(
                    "OPTIONS",
                    self._url_for("/"),
                    timeout=min(15.0, self.config.request_timeout_sec),
                )
                opt_status = getattr(opt_resp, "status_code", 500)
                if isinstance(opt_status, int) and 200 <= opt_status < 300:
                    self._parse_tus_headers(getattr(opt_resp, "headers", None), caps)
            except Exception as exc:
                logger.debug("WebDAV OPTIONS probe skipped: %s", type(exc).__name__)

        # 2. Probe OCS capabilities for server-push & chunked upload endpoints
        if webdav_probe_ok:
            for ocs_ver in ("v2.php", "v1.php"):
                ocs_url = f"{base_server}/ocs/{ocs_ver}/cloud/capabilities?format=json"
                try:
                    resp = self.session.get(
                        ocs_url,
                        headers={"OCS-APIRequest": "true", "Accept": "application/json"},
                        timeout=min(15.0, self.config.request_timeout_sec),
                    )
                    if resp.status_code != 200:
                        continue
                    payload = resp.json()
                    if not isinstance(payload, dict):
                        continue
                    ocs_obj = payload.get("ocs")
                    ocs_data = ocs_obj.get("data") if isinstance(ocs_obj, dict) else None
                    if not isinstance(ocs_data, dict):
                        continue
                    version_info = ocs_data.get("version")
                    if isinstance(version_info, dict):
                        caps.version_string = str(version_info.get("string", ""))
                    capability_map = ocs_data.get("capabilities")
                    if not isinstance(capability_map, dict):
                        capability_map = {}

                    core_info = capability_map.get("core")
                    if isinstance(core_info, dict):
                        status_info = core_info.get("status")
                        if isinstance(status_info, dict) and status_info.get("productname"):
                            caps.server_product = str(status_info["productname"])

                    notify_push = capability_map.get("notify_push")
                    if isinstance(notify_push, dict):
                        endpoints = notify_push.get("endpoints")
                        ws_url = endpoints.get("websocket") if isinstance(endpoints, dict) else None
                        if isinstance(ws_url, str) and ws_url.strip():
                            caps.websocket_push_url = ws_url.strip()
                            logger.info(
                                "Discovered server push WebSocket endpoint: %s",
                                self._sanitize_url_for_log(caps.websocket_push_url),
                            )

                    dav_caps = capability_map.get("dav")
                    if isinstance(dav_caps, dict) and self._is_truthy_capability(dav_caps.get("chunking")):
                        caps.dav_chunking_v2 = True
                        encoded_user = quote(self.config.username, safe="")
                        caps.dav_uploads_url = f"{base_server}/remote.php/dav/uploads/{encoded_user}"
                        logger.info("Discovered DAV chunking v2 support (%s)", dav_caps.get("chunking"))

                    files_caps = capability_map.get("files")
                    if isinstance(files_caps, dict):
                        tus_info = files_caps.get("tus_support")
                        if isinstance(tus_info, dict) and tus_info.get("version"):
                            caps.tus_supported = True
                            ext_str = str(tus_info.get("extension", "") or "")
                            if ext_str and not caps.tus_extensions:
                                caps.tus_extensions = tuple(
                                    e.strip().lower() for e in ext_str.split(",") if e.strip()
                                )
                            raw_max_chunk = tus_info.get("max_chunk_size")
                            if not isinstance(raw_max_chunk, bool) and isinstance(raw_max_chunk, (int, str)):
                                try:
                                    parsed_chunk = int(raw_max_chunk)
                                    if parsed_chunk > 0:
                                        caps.tus_max_chunk_size = parsed_chunk
                                except ValueError:
                                    pass
                            logger.info("Discovered oCIS/ownCloud TUS resumable upload support")
                    break
                except Exception as exc:
                    logger.debug(
                        "Capabilities probe on %s skipped: %s",
                        self._sanitize_url_for_log(ocs_url),
                        type(exc).__name__,
                    )

        if self.config.push_endpoint_override:
            override = self.config.push_endpoint_override
            if override.startswith(("ws://", "wss://")):
                caps.websocket_push_url = override
                caps.sse_push_url = None
            else:
                caps.sse_push_url = override
                caps.websocket_push_url = None

        self._capabilities = caps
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
                            self._sanitize_url_for_log(chosen_webdav_url),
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
                                self._sanitize_url_for_log(chosen_webdav_url),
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
            logger.info("Using oCIS Space WebDAV root: %s", self._sanitize_url_for_log(self._base_dav_url))
            return True
        except Exception as exc:
            logger.debug("oCIS LibreGraph drive discovery skipped: %s", type(exc).__name__)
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
        if resp.status_code != 207:
            raise WebDAVProtocolError(
                f"Expected HTTP 207 Multi-Status for Depth:0 PROPFIND on {norm}, got HTTP {resp.status_code}."
            )
        items = self._parse_propfind_xml(resp.text, requested_rel_path=norm)
        for item in items:
            if item.rel_path == norm:
                return item
        raise WebDAVProtocolError(
            f"WebDAV Depth:0 PROPFIND for {norm} returned HTTP 207 with no matching resource entry."
        )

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
        if resp.status_code != 207:
            raise WebDAVProtocolError(
                f"Expected HTTP 207 Multi-Status for Depth:1 PROPFIND on {norm}, got HTTP {resp.status_code}."
            )
        items = self._parse_propfind_xml(resp.text, requested_rel_path=norm)
        target: RemoteItem | None = None
        children: list[RemoteItem] = []
        for item in items:
            if item.rel_path == norm:
                target = item
            else:
                children.append(item)
        if target is None:
            raise WebDAVProtocolError(
                f"WebDAV Depth:1 PROPFIND for {norm} did not include the target directory itself; "
                "refusing to treat listing as empty."
            )
        if not target.is_dir:
            raise WebDAVProtocolError(
                f"WebDAV Depth:1 PROPFIND target {norm} is not a collection (directory)."
            )
        return target, children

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
        """Atomically downloads a remote file via a temporary file, verifying integrity before replace."""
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
                if resp.status_code != 200:
                    raise WebDAVProtocolError(
                        f"Expected HTTP 200 OK for GET on {rel_path}, got HTTP {resp.status_code}."
                    )
                etag = (
                    self._clean_etag(resp.headers.get("ETag", ""))
                    or self._clean_etag(resp.headers.get("OC-ETag", ""))
                )
                content_encoding = (resp.headers.get("Content-Encoding") or "").strip().lower()
                raw_content_length = (resp.headers.get("Content-Length") or "").strip()
                expected_content_length: int | None = None
                if raw_content_length and content_encoding in ("", "identity"):
                    try:
                        parsed_cl = int(raw_content_length)
                        if parsed_cl >= 0:
                            expected_content_length = parsed_cl
                    except ValueError:
                        logger.warning(
                            "Ignoring unparseable Content-Length header %r for %s",
                            raw_content_length,
                            rel_path,
                        )

                bytes_written = 0
                with open(tmp_path, "wb") as f:
                    for chunk in resp.iter_content(chunk_size=1024 * 256):
                        if chunk:
                            f.write(chunk)
                            bytes_written += len(chunk)

            if expected_content_length is not None and bytes_written != expected_content_length:
                raise WebDAVProtocolError(
                    f"Truncated download for {rel_path}: received {bytes_written} bytes, "
                    f"Content-Length header declared {expected_content_length} bytes."
                )

            cleaned_expected_etag = self._clean_etag(expected_etag) if expected_etag else ""
            etag_changed = bool(cleaned_expected_etag and etag and etag != cleaned_expected_etag)
            if etag_changed:
                if expected_content_length is None:
                    raise WebDAVProtocolError(
                        f"Remote file {rel_path} changed during chunked download "
                        f"(ETag {cleaned_expected_etag} -> {etag}) without Content-Length verification."
                    )
            else:
                if expected_size is not None and bytes_written != expected_size:
                    raise WebDAVProtocolError(
                        f"Download size mismatch for {rel_path}: received {bytes_written} bytes, "
                        f"expected {expected_size} bytes."
                    )
                if expected_checksum:
                    checksum_ok = verify_file_checksum(tmp_path, expected_checksum)
                    if checksum_ok is False:
                        raise WebDAVProtocolError(
                            f"Download checksum mismatch for {rel_path}; discarding corrupted temp file."
                        )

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

    @classmethod
    def _format_etag_header(cls, etag: str) -> str | None:
        stripped = etag.strip()
        if stripped == "*":
            return "*"
        cleaned = cls._clean_etag(stripped)
        if not cleaned:
            return None
        return f'"{cleaned}"'

    def upload_file(
        self,
        rel_path: str,
        local_source: Path,
        *,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        """
        Uploads a local file to ownCloud with X-OC-MTime and optional conditional ETag headers.
        Automatically uses oCIS TUS or ownCloud/Nextcloud DAV chunking v2 when the file exceeds
        the configured chunk size and the server advertises support, falling back to streaming PUT.
        """
        stat = local_source.stat()
        file_size = stat.st_size
        mtime_int = int(stat.st_mtime)
        formatted_if_match = self._format_etag_header(if_match) if if_match else None
        formatted_if_none_match = (
            self._format_etag_header(if_none_match)
            if (not formatted_if_match and if_none_match)
            else None
        )

        chunk_size = self.config.upload_chunk_size_bytes
        if chunk_size > 0 and file_size > chunk_size:
            if self._capabilities.tus_supported and (
                self._capabilities.tus_max_size is None
                or file_size <= self._capabilities.tus_max_size
            ):
                eff_chunk = chunk_size
                if (
                    self._capabilities.tus_max_chunk_size is not None
                    and self._capabilities.tus_max_chunk_size > 0
                ):
                    eff_chunk = min(eff_chunk, self._capabilities.tus_max_chunk_size)
                return self._upload_file_tus(
                    rel_path,
                    local_source,
                    file_size=file_size,
                    mtime_int=mtime_int,
                    chunk_size=eff_chunk,
                    if_match=formatted_if_match,
                    if_none_match=formatted_if_none_match,
                )
            if self._capabilities.dav_chunking_v2 and self._capabilities.dav_uploads_url:
                return self._upload_file_dav_v2(
                    rel_path,
                    local_source,
                    file_size=file_size,
                    mtime_int=mtime_int,
                    chunk_size=chunk_size,
                    if_match=formatted_if_match,
                    if_none_match=formatted_if_none_match,
                )

        self.put_requests += 1
        headers = {
            "X-OC-MTime": str(mtime_int),
            "Content-Type": "application/octet-stream",
        }
        if formatted_if_match:
            headers["If-Match"] = formatted_if_match
        elif formatted_if_none_match:
            headers["If-None-Match"] = formatted_if_none_match
        with open(local_source, "rb") as f:
            resp = self.session.put(
                self._url_for(rel_path),
                data=f,
                headers=headers,
                timeout=self.config.request_timeout_sec,
            )
        resp.raise_for_status()
        etag = (
            self._clean_etag(resp.headers.get("ETag", ""))
            or self._clean_etag(resp.headers.get("OC-ETag", ""))
        )
        if not etag:
            item = self.propfind_depth0(rel_path)
            etag = item.etag if item else str(int(time.time()))
        return etag

    def _upload_file_tus(
        self,
        rel_path: str,
        local_source: Path,
        *,
        file_size: int,
        mtime_int: int,
        chunk_size: int,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        """Uploads a large file via oCIS/ownCloud TUS 1.0.0 resumable upload protocol."""
        norm = SyncConfig.normalize_rel_path(rel_path)
        idx = norm.rfind("/")
        parent_rel = "/" if idx <= 0 else norm[:idx]
        filename = norm[idx + 1 :]
        create_url = self._url_for(parent_rel).rstrip("/") + "/"

        filename_b64 = base64.b64encode(filename.encode("utf-8")).decode("ascii")
        mtime_b64 = base64.b64encode(str(mtime_int).encode("ascii")).decode("ascii")
        create_headers = {
            "Tus-Resumable": "1.0.0",
            "Upload-Length": str(file_size),
            "Upload-Metadata": f"filename {filename_b64},mtime {mtime_b64}",
        }
        if if_match:
            create_headers["If-Match"] = if_match
        elif if_none_match:
            create_headers["If-None-Match"] = if_none_match

        create_resp = self.session.request(
            "POST",
            create_url,
            headers=create_headers,
            timeout=self.config.request_timeout_sec,
        )
        create_resp.raise_for_status()
        if create_resp.status_code not in (200, 201, 204):
            raise WebDAVProtocolError(
                f"Expected HTTP 201 for TUS creation of {norm}, got HTTP {create_resp.status_code}."
            )
        raw_location = self._header_str(getattr(create_resp, "headers", None), "Location")
        if not raw_location:
            raise WebDAVProtocolError(f"TUS upload creation for {norm} returned no Location header.")

        upload_url = urljoin(create_url, raw_location)
        base_parsed = urlparse(self._base_dav_url)
        loc_parsed = urlparse(upload_url)
        if loc_parsed.username is not None or loc_parsed.password is not None:
            raise WebDAVProtocolError(
                f"TUS upload Location for {norm} pointed to a different origin (embedded credentials); refusing to send credentials."
            )
        try:
            loc_origin = self._origin_key(loc_parsed)
            base_origin = self._origin_key(base_parsed)
        except ValueError as exc:
            raise WebDAVProtocolError(
                f"TUS upload Location for {norm} pointed to a different origin (invalid port); refusing to send credentials."
            ) from exc
        if loc_origin != base_origin:
            raise WebDAVProtocolError(
                f"TUS upload Location for {norm} pointed to a different origin; refusing to send credentials."
            )

        offset = 0
        final_etag = ""
        try:
            with open(local_source, "rb") as f:
                while offset < file_size:
                    to_read = min(chunk_size, file_size - offset)
                    chunk = f.read(to_read)
                    if not chunk:
                        raise WebDAVProtocolError(
                            f"Local file {norm} shrank during TUS upload (sent {offset}/{file_size} bytes)."
                        )
                    patch_headers = {
                        "Tus-Resumable": "1.0.0",
                        "Upload-Offset": str(offset),
                        "Content-Type": "application/offset+octet-stream",
                        "Content-Length": str(len(chunk)),
                    }
                    is_final_chunk = offset + len(chunk) == file_size
                    if is_final_chunk:
                        if if_match:
                            patch_headers["If-Match"] = if_match
                        elif if_none_match:
                            patch_headers["If-None-Match"] = if_none_match
                    patch_resp = self.session.request(
                        "PATCH",
                        upload_url,
                        data=chunk,
                        headers=patch_headers,
                        timeout=self.config.request_timeout_sec,
                    )
                    patch_resp.raise_for_status()
                    if patch_resp.status_code not in (200, 204):
                        raise WebDAVProtocolError(
                            f"Expected HTTP 204 for TUS PATCH on {norm}, got HTTP {patch_resp.status_code}."
                        )
                    expected_next = offset + len(chunk)
                    server_offset_raw = self._header_str(
                        getattr(patch_resp, "headers", None), "Upload-Offset"
                    )
                    if server_offset_raw:
                        try:
                            server_offset = int(server_offset_raw)
                        except ValueError as exc:
                            raise WebDAVProtocolError(
                                f"Invalid TUS Upload-Offset header {server_offset_raw!r} for {norm}."
                            ) from exc
                        if server_offset != expected_next:
                            raise WebDAVProtocolError(
                                f"TUS Upload-Offset mismatch for {norm}: expected {expected_next}, got {server_offset}."
                            )
                    offset = expected_next
                    if is_final_chunk:
                        final_etag = (
                            self._clean_etag(self._header_str(getattr(patch_resp, "headers", None), "ETag"))
                            or self._clean_etag(self._header_str(getattr(patch_resp, "headers", None), "OC-ETag"))
                        )
        except Exception:
            try:
                self.session.request(
                    "DELETE",
                    upload_url,
                    headers={"Tus-Resumable": "1.0.0"},
                    timeout=min(15.0, self.config.request_timeout_sec),
                )
            except Exception:
                pass
            raise

        self.chunked_uploads += 1
        if not final_etag:
            item = self.propfind_depth0(norm)
            final_etag = item.etag if item else str(int(time.time()))
        return final_etag

    def _upload_file_dav_v2(
        self,
        rel_path: str,
        local_source: Path,
        *,
        file_size: int,
        mtime_int: int,
        chunk_size: int,
        if_match: str | None = None,
        if_none_match: str | None = None,
    ) -> str:
        """Uploads a large file via ownCloud/Nextcloud DAV chunking v2 (/remote.php/dav/uploads/<user>/<id>)."""
        norm = SyncConfig.normalize_rel_path(rel_path)
        assert self._capabilities.dav_uploads_url is not None
        transfer_id = f"ocsync-{uuid.uuid4().hex}"
        upload_dir_url = f"{self._capabilities.dav_uploads_url.rstrip('/')}/{transfer_id}"
        dest_url = self._url_for(norm)

        mkcol_resp = self.session.request(
            "MKCOL",
            upload_dir_url,
            headers={"Destination": dest_url},
            timeout=self.config.request_timeout_sec,
        )
        mkcol_resp.raise_for_status()
        if mkcol_resp.status_code not in (200, 201, 204):
            raise WebDAVProtocolError(
                f"Expected HTTP 201 for DAV chunking v2 MKCOL on {norm}, got HTTP {mkcol_resp.status_code}."
            )

        try:
            bytes_sent = 0
            chunk_idx = 1
            with open(local_source, "rb") as f:
                while bytes_sent < file_size:
                    to_read = min(chunk_size, file_size - bytes_sent)
                    chunk = f.read(to_read)
                    if not chunk:
                        raise WebDAVProtocolError(
                            f"Local file {norm} shrank during DAV chunked upload (sent {bytes_sent}/{file_size} bytes)."
                        )
                    chunk_url = f"{upload_dir_url}/{chunk_idx:010d}"
                    self.put_requests += 1
                    put_resp = self.session.put(
                        chunk_url,
                        data=chunk,
                        headers={
                            "Content-Type": "application/octet-stream",
                            "OC-Total-Length": str(file_size),
                        },
                        timeout=self.config.request_timeout_sec,
                    )
                    put_resp.raise_for_status()
                    bytes_sent += len(chunk)
                    chunk_idx += 1

            move_headers = {
                "Destination": dest_url,
                "Overwrite": "F" if if_none_match == "*" else "T",
                "OC-Total-Length": str(file_size),
                "X-OC-MTime": str(mtime_int),
            }
            if if_match:
                move_headers["If-Match"] = if_match
            elif if_none_match:
                move_headers["If-None-Match"] = if_none_match

            move_resp = self.session.request(
                "MOVE",
                f"{upload_dir_url}/.file",
                headers=move_headers,
                timeout=self.config.request_timeout_sec,
            )
            move_resp.raise_for_status()
            if move_resp.status_code not in (200, 201, 204):
                raise WebDAVProtocolError(
                    f"Expected HTTP 201/204 for DAV chunking v2 MOVE on {norm}, got HTTP {move_resp.status_code}."
                )
            etag = (
                self._clean_etag(self._header_str(getattr(move_resp, "headers", None), "ETag"))
                or self._clean_etag(self._header_str(getattr(move_resp, "headers", None), "OC-ETag"))
            )
        except Exception:
            try:
                self.session.delete(
                    upload_dir_url,
                    timeout=min(15.0, self.config.request_timeout_sec),
                )
            except Exception:
                pass
            raise

        self.chunked_uploads += 1
        if not etag:
            item = self.propfind_depth0(norm)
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
        # 405 Method Not Allowed in WebDAV MKCOL means a resource already exists at this path
        if resp.status_code not in (200, 201, 204, 405):
            resp.raise_for_status()
        item = self.propfind_depth0(rel_path)
        if item is not None and not item.is_dir:
            conflict_resp = requests.Response()
            conflict_resp.status_code = 409
            conflict_resp.reason = "Conflict"
            raise requests.HTTPError(
                f"409 Client Error: Remote path {rel_path} already exists as a file, not a directory",
                response=conflict_resp,
            )
        return item.etag if item else ""

    def delete(self, rel_path: str, *, if_match: str | None = None) -> None:
        """Deletes a remote file or directory with optional If-Match conditional guard."""
        self.delete_requests += 1
        formatted_if_match = self._format_etag_header(if_match) if if_match else None
        headers = {"If-Match": formatted_if_match} if formatted_if_match else None
        resp = self.session.delete(
            self._url_for(rel_path),
            headers=headers,
            timeout=self.config.request_timeout_sec,
        )
        if resp.status_code not in (200, 204, 404):
            resp.raise_for_status()

    def move(
        self,
        src_rel: str,
        dst_rel: str,
        *,
        overwrite: bool = False,
        if_match: str | None = None,
    ) -> str:
        """Moves/renames a remote file or directory via WebDAV MOVE and returns its new ETag."""
        src_norm = SyncConfig.normalize_rel_path(src_rel)
        dst_norm = SyncConfig.normalize_rel_path(dst_rel)
        if src_norm == "/" or dst_norm == "/":
            raise ValueError("Cannot WebDAV MOVE root '/'.")
        self.move_requests += 1
        headers: dict[str, str] = {
            "Destination": self._url_for(dst_norm),
            "Overwrite": "T" if overwrite else "F",
        }
        formatted_if_match = self._format_etag_header(if_match) if if_match else None
        if formatted_if_match:
            headers["If-Match"] = formatted_if_match
        resp = self.session.request(
            "MOVE",
            self._url_for(src_norm),
            headers=headers,
            timeout=self.config.request_timeout_sec,
        )
        resp.raise_for_status()
        if resp.status_code not in (200, 201, 204):
            raise WebDAVProtocolError(
                f"Expected HTTP 201/204 for WebDAV MOVE {src_norm} -> {dst_norm}, got HTTP {resp.status_code}."
            )
        etag = (
            self._clean_etag(self._header_str(getattr(resp, "headers", None), "ETag"))
            or self._clean_etag(self._header_str(getattr(resp, "headers", None), "OC-ETag"))
        )
        if not etag:
            item = self.propfind_depth0(dst_norm)
            etag = item.etag if item else ""
        return etag

    def _parse_propfind_xml(self, xml_text: str, requested_rel_path: str) -> list[RemoteItem]:
        try:
            root = ET.fromstring(xml_text)
        except ET.ParseError as exc:
            raise WebDAVProtocolError(
                f"Malformed WebDAV PROPFIND XML for {requested_rel_path}: {exc}"
            ) from exc

        local_root_tag = root.tag.rsplit("}", 1)[-1].lower()
        if local_root_tag != "multistatus":
            raise WebDAVProtocolError(
                f"Unexpected WebDAV XML root element <{root.tag}> for {requested_rel_path}; expected <multistatus>."
            )

        results: list[RemoteItem] = []

        for response_el in root.findall("d:response", NS):
            href_el = response_el.find("d:href", NS)
            if href_el is None or not href_el.text:
                continue

            rel_path = self._href_to_rel_path(href_el.text, requested_rel_path)
            if rel_path is None:
                continue

            response_status_el = response_el.find("d:status", NS)
            if (
                response_status_el is not None
                and response_status_el.text
                and re.match(
                    r"^\s*HTTP/\d+(?:\.\d+)?\s+5\d\d(?:\s|$)",
                    response_status_el.text,
                    flags=re.IGNORECASE,
                )
            ):
                raise WebDAVProtocolError(
                    f"WebDAV PROPFIND for {requested_rel_path} returned server error "
                    f"status for {rel_path}: {response_status_el.text.strip()}"
                )

            ok_props: list[ET.Element] = []
            for propstat in response_el.findall("d:propstat", NS):
                status_el = propstat.find("d:status", NS)
                if status_el is not None and status_el.text:
                    status_text = status_el.text
                    if re.match(
                        r"^\s*HTTP/\d+(?:\.\d+)?\s+200(?:\s|$)",
                        status_text,
                        flags=re.IGNORECASE,
                    ):
                        prop = propstat.find("d:prop", NS)
                        if prop is not None:
                            ok_props.append(prop)
                    elif re.match(
                        r"^\s*HTTP/\d+(?:\.\d+)?\s+5\d\d(?:\s|$)",
                        status_text,
                        flags=re.IGNORECASE,
                    ):
                        raise WebDAVProtocolError(
                            f"WebDAV PROPFIND for {requested_rel_path} returned server error "
                            f"propstat for {rel_path}: {status_text.strip()}"
                        )
            if not ok_props:
                continue

            is_dir = False
            etag = ""
            file_id: str | None = None
            oc_size_val: int | None = None
            content_length_val: int | None = None
            mtime = 0.0
            cs_parts: list[str] = []

            for prop_el in ok_props:
                if not is_dir:
                    resourcetype_el = prop_el.find("d:resourcetype", NS)
                    if (
                        resourcetype_el is not None
                        and resourcetype_el.find("d:collection", NS) is not None
                    ):
                        is_dir = True

                if not etag:
                    etag_el = prop_el.find("d:getetag", NS)
                    if etag_el is not None and etag_el.text:
                        etag = self._clean_etag(etag_el.text)

                if file_id is None:
                    id_el = prop_el.find("oc:id", NS)
                    if id_el is not None and id_el.text and id_el.text.strip():
                        file_id = id_el.text.strip()

                if oc_size_val is None:
                    oc_size_el = prop_el.find("oc:size", NS)
                    if oc_size_el is not None and oc_size_el.text:
                        try:
                            parsed_oc_size = int(oc_size_el.text.strip())
                            if parsed_oc_size >= 0:
                                oc_size_val = parsed_oc_size
                        except ValueError:
                            pass

                if content_length_val is None:
                    cl_el = prop_el.find("d:getcontentlength", NS)
                    if cl_el is not None and cl_el.text:
                        try:
                            parsed_cl_size = int(cl_el.text.strip())
                            if parsed_cl_size >= 0:
                                content_length_val = parsed_cl_size
                        except ValueError:
                            pass

                if mtime == 0.0:
                    lastmod_el = prop_el.find("d:getlastmodified", NS)
                    if lastmod_el is not None and lastmod_el.text:
                        try:
                            dt = email.utils.parsedate_to_datetime(lastmod_el.text.strip())
                            mtime = dt.timestamp()
                        except Exception:
                            mtime = 0.0

                checksums_el = prop_el.find("oc:checksums", NS)
                if checksums_el is not None:
                    found_child_cs = False
                    for cs_el in checksums_el.findall("oc:checksum", NS):
                        if cs_el.text and cs_el.text.strip():
                            cs_parts.append(cs_el.text.strip())
                            found_child_cs = True
                    if not found_child_cs and checksums_el.text and checksums_el.text.strip():
                        cs_parts.append(checksums_el.text.strip())

            size_known = oc_size_val is not None or content_length_val is not None
            size = oc_size_val if oc_size_val is not None else (content_length_val or 0)
            checksum = " ".join(cs_parts) if cs_parts else None

            results.append(
                RemoteItem(
                    rel_path=rel_path,
                    is_dir=is_dir,
                    etag=etag,
                    file_id=file_id,
                    size=size,
                    mtime=mtime,
                    checksum=checksum,
                    size_known=size_known,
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
        cleaned = re.sub(r"^[wW]/", "", raw.strip()).strip()
        return cleaned.strip('"').strip("'")
