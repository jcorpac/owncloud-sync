from __future__ import annotations

import fnmatch
import logging
import math
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

VALID_LOG_LEVELS: dict[str, int] = {
    "CRITICAL": logging.CRITICAL,
    "FATAL": logging.FATAL,
    "ERROR": logging.ERROR,
    "WARNING": logging.WARNING,
    "WARN": logging.WARNING,
    "INFO": logging.INFO,
    "DEBUG": logging.DEBUG,
    "NOTSET": logging.NOTSET,
}


DEFAULT_IGNORE_PATTERNS = [
    "@eaDir",
    "@eaDir/*",
    "#recycle",
    "#recycle/*",
    "@tmp",
    "@tmp/*",
    ".SynologyWorkingDirectory",
    ".SynologyWorkingDirectory/*",
    ".space",
    ".space/*",
    ".owncloudsync.log*",
    "._sync_*.db*",
    ".sync_*.db*",
    ".csync_journal.db*",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
    "._*",
    "~$*",
    ".~lock.*",
    "*.ocsync.tmp*",
    ".ocsync_*",
]


@dataclass
class SyncConfig:
    """Configuration for the zero-churn ownCloud sync daemon."""

    owncloud_url: str
    username: str
    password: str = field(repr=False)
    local_dir: Path
    state_db_path: Path
    remote_subpath: str = "/"

    # Interval (seconds) for the single Depth:0 Root ETag check when idle.
    # Even at 30s, this sends ONLY ONE ~300-byte HTTP request to the root directory
    # and traverses 0 subfolders unless the root ETag changed.
    root_check_interval_sec: float = 30.0

    # Local inotify write-settle debounce window in seconds
    local_debounce_sec: float = 2.0

    # Optional periodic local filesystem reconciliation interval in seconds (0 disables)
    local_reconcile_interval_sec: float = 0.0

    # Sync direction: "two_way" (default, bidirectional), "download_only" (remote -> local), or "upload_only" (local -> remote)
    sync_direction: str = "two_way"

    # Conflict resolution policy: "keep_both" (default, safe), "remote_wins", or "local_wins"
    conflict_policy: str = "keep_both"

    # Mass-deletion circuit breaker: refuse deleting >= max_remote_delete_ratio of tracked files
    # in a single sync pass once >= min_tracked_files_for_delete_guard files are tracked.
    # Set max_remote_delete_ratio to 0.0 to disable.
    max_remote_delete_ratio: float = 0.5
    min_tracked_files_for_delete_guard: int = 20

    # Chunk size (MB) for large-file uploads (oCIS TUS or ownCloud/Nextcloud DAV chunking v2).
    # Set to 0 to disable chunked uploads and always use single streaming PUT.
    upload_chunk_size_mb: int = 50

    # Enable auto-discovery of server push (notify_push WebSocket / SSE)
    enable_server_push: bool = True

    # Optional explicit push WebSocket or SSE URL override
    push_endpoint_override: str | None = None

    # Local webhook / healthcheck server settings
    webhook_host: str = "0.0.0.0"
    webhook_port: int = 18080
    webhook_secret: str | None = field(default=None, repr=False)

    # TLS verification
    verify_tls: bool = True
    request_timeout_sec: float = 60.0

    # Logging verbosity
    log_level: str = "INFO"

    ignore_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_PATTERNS))

    def __post_init__(self) -> None:
        self.sync_direction = self.normalize_sync_direction(self.sync_direction)
        self.conflict_policy = (self.conflict_policy or "").strip().lower()
        if self.conflict_policy not in {"keep_both", "remote_wins", "local_wins"}:
            raise ValueError(
                f"Invalid SYNC_CONFLICT_POLICY={self.conflict_policy!r}; "
                "must be 'keep_both', 'remote_wins', or 'local_wins'."
            )
        if (
            isinstance(self.root_check_interval_sec, bool)
            or not isinstance(self.root_check_interval_sec, (int, float))
            or not math.isfinite(self.root_check_interval_sec)
            or self.root_check_interval_sec <= 0
        ):
            raise ValueError(
                f"Invalid SYNC_ROOT_CHECK_INTERVAL_SEC={self.root_check_interval_sec!r}; must be > 0."
            )
        if (
            isinstance(self.local_debounce_sec, bool)
            or not isinstance(self.local_debounce_sec, (int, float))
            or not math.isfinite(self.local_debounce_sec)
            or self.local_debounce_sec < 0
        ):
            raise ValueError(
                f"Invalid SYNC_LOCAL_DEBOUNCE_SEC={self.local_debounce_sec!r}; must be >= 0."
            )
        if (
            isinstance(self.local_reconcile_interval_sec, bool)
            or not isinstance(self.local_reconcile_interval_sec, (int, float))
            or not math.isfinite(self.local_reconcile_interval_sec)
            or self.local_reconcile_interval_sec < 0
        ):
            raise ValueError(
                f"Invalid SYNC_LOCAL_RECONCILE_INTERVAL_SEC={self.local_reconcile_interval_sec!r}; "
                "must be >= 0 (0 disables periodic local reconciliation)."
            )
        if (
            isinstance(self.request_timeout_sec, bool)
            or not isinstance(self.request_timeout_sec, (int, float))
            or not math.isfinite(self.request_timeout_sec)
            or self.request_timeout_sec <= 0
        ):
            raise ValueError(
                f"Invalid OWNCLOUD_TIMEOUT_SEC={self.request_timeout_sec!r}; must be > 0."
            )
        if (
            isinstance(self.webhook_port, bool)
            or not isinstance(self.webhook_port, int)
            or not (0 <= self.webhook_port <= 65535)
        ):
            raise ValueError(
                f"Invalid SYNC_WEBHOOK_PORT={self.webhook_port!r}; must be an integer between 0 and 65535."
            )
        if (
            isinstance(self.max_remote_delete_ratio, bool)
            or not isinstance(self.max_remote_delete_ratio, (int, float))
            or not math.isfinite(self.max_remote_delete_ratio)
            or not (0.0 <= self.max_remote_delete_ratio <= 1.0)
        ):
            raise ValueError(
                f"Invalid SYNC_MAX_REMOTE_DELETE_RATIO={self.max_remote_delete_ratio!r}; "
                "must be between 0.0 (disabled) and 1.0."
            )
        if (
            isinstance(self.min_tracked_files_for_delete_guard, bool)
            or not isinstance(self.min_tracked_files_for_delete_guard, int)
            or self.min_tracked_files_for_delete_guard < 1
        ):
            raise ValueError(
                f"Invalid SYNC_MIN_FILES_FOR_DELETE_GUARD={self.min_tracked_files_for_delete_guard!r}; "
                "must be an integer >= 1."
            )
        if (
            isinstance(self.upload_chunk_size_mb, bool)
            or not isinstance(self.upload_chunk_size_mb, int)
            or self.upload_chunk_size_mb < 0
        ):
            raise ValueError(
                f"Invalid SYNC_UPLOAD_CHUNK_SIZE_MB={self.upload_chunk_size_mb!r}; "
                "must be an integer >= 0 (0 disables chunked uploads)."
            )
        self.log_level = (self.log_level or "INFO").strip().upper() or "INFO"
        if self.log_level not in VALID_LOG_LEVELS:
            raise ValueError(
                f"Invalid LOG_LEVEL={self.log_level!r}; must be one of "
                f"{', '.join(sorted(VALID_LOG_LEVELS))}."
            )

    @staticmethod
    def normalize_sync_direction(value: str) -> str:
        """Normalizes configured sync direction aliases to 'two_way', 'download_only', or 'upload_only'."""
        cleaned = (value or "").strip().lower()
        if not cleaned:
            return "two_way"
        if cleaned in {
            "two_way",
            "two-way",
            "twoway",
            "2way",
            "2-way",
            "bidirectional",
            "bi-directional",
            "both",
        }:
            return "two_way"
        if cleaned in {
            "download_only",
            "download-only",
            "download",
            "one_way",
            "one-way",
            "oneway",
            "1way",
            "1-way",
            "one_way_download",
            "one-way-download",
            "remote_to_local",
            "remote-to-local",
            "pull",
            "pull_only",
            "pull-only",
        }:
            return "download_only"
        if cleaned in {
            "upload_only",
            "upload-only",
            "upload",
            "one_way_upload",
            "one-way-upload",
            "local_to_remote",
            "local-to-remote",
            "push",
            "push_only",
            "push-only",
        }:
            return "upload_only"
        raise ValueError(
            f"Invalid SYNC_DIRECTION={value!r}; must be 'two_way', 'download_only', or 'upload_only' "
            "(aliases 'bidirectional', 'one_way', 'remote_to_local', 'local_to_remote' are also accepted)."
        )

    @property
    def allows_remote_to_local(self) -> bool:
        return self.sync_direction in {"two_way", "download_only"}

    @property
    def allows_local_to_remote(self) -> bool:
        return self.sync_direction in {"two_way", "upload_only"}

    @property
    def upload_chunk_size_bytes(self) -> int:
        return self.upload_chunk_size_mb * 1024 * 1024

    @staticmethod
    def _parse_raw_dotenv(dotenv_path: Path | None = None) -> dict[str, str]:
        """
        Reads a .env file literally without expanding '$VAR' placeholders.
        This prevents Docker Compose or shell variable interpolation from corrupting
        ownCloud Infinite Scale (oCIS) Space URLs (which contain '$') or passwords containing '$'.
        """
        if dotenv_path is not None:
            candidates: list[Path] = [dotenv_path]
        else:
            candidates = []
            env_override = os.environ.get("SYNC_DOTENV_PATH", "").strip()
            if env_override:
                candidates.append(Path(env_override))
            candidates.append(Path("/app/.env"))
            candidates.append(Path(".env"))

        raw_vars: dict[str, str] = {}
        for path in candidates:
            try:
                if not path.is_file():
                    continue
                for raw_line in path.read_text(encoding="utf-8").splitlines():
                    line = raw_line.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    if line.startswith("export "):
                        line = line[len("export ") :].strip()
                    key, val = line.split("=", 1)
                    key = key.strip()
                    val = val.strip()
                    if val and val[0] in ("'", '"'):
                        quoted_match = re.match(
                            r"^(?:'([^']*)'|\"([^\"]*)\")(?:\s*(?:#.*)?)$",
                            val,
                        )
                        if quoted_match:
                            val = (
                                quoted_match.group(1)
                                if quoted_match.group(1) is not None
                                else quoted_match.group(2)
                            )
                        elif len(val) >= 2 and val[0] == val[-1]:
                            val = val[1:-1]
                    else:
                        # Strip unquoted inline comments preceded by whitespace while keeping '#' inside passwords
                        val = re.sub(r"\s+#.*$", "", val).strip()
                    # Also collapse Docker Compose escaped '$$' into literal '$'
                    val = val.replace("$$", "$")
                    raw_vars[key] = val
                break
            except OSError:
                continue
        return raw_vars

    @classmethod
    def from_env(cls, dotenv_path: Path | None = None) -> SyncConfig:
        raw_dotenv = cls._parse_raw_dotenv(dotenv_path)

        def _get(key: str, default: str = "") -> str:
            # Prefer the literal un-interpolated value from .env if os.environ is missing
            # or if os.environ is a $-mangled truncation of raw_val from Docker Compose / shell expansion.
            env_val = os.environ.get(key)
            raw_val = raw_dotenv.get(key)
            if raw_val is not None:
                if not env_val:
                    return raw_val
                if "$" in raw_val and env_val != raw_val:
                    env_stripped = re.sub(
                        r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*|[0-9])",
                        "",
                        raw_val,
                    )
                    if env_stripped == env_val:
                        return raw_val
                    if "$" not in env_val:
                        prefix_before_dollar = raw_val.split("$", 1)[0]
                        if prefix_before_dollar and env_val.startswith(prefix_before_dollar):
                            return raw_val
            if env_val is not None:
                return env_val.replace("$$", "$")
            if raw_val is not None:
                return raw_val
            return default

        url = _get("OWNCLOUD_URL", "").strip()
        username = _get("OWNCLOUD_USERNAME", "").strip()
        password = _get("OWNCLOUD_PASSWORD", "")

        if not url or not username or not password:
            raise ValueError(
                "OWNCLOUD_URL, OWNCLOUD_USERNAME, and OWNCLOUD_PASSWORD environment variables are required."
            )

        local_dir = Path(_get("SYNC_LOCAL_DIR", "/data/sync")).resolve()
        state_db_path = Path(_get("SYNC_STATE_DB", "/data/state/state.db")).resolve()
        remote_subpath = _get("OWNCLOUD_REMOTE_PATH", "/").strip() or "/"

        extra_ignores = [
            p.strip()
            for p in _get("SYNC_IGNORE_PATTERNS", "").split(",")
            if p.strip()
        ]
        patterns = list(DEFAULT_IGNORE_PATTERNS)
        for pat in extra_ignores:
            if pat not in patterns:
                patterns.append(pat)

        raw_direction = (
            _get("SYNC_DIRECTION", "").strip()
            or _get("SYNC_MODE", "").strip()
            or "two_way"
        )
        sync_direction = cls.normalize_sync_direction(raw_direction)

        conflict_policy = _get("SYNC_CONFLICT_POLICY", "keep_both").strip().lower()
        if conflict_policy not in {"keep_both", "remote_wins", "local_wins"}:
            raise ValueError(
                f"Invalid SYNC_CONFLICT_POLICY={conflict_policy!r}; must be 'keep_both', 'remote_wins', or 'local_wins'."
            )

        def _parse_float(key: str, default: str) -> float:
            raw_num = _get(key, default).strip()
            try:
                return float(raw_num)
            except ValueError as exc:
                raise ValueError(f"Invalid {key}={raw_num!r}; must be a valid number.") from exc

        def _parse_int(key: str, default: str) -> int:
            raw_num = _get(key, default).strip()
            try:
                return int(raw_num)
            except ValueError as exc:
                raise ValueError(f"Invalid {key}={raw_num!r}; must be a valid integer.") from exc

        return cls(
            owncloud_url=url,
            username=username,
            password=password,
            local_dir=local_dir,
            state_db_path=state_db_path,
            remote_subpath=cls.normalize_rel_path(remote_subpath),
            root_check_interval_sec=_parse_float("SYNC_ROOT_CHECK_INTERVAL_SEC", "30"),
            local_debounce_sec=_parse_float("SYNC_LOCAL_DEBOUNCE_SEC", "2.0"),
            local_reconcile_interval_sec=_parse_float("SYNC_LOCAL_RECONCILE_INTERVAL_SEC", "0"),
            sync_direction=sync_direction,
            conflict_policy=conflict_policy,
            max_remote_delete_ratio=_parse_float("SYNC_MAX_REMOTE_DELETE_RATIO", "0.5"),
            min_tracked_files_for_delete_guard=_parse_int("SYNC_MIN_FILES_FOR_DELETE_GUARD", "20"),
            upload_chunk_size_mb=_parse_int("SYNC_UPLOAD_CHUNK_SIZE_MB", "50"),
            enable_server_push=_get("SYNC_ENABLE_SERVER_PUSH", "true").lower() in {"1", "true", "yes"},
            push_endpoint_override=_get("SYNC_PUSH_ENDPOINT_OVERRIDE", "").strip() or None,
            webhook_host=_get("SYNC_WEBHOOK_HOST", "0.0.0.0"),
            webhook_port=_parse_int("SYNC_WEBHOOK_PORT", "18080"),
            webhook_secret=_get("SYNC_WEBHOOK_SECRET", "").strip() or None,
            verify_tls=_get("OWNCLOUD_VERIFY_TLS", "true").lower() in {"1", "true", "yes"},
            request_timeout_sec=_parse_float("OWNCLOUD_TIMEOUT_SEC", "60"),
            log_level=_get("LOG_LEVEL", "INFO").strip().upper() or "INFO",
            ignore_patterns=patterns,
        )

    @staticmethod
    def normalize_rel_path(path: str) -> str:
        """Normalizes a relative sync path to start with '/' and have no trailing '/' (except root '/')."""
        cleaned = path.replace("\\", "/").strip()
        parts: list[str] = []
        for p in cleaned.split("/"):
            if not p or p == ".":
                continue
            if p == "..":
                if parts:
                    parts.pop()
                continue
            parts.append(p)
        if not parts:
            return "/"
        return "/" + "/".join(parts)

    def is_ignored(self, rel_path: str) -> bool:
        """Returns True if any segment or the relative path matches configured ignore patterns."""
        norm = self.normalize_rel_path(rel_path)
        if norm == "/":
            return False
        rel_no_slash = norm.lstrip("/")
        segments = rel_no_slash.split("/")
        for pattern in self.ignore_patterns:
            if fnmatch.fnmatch(rel_no_slash, pattern):
                return True
            for segment in segments:
                if fnmatch.fnmatch(segment, pattern):
                    return True
        return False

    @staticmethod
    def _is_direct_dav_url(raw_url: str) -> bool:
        """Returns True if raw_url already points to a WebDAV endpoint (e.g. /remote.php/..., /dav/spaces/..., /webdav)."""
        path = urlparse(raw_url).path.rstrip("/")
        for marker in ("/remote.php/", "/dav/spaces/", "/dav/files/", "/webdav/"):
            if marker in (path + "/"):
                return True
        return path.endswith(("/dav", "/webdav"))

    def server_base_url(self) -> str:
        """Extracts the ownCloud root base URL (stripping /remote.php/..., /dav/..., or /webdav/... if supplied in OWNCLOUD_URL)."""
        raw = self.owncloud_url.strip().strip("'\"").rstrip("/")
        raw_with_slash = raw + "/"
        for marker in ("/remote.php/", "/dav/spaces/", "/dav/files/", "/dav/", "/webdav/"):
            idx = raw_with_slash.find(marker)
            if idx != -1:
                return raw[:idx]
        parsed = urlparse(raw)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")

    def webdav_root_url(self) -> str:
        """Returns the WebDAV root URL for the configured user/space and remote_subpath, safely percent-encoding '$' and special chars."""
        raw = self.owncloud_url.strip().strip("'\"").replace("$$", "$").rstrip("/")
        if self._is_direct_dav_url(raw):
            parsed = urlparse(raw)
            encoded_path = "/".join(
                quote(unquote(seg), safe="")
                for seg in parsed.path.strip("/").split("/")
                if seg
            )
            base_dav = f"{parsed.scheme}://{parsed.netloc}/{encoded_path}".rstrip("/")
        else:
            encoded_user = quote(self.username, safe="")
            base_dav = f"{raw}/remote.php/dav/files/{encoded_user}"

        sub = self.normalize_rel_path(self.remote_subpath)
        if sub == "/":
            return base_dav
        encoded_sub = "/".join(quote(part, safe="") for part in sub.lstrip("/").split("/"))
        return f"{base_dav}/{encoded_sub}"
