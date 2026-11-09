from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import quote, urlparse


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

    # Conflict resolution policy: "keep_both" (default, safe), "remote_wins", or "local_wins"
    conflict_policy: str = "keep_both"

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

    ignore_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_IGNORE_PATTERNS))

    @classmethod
    def from_env(cls) -> SyncConfig:
        url = os.environ.get("OWNCLOUD_URL", "").strip()
        username = os.environ.get("OWNCLOUD_USERNAME", "").strip()
        password = os.environ.get("OWNCLOUD_PASSWORD", "")

        if not url or not username or not password:
            raise ValueError(
                "OWNCLOUD_URL, OWNCLOUD_USERNAME, and OWNCLOUD_PASSWORD environment variables are required."
            )

        local_dir = Path(os.environ.get("SYNC_LOCAL_DIR", "/data/sync")).resolve()
        state_db_path = Path(os.environ.get("SYNC_STATE_DB", "/data/state/state.db")).resolve()
        remote_subpath = os.environ.get("OWNCLOUD_REMOTE_PATH", "/").strip() or "/"

        extra_ignores = [
            p.strip()
            for p in os.environ.get("SYNC_IGNORE_PATTERNS", "").split(",")
            if p.strip()
        ]
        patterns = list(DEFAULT_IGNORE_PATTERNS)
        for pat in extra_ignores:
            if pat not in patterns:
                patterns.append(pat)

        conflict_policy = os.environ.get("SYNC_CONFLICT_POLICY", "keep_both").strip().lower()
        if conflict_policy not in {"keep_both", "remote_wins", "local_wins"}:
            raise ValueError(
                f"Invalid SYNC_CONFLICT_POLICY={conflict_policy!r}; must be 'keep_both', 'remote_wins', or 'local_wins'."
            )

        return cls(
            owncloud_url=url,
            username=username,
            password=password,
            local_dir=local_dir,
            state_db_path=state_db_path,
            remote_subpath=cls.normalize_rel_path(remote_subpath),
            root_check_interval_sec=float(os.environ.get("SYNC_ROOT_CHECK_INTERVAL_SEC", "30")),
            local_debounce_sec=float(os.environ.get("SYNC_LOCAL_DEBOUNCE_SEC", "2.0")),
            conflict_policy=conflict_policy,
            enable_server_push=os.environ.get("SYNC_ENABLE_SERVER_PUSH", "true").lower() in {"1", "true", "yes"},
            push_endpoint_override=os.environ.get("SYNC_PUSH_ENDPOINT_OVERRIDE", "").strip() or None,
            webhook_host=os.environ.get("SYNC_WEBHOOK_HOST", "0.0.0.0"),
            webhook_port=int(os.environ.get("SYNC_WEBHOOK_PORT", "18080")),
            webhook_secret=os.environ.get("SYNC_WEBHOOK_SECRET", "").strip() or None,
            verify_tls=os.environ.get("OWNCLOUD_VERIFY_TLS", "true").lower() in {"1", "true", "yes"},
            request_timeout_sec=float(os.environ.get("OWNCLOUD_TIMEOUT_SEC", "60")),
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
        raw = self.owncloud_url.rstrip("/")
        for marker in ("/remote.php", "/dav/spaces/", "/dav/files/", "/dav/", "/webdav"):
            idx = raw.find(marker)
            if idx != -1:
                return raw[:idx]
        parsed = urlparse(raw)
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path}".rstrip("/")

    def webdav_root_url(self) -> str:
        """Returns the WebDAV root URL for the configured user/space and remote_subpath."""
        raw = self.owncloud_url.rstrip("/")
        if self._is_direct_dav_url(raw):
            base_dav = raw
        else:
            encoded_user = quote(self.username, safe="")
            base_dav = f"{raw}/remote.php/dav/files/{encoded_user}"

        sub = self.normalize_rel_path(self.remote_subpath)
        if sub == "/":
            return base_dav
        encoded_sub = "/".join(quote(part, safe="") for part in sub.lstrip("/").split("/"))
        return f"{base_dav}/{encoded_sub}"
