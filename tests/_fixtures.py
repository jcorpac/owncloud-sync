from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import requests

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon
from owncloud_sync.state import StateDB
from owncloud_sync.watcher import LocalSyncWatcher
from tests._fakes import FakeOwnCloudWebDAVClient

SEED_4_FILES: tuple[tuple[str, bytes], ...] = (
    ("/Engineering/Backend/api.py", b"print('v1')"),
    ("/Engineering/Frontend/app.ts", b"console.log('v1')"),
    ("/Marketing/2026/Q4/deck.pptx", b"slides-v1"),
    ("/Finance/Reports/annual.xlsx", b"numbers-v1"),
)

SEED_2_FILES: tuple[tuple[str, bytes], ...] = (
    ("/Engineering/Backend/api.py", b"print('v1')"),
    ("/Finance/Reports/annual.xlsx", b"numbers-v1"),
)


class TempDirTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def _base_config_kwargs(self) -> dict[str, object]:
        return {
            "owncloud_url": "https://owncloud.example.com",
            "username": "nasuser",
            "password": "super_secret_password_123",
            "local_dir": self.local_dir,
            "state_db_path": self.state_db_path,
            "webhook_host": "127.0.0.1",
            "webhook_port": 0,
            "root_check_interval_sec": 5.0,
        }

    def _make_config(
        self,
        *,
        sync_direction: str = "two_way",
        conflict_policy: str = "keep_both",
        webhook_secret: str | None = "secret_webhook_token_789",
        subdir: str = "default",
    ) -> SyncConfig:
        return SyncConfig(
            owncloud_url="https://ocis.example.com",
            username="nasuser",
            password="super_secret_pw_123",
            local_dir=self.base / f"sync_{subdir}",
            state_db_path=self.base / f"state_{subdir}" / "state.db",
            sync_direction=sync_direction,
            conflict_policy=conflict_policy,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret=webhook_secret,
            root_check_interval_sec=0.02,
            local_debounce_sec=0.05,
        )

    @staticmethod
    def _make_http_503(
        url: str = "https://ocis.example.com/dav/spaces/11111111-secret-space/",
    ) -> requests.HTTPError:
        resp = requests.Response()
        resp.status_code = 503
        resp.reason = "Service Unavailable"
        resp.url = url
        return requests.HTTPError(
            f"503 Server Error: Service Unavailable for url: {url}",
            response=resp,
        )


class SyncEngineTestCase(unittest.TestCase):
    OWNCLOUD_URL = "https://owncloud.example.com"
    USERNAME = "nasuser"
    PASSWORD = "secret"
    WEBHOOK_HOST = "127.0.0.1"
    WEBHOOK_PORT = 0
    WEBHOOK_SECRET: str | None = "test_webhook_secret"
    ROOT_CHECK_INTERVAL_SEC = 0.05
    LOCAL_DEBOUNCE_SEC = 0.02
    VERIFY_TLS = True
    MKDIR_LOCAL_DIR = True
    SEED_FILES: tuple[tuple[str, bytes], ...] = ()

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        if self.MKDIR_LOCAL_DIR:
            self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"
        self.config = SyncConfig(
            owncloud_url=self.OWNCLOUD_URL,
            username=self.USERNAME,
            password=self.PASSWORD,
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host=self.WEBHOOK_HOST,
            webhook_port=self.WEBHOOK_PORT,
            webhook_secret=self.WEBHOOK_SECRET,
            root_check_interval_sec=self.ROOT_CHECK_INTERVAL_SEC,
            local_debounce_sec=self.LOCAL_DEBOUNCE_SEC,
            verify_tls=self.VERIFY_TLS,
        )
        self.state = StateDB(self.state_db_path)
        self.client = FakeOwnCloudWebDAVClient(self.config)
        self.engine = SyncEngine(self.config, self.state, self.client)
        for rel_path, content in self.SEED_FILES:
            self.client.server_put_file(rel_path, content)

    def tearDown(self) -> None:
        self.client.close()
        self.state.close()
        self.tmp_dir.cleanup()


class SeededEngineTestCase(SyncEngineTestCase):
    SEED_FILES = SEED_4_FILES
    MKDIR_LOCAL_DIR = False
    PASSWORD = "super_secret_password_123"
    WEBHOOK_PORT = 18080
    WEBHOOK_SECRET = "my_webhook_secret_token_456"
    ROOT_CHECK_INTERVAL_SEC = 30.0
    LOCAL_DEBOUNCE_SEC = 1.0


class Phase2SecretEngineTestCase(SyncEngineTestCase):
    OWNCLOUD_URL = "https://nasuser:ultra_secret_pw_phase2@owncloud.example.com/dav/spaces/1111-secret-space"
    PASSWORD = "ultra_secret_pw_phase2"
    WEBHOOK_SECRET = "ultra_secret_hook_phase2"
    ROOT_CHECK_INTERVAL_SEC = 0.02
    LOCAL_DEBOUNCE_SEC = 0.02


class DaemonResilienceTestCase(SyncEngineTestCase):
    SEED_FILES = SEED_2_FILES
    MKDIR_LOCAL_DIR = False
    PASSWORD = "super_secret_password_123"
    WEBHOOK_SECRET = None
    ROOT_CHECK_INTERVAL_SEC = 0.01

    @staticmethod
    def _make_http_error(
        status_code: int,
        reason: str = "",
        url: str = "https://owncloud.example.com/dav/spaces/11111111-secret-space/file.txt",
        message: str | None = None,
        attach_response: bool = True,
    ) -> requests.HTTPError:
        resp = None
        if attach_response:
            resp = requests.Response()
            resp.status_code = status_code
            resp.reason = reason
            resp.url = url
        msg = message if message is not None else f"{status_code} Server Error: {reason} for url: {url}"
        return requests.HTTPError(msg, response=resp)

    def _new_daemon(self, db_name: str, url: str | None = None) -> SyncDaemon:
        cfg = SyncConfig(
            owncloud_url=url or self.config.owncloud_url,
            username=self.config.username,
            password=self.config.password,
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / db_name / "state.db",
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=0.01,
        )
        daemon = SyncDaemon(cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(cfg, daemon.state, self.client)
        return daemon


class WatcherBackoffTestCase(SyncEngineTestCase):
    SEED_FILES = SEED_2_FILES
    MKDIR_LOCAL_DIR = False
    PASSWORD = "ultra_secret_password_999"
    WEBHOOK_SECRET = "ultra_secret_webhook_888"
    ROOT_CHECK_INTERVAL_SEC = 0.02

    @staticmethod
    def _make_http_error(
        status_code: int,
        reason: str = "",
        url: str = "https://nasuser:ultra_secret_password_999@owncloud.example.com/dav/spaces/11111111-secret-space/file.txt",
        retry_after: str | None = None,
        headers_key: str = "Retry-After",
        message: str | None = None,
        attach_response: bool = True,
    ) -> requests.HTTPError:
        resp = None
        if attach_response:
            resp = requests.Response()
            resp.status_code = status_code
            resp.reason = reason
            resp.url = url
            if retry_after is not None:
                resp.headers[headers_key] = retry_after
        msg = message if message is not None else f"{status_code} Server Error: {reason} for url: {url}"
        return requests.HTTPError(msg, response=resp)

    def _new_daemon(self, db_name: str, *, url: str | None = None, sync_direction: str = "two_way") -> SyncDaemon:
        cfg = SyncConfig(
            owncloud_url=url or self.config.owncloud_url,
            username=self.config.username,
            password=self.config.password,
            local_dir=self.local_dir,
            state_db_path=self.local_dir.parent / db_name / "state.db",
            sync_direction=sync_direction,
            webhook_host="127.0.0.1",
            webhook_port=0,
            webhook_secret=self.config.webhook_secret,
            root_check_interval_sec=0.02,
            local_debounce_sec=0.02,
        )
        daemon = SyncDaemon(cfg)
        daemon.client = self.client
        daemon.engine = SyncEngine(cfg, daemon.state, self.client)
        daemon.watcher = LocalSyncWatcher(
            daemon.engine,
            debounce_sec=cfg.local_debounce_sec,
            error_formatter=daemon._format_network_error,
            retry_initial_backoff_sec=0.05,
            retry_max_backoff_sec=0.2,
        )
        return daemon


class PushListenerTestCase(SyncEngineTestCase):
    OWNCLOUD_URL = "https://cloud.example.com"
    USERNAME = "alice"
    PASSWORD = "push-listener-secret-pw!"
    WEBHOOK_SECRET = "webhook-secret-token!"
    VERIFY_TLS = False
