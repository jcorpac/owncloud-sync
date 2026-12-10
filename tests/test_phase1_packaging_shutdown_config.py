from __future__ import annotations

import logging
import os
import signal
import tempfile
import threading
try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon, main
from owncloud_sync.webdav import OwnCloudWebDAVClient, ServerCapabilities
from test_sync_engine import FakeOwnCloudWebDAVClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Phase1PackagingShutdownConfigTest(unittest.TestCase):
    """Tests for Phase 1 fixes: Docker packaging, signal-safe shutdown, and SyncConfig validation."""

    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp_dir.name)
        self.local_dir = self.base / "nas_sync"
        self.local_dir.mkdir(parents=True, exist_ok=True)
        self.state_db_path = self.base / "state" / "state.db"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    # =========================================================================
    # 1. Packaging, Dockerfile, .dockerignore, and .env.example consistency
    # =========================================================================

    def test_docker_build_context_includes_pyproject_readme_and_noproxy_healthcheck(self) -> None:
        pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        readme_name = pyproject["project"]["readme"]
        self.assertTrue((PROJECT_ROOT / readme_name).is_file())

        dockerfile = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        dockerignore_lines = [
            line.strip()
            for line in (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

        # .dockerignore must NOT exclude README.md or any file copied by Dockerfile
        self.assertNotIn(readme_name, dockerignore_lines)
        self.assertNotIn("pyproject.toml", dockerignore_lines)
        self.assertNotIn("requirements.txt", dockerignore_lines)
        self.assertNotIn("docker-entrypoint.sh", dockerignore_lines)
        self.assertNotIn("src", dockerignore_lines)

        # Dockerfile must COPY README.md before running pip install --no-deps .
        copy_readme_idx = dockerfile.find(f"COPY {readme_name}")
        pip_install_idx = dockerfile.find("pip install --no-cache-dir --no-deps .")
        self.assertNotEqual(copy_readme_idx, -1, "Dockerfile must COPY README.md for setuptools metadata")
        self.assertNotEqual(pip_install_idx, -1)
        self.assertLess(copy_readme_idx, pip_install_idx)

        # HEALTHCHECK curl must bypass proxy env vars for loopback health probe
        self.assertIn("--noproxy '*'", dockerfile)

    def test_env_example_documents_runtime_settings(self) -> None:
        env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
        for key in (
            "OWNCLOUD_VERIFY_TLS=",
            "OWNCLOUD_TIMEOUT_SEC=",
            "SYNC_PUSH_ENDPOINT_OVERRIDE=",
            "LOG_LEVEL=",
        ):
            self.assertIn(key, env_example)

    # =========================================================================
    # 2. SyncConfig validation, .env comments, leading-$ recovery, and LOG_LEVEL
    # =========================================================================

    def test_config_post_init_validates_conflict_policy_and_numeric_bounds(self) -> None:
        base_kwargs = dict(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )

        # Valid boundaries succeed (including webhook_port=0 and local_debounce_sec=0)
        cfg_ok = SyncConfig(
            **base_kwargs,
            conflict_policy="LOCAL_WINS",
            root_check_interval_sec=0.5,
            local_debounce_sec=0.0,
            request_timeout_sec=1,
            webhook_port=0,
            log_level="debug",
        )
        self.assertEqual(cfg_ok.conflict_policy, "local_wins")
        self.assertEqual(cfg_ok.log_level, "DEBUG")

        with self.assertRaisesRegex(ValueError, "(?i)conflict_policy"):
            SyncConfig(**base_kwargs, conflict_policy="always_overwrite")

        with self.assertRaisesRegex(ValueError, "(?i)root_check_interval_sec"):
            SyncConfig(**base_kwargs, root_check_interval_sec=0)

        with self.assertRaisesRegex(ValueError, "(?i)root_check_interval_sec"):
            SyncConfig(**base_kwargs, root_check_interval_sec=-5)

        with self.assertRaisesRegex(ValueError, "(?i)local_debounce_sec"):
            SyncConfig(**base_kwargs, local_debounce_sec=-0.1)

        with self.assertRaisesRegex(ValueError, "(?i)timeout"):
            SyncConfig(**base_kwargs, request_timeout_sec=0)

        with self.assertRaisesRegex(ValueError, "(?i)webhook_port"):
            SyncConfig(**base_kwargs, webhook_port=-1)

        with self.assertRaisesRegex(ValueError, "(?i)webhook_port"):
            SyncConfig(**base_kwargs, webhook_port=70000)

    def test_from_env_rejects_non_numeric_values_clearly(self) -> None:
        env = {
            "OWNCLOUD_URL": "https://owncloud.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
            "SYNC_ROOT_CHECK_INTERVAL_SEC": "not_a_number",
        }
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "SYNC_ROOT_CHECK_INTERVAL_SEC"):
                SyncConfig.from_env(dotenv_path=self.base / "missing.env")

        env["SYNC_ROOT_CHECK_INTERVAL_SEC"] = "60"
        env["SYNC_WEBHOOK_PORT"] = "abc"
        with patch.dict(os.environ, env, clear=True):
            with self.assertRaisesRegex(ValueError, "SYNC_WEBHOOK_PORT"):
                SyncConfig.from_env(dotenv_path=self.base / "missing.env")

    def test_dotenv_inline_comments_preserve_hashes_in_passwords(self) -> None:
        env_file = self.base / "comments.env"
        env_file.write_text(
            "\n".join(
                [
                    "OWNCLOUD_URL=https://owncloud.example.com # server url",
                    "OWNCLOUD_USERNAME=nasuser",
                    "OWNCLOUD_PASSWORD=p@ss#word#123",
                    'SYNC_WEBHOOK_SECRET="quoted # secret # value" # trailing note',
                    "SYNC_DIRECTION=upload_only # push NAS to cloud",
                    "SYNC_ROOT_CHECK_INTERVAL_SEC=30 # check every 30s",
                    "LOG_LEVEL=debug # verbose",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        parsed = SyncConfig._parse_raw_dotenv(env_file)
        self.assertEqual(parsed["OWNCLOUD_URL"], "https://owncloud.example.com")
        self.assertEqual(parsed["OWNCLOUD_PASSWORD"], "p@ss#word#123")
        self.assertEqual(parsed["SYNC_WEBHOOK_SECRET"], "quoted # secret # value")
        self.assertEqual(parsed["SYNC_DIRECTION"], "upload_only")
        self.assertEqual(parsed["SYNC_ROOT_CHECK_INTERVAL_SEC"], "30")
        self.assertEqual(parsed["LOG_LEVEL"], "debug")

        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg = SyncConfig.from_env(dotenv_path=env_file)
        self.assertEqual(cfg.password, "p@ss#word#123")
        self.assertEqual(cfg.webhook_secret, "quoted # secret # value")
        self.assertEqual(cfg.sync_direction, "upload_only")
        self.assertEqual(cfg.root_check_interval_sec, 30.0)
        self.assertEqual(cfg.log_level, "DEBUG")

    def test_dotenv_leading_dollar_password_recovery_when_docker_mangles_var(self) -> None:
        env_file = self.base / "dollar.env"
        env_file.write_text(
            "\n".join(
                [
                    "OWNCLOUD_URL=https://owncloud.example.com",
                    "OWNCLOUD_USERNAME=nasuser",
                    "OWNCLOUD_PASSWORD=$secretTail99",
                    "SYNC_WEBHOOK_SECRET=$hook!123",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        # Simulate Docker Compose expanding $secretTail99 -> "" and $hook!123 -> "!123"
        mangled_env = {
            "OWNCLOUD_URL": "https://owncloud.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "",
            "SYNC_WEBHOOK_SECRET": "!123",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
        }
        with patch.dict(os.environ, mangled_env, clear=True):
            cfg = SyncConfig.from_env(dotenv_path=env_file)
        self.assertEqual(cfg.password, "$secretTail99")
        self.assertEqual(cfg.webhook_secret, "$hook!123")

    # =========================================================================
    # 3. Signal-safe shutdown, watcher flush on exit, client.close, and main()
    # =========================================================================

    def test_request_stop_during_active_sync_does_not_close_sqlite_prematurely(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=5.0,
        )
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        fake_client.server_put_file("/doc.txt", b"hello-world")
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        entered_sync = threading.Event()
        allow_sync_continue = threading.Event()
        sync_errors: list[Exception] = []
        orig_sync = daemon.engine.sync_from_remote

        def slow_sync() -> bool:
            entered_sync.set()
            allow_sync_continue.wait(timeout=5.0)
            try:
                return orig_sync()
            except Exception as exc:
                sync_errors.append(exc)
                raise

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=slow_sync),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
            patch.object(fake_client, "close", wraps=fake_client.close) as mock_client_close,
        ):
            t = threading.Thread(target=daemon.run, daemon=True)
            t.start()
            self.assertTrue(entered_sync.wait(timeout=3.0))

            # Trigger external stop() while sync_from_remote() is actively running
            daemon.stop()
            # StateDB must still be open until daemon.run() finishes!
            self.assertFalse(daemon.state._closed)

            allow_sync_continue.set()
            t.join(timeout=5.0)
            self.assertFalse(t.is_alive())

        self.assertEqual(sync_errors, [])
        self.assertTrue((self.local_dir / "doc.txt").is_file())
        self.assertTrue(daemon.state._closed)
        mock_client_close.assert_called_once()

    def test_clean_shutdown_flushes_pending_watcher_events(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            webhook_host="127.0.0.1",
            webhook_port=0,
            root_check_interval_sec=5.0,
            local_debounce_sec=10.0,  # Long debounce so event stays pending until shutdown
        )
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)
        daemon.watcher.engine = daemon.engine

        local_file = self.local_dir / "pending_on_exit.txt"

        orig_sync = daemon.engine.sync_from_remote

        def sync_then_queue_pending_and_stop() -> bool:
            res = orig_sync()
            local_file.write_bytes(b"must-flush-on-exit")
            daemon.watcher.record_fs_path(local_file)
            self.assertTrue(daemon.watcher.has_pending_events())
            daemon.request_stop()
            return res

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=sync_then_queue_pending_and_stop),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        self.assertIn("/pending_on_exit.txt", fake_client.nodes)
        self.assertEqual(fake_client.nodes["/pending_on_exit.txt"].content, b"must-flush-on-exit")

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

    def test_main_applies_dotenv_log_level_and_uses_signal_safe_request_stop(self) -> None:
        cfg = SyncConfig(
            owncloud_url="https://owncloud.example.com",
            username="nasuser",
            password="pw",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
            log_level="WARNING",
        )
        registered_handlers: dict[int, object] = {}
        fake_daemon = MagicMock()

        def fake_signal(signum: int, handler: object) -> None:
            registered_handlers[signum] = handler

        root_logger = logging.getLogger()
        prev_level = root_logger.level
        try:
            with (
                patch("owncloud_sync.main.SyncConfig.from_env", return_value=cfg),
                patch("owncloud_sync.main.SyncDaemon", return_value=fake_daemon),
                patch("owncloud_sync.main.signal.signal", side_effect=fake_signal),
            ):
                main()
            self.assertEqual(root_logger.level, logging.WARNING)
            self.assertIn(signal.SIGINT, registered_handlers)
            self.assertIn(signal.SIGTERM, registered_handlers)
            handler = registered_handlers[signal.SIGTERM]
            assert callable(handler)
            handler(signal.SIGTERM, None)
            fake_daemon.request_stop.assert_called_once()
            fake_daemon.stop.assert_not_called()
        finally:
            root_logger.setLevel(prev_level)


if __name__ == "__main__":
    unittest.main()
