from __future__ import annotations

import ast
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time
try:
    import tomllib
except ImportError:  # pragma: no cover - Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from _helpers import urlopen_local
from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.main import SyncDaemon, _SignalSafeEvent, main
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from owncloud_sync.webdav import ServerCapabilities
from test_sync_engine import FakeOwnCloudWebDAVClient

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Phase1AdversarialVerificationTest(unittest.TestCase):
    """Independent adversarial verification and regression tests for Phase 1 changes."""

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

    # =========================================================================
    # 1. Packaging, Dependencies, .env.example & Proxy-Bypass Verification
    # =========================================================================

    def test_dotenv_example_parses_cleanly_into_valid_sync_config(self) -> None:
        """Copying .env.example as-is must parse into a valid SyncConfig with documented defaults."""
        env_example_path = PROJECT_ROOT / ".env.example"
        with patch.dict(
            os.environ,
            {
                "SYNC_LOCAL_DIR": str(self.local_dir),
                "SYNC_STATE_DB": str(self.state_db_path),
            },
            clear=True,
        ):
            cfg = SyncConfig.from_env(dotenv_path=env_example_path)

        self.assertEqual(cfg.owncloud_url, "https://cloud.example.com")
        self.assertEqual(cfg.username, "your_username")
        self.assertEqual(cfg.password, "your_password_or_app_token")
        self.assertEqual(cfg.remote_subpath, "/")
        self.assertTrue(cfg.verify_tls)
        self.assertEqual(cfg.request_timeout_sec, 60.0)
        self.assertTrue(cfg.enable_server_push)
        self.assertIsNone(cfg.push_endpoint_override)
        self.assertEqual(cfg.root_check_interval_sec, 30.0)
        self.assertEqual(cfg.local_debounce_sec, 2.0)
        self.assertEqual(cfg.conflict_policy, "keep_both")
        self.assertEqual(cfg.sync_direction, "two_way")
        self.assertEqual(cfg.webhook_port, 18080)
        self.assertIsNone(cfg.webhook_secret)
        self.assertEqual(cfg.log_level, "INFO")

    def test_docker_packaging_excludes_secrets_and_matches_runtime_imports(self) -> None:
        """Verify .dockerignore excludes secrets/state and all third-party imports are declared."""
        dockerignore_entries = {
            line.strip()
            for line in (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.strip().startswith("#")
        }
        for must_exclude in (".env", ".env.*", "*.db", "state", "tests"):
            self.assertIn(must_exclude, dockerignore_entries)

        # AST-scan all runtime modules under src/owncloud_sync for third-party imports
        src_dir = PROJECT_ROOT / "src" / "owncloud_sync"
        stdlib_names = set(sys.stdlib_module_names)
        third_party_modules: set[str] = set()
        for py_file in src_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top not in stdlib_names and top != "owncloud_sync":
                            third_party_modules.add(top)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".", 1)[0]
                    if top not in stdlib_names and top != "owncloud_sync":
                        third_party_modules.add(top)

        import_to_dist = {
            "requests": "requests",
            "watchdog": "watchdog",
            "websocket": "websocket-client",
        }
        expected_dists = sorted(import_to_dist[m] for m in third_party_modules)

        pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pyproject_names = sorted(
            dep.split(">=")[0].split("==")[0].split("<")[0].strip().lower()
            for dep in pyproject["project"]["dependencies"]
        )
        req_names = sorted(
            line.split("#", 1)[0].split(">=")[0].split("==")[0].split("<")[0].strip().lower()
            for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        )
        self.assertEqual(pyproject_names, expected_dists)
        self.assertEqual(req_names, expected_dists)

    def test_urlopen_local_bypasses_broken_proxy_env_vars(self) -> None:
        """urlopen_local must reach loopback /health even when HTTP_PROXY/ALL_PROXY point to dead ports."""
        cfg = SyncConfig(**self._base_config_kwargs())
        state = StateDB(self.state_db_path)
        client = FakeOwnCloudWebDAVClient(cfg)
        engine = SyncEngine(cfg, state, client)
        server = WebhookAndHealthServer(cfg, engine, on_trigger=lambda _src: None)
        server.start()
        try:
            assert server._server is not None
            port = server._server.server_port
            dead_proxy_env = {
                "HTTP_PROXY": "http://127.0.0.1:1",
                "http_proxy": "http://127.0.0.1:1",
                "ALL_PROXY": "http://127.0.0.1:1",
                "all_proxy": "http://127.0.0.1:1",
            }
            with patch.dict(os.environ, dead_proxy_env, clear=False):
                with urlopen_local(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                    self.assertEqual(resp.status, 200)
        finally:
            server.stop()
            state.close()

    # =========================================================================
    # 2. Numeric & Boundary Config Validation + StateDB Thread-Safe Close
    # =========================================================================

    def test_config_numeric_nan_inf_bool_and_boundary_validation(self) -> None:
        """Reject NaN, Inf, -Inf, booleans, floats-for-port, and out-of-range values cleanly."""
        base = self._base_config_kwargs()
        # Upper boundary webhook_port=65535 is valid
        cfg_max_port = SyncConfig(**{**base, "webhook_port": 65535})
        self.assertEqual(cfg_max_port.webhook_port, 65535)

        invalid_cases = [
            ("root_check_interval_sec", float("nan")),
            ("root_check_interval_sec", float("inf")),
            ("root_check_interval_sec", float("-inf")),
            ("root_check_interval_sec", True),
            ("root_check_interval_sec", False),
            ("root_check_interval_sec", "30"),  # type: ignore[arg-type]
            ("root_check_interval_sec", None),  # type: ignore[arg-type]
            ("local_debounce_sec", float("nan")),
            ("local_debounce_sec", float("inf")),
            ("local_debounce_sec", -0.001),
            ("local_debounce_sec", True),
            ("local_debounce_sec", "2.0"),  # type: ignore[arg-type]
            ("request_timeout_sec", float("nan")),
            ("request_timeout_sec", float("inf")),
            ("request_timeout_sec", -1.0),
            ("request_timeout_sec", True),
            ("request_timeout_sec", None),  # type: ignore[arg-type]
            ("webhook_port", True),
            ("webhook_port", False),
            ("webhook_port", 18080.5),  # type: ignore[arg-type]
            ("webhook_port", 65536),
            ("webhook_port", -1),
        ]
        for field_name, bad_val in invalid_cases:
            with self.subTest(field=field_name, value=bad_val):
                with self.assertRaises(ValueError):
                    SyncConfig(**{**base, field_name: bad_val})

        # Also validate NaN/Inf/float-port via from_env()
        empty_env = self.base / "empty.env"
        empty_env.write_text("", encoding="utf-8")
        base_env = {
            "OWNCLOUD_URL": "https://owncloud.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
        }
        for key, bad_str in [
            ("SYNC_ROOT_CHECK_INTERVAL_SEC", "nan"),
            ("SYNC_ROOT_CHECK_INTERVAL_SEC", "inf"),
            ("SYNC_LOCAL_DEBOUNCE_SEC", "nan"),
            ("OWNCLOUD_TIMEOUT_SEC", "inf"),
            ("OWNCLOUD_TIMEOUT_SEC", "not-a-float"),
            ("SYNC_WEBHOOK_PORT", "18080.0"),
            ("SYNC_WEBHOOK_PORT", "70000"),
        ]:
            with self.subTest(env_key=key, env_val=bad_str):
                with patch.dict(os.environ, {**base_env, key: bad_str}, clear=True):
                    with self.assertRaisesRegex(ValueError, key):
                        SyncConfig.from_env(dotenv_path=empty_env)

    def test_state_db_close_is_idempotent_and_thread_safe(self) -> None:
        """Concurrent and repeated StateDB.close() calls must succeed cleanly without errors."""
        state = StateDB(self.state_db_path)
        state.upsert("/", is_dir=True, remote_etag="etag-1")
        errors: list[Exception] = []

        def closer() -> None:
            try:
                for _ in range(5):
                    state.close()
            except Exception as exc:
                errors.append(exc)

        threads = [threading.Thread(target=closer) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=5)
        self.assertEqual(errors, [])
        self.assertTrue(state._closed)

    # =========================================================================
    # 3. Shutdown Flush Zero-Churn, Direction, Offline, Overflow & Secret Hygiene
    # =========================================================================

    def test_shutdown_flush_preserves_zero_churn_after_restart_and_sanitizes_flush_errors(self) -> None:
        """
        1. Pending file flushed during clean shutdown updates ancestor ETags in StateDB so
           reopening StateDB on the next startup performs 1 Depth:0 and 0 Depth:1 scans.
        2. Pending inotify overflow is also flushed on clean shutdown.
        3. Flush RequestException during shutdown logs a sanitized warning (no Space URL / secrets)
           and still closes client and StateDB.
        4. download_only and disconnected daemons skip shutdown flush.
        """
        # Part A: Cross-restart zero-churn after shutdown flush (including overflow)
        cfg = SyncConfig(**{**self._base_config_kwargs(), "local_debounce_sec": 30.0})
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        fake_client.server_put_file("/Engineering/existing.txt", b"v1")
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)
        daemon.watcher.engine = daemon.engine

        orig_sync = daemon.engine.sync_from_remote

        def sync_queue_events_and_stop() -> bool:
            res = orig_sync()
            p1 = self.local_dir / "Engineering" / "flushed_on_exit.txt"
            p1.write_bytes(b"flushed-data")
            daemon.watcher.record_fs_path(p1)
            # Also create an untracked file and trigger overflow
            p2 = self.local_dir / "OverflowDir" / "overflow_flushed.txt"
            p2.parent.mkdir(parents=True, exist_ok=True)
            p2.write_bytes(b"overflow-data")
            daemon.watcher.record_overflow()
            daemon.request_stop()
            return res

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=sync_queue_events_and_stop),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        self.assertTrue(daemon.state._closed)
        self.assertIn("/Engineering/flushed_on_exit.txt", fake_client.nodes)
        self.assertIn("/OverflowDir/overflow_flushed.txt", fake_client.nodes)

        # Simulate container restart: fresh StateDB + SyncEngine pointing to same state_db_path
        restarted_state = StateDB(self.state_db_path)
        try:
            restarted_engine = SyncEngine(cfg, restarted_state, fake_client)
            d0_before = fake_client.depth0_requests
            d1_before = fake_client.depth1_requests
            changed = restarted_engine.sync_from_remote()
            self.assertFalse(changed, "Restarted daemon should see matching Root ETag after shutdown flush!")
            self.assertEqual(fake_client.depth0_requests, d0_before + 1)
            self.assertEqual(fake_client.depth1_requests, d1_before)
        finally:
            restarted_state.close()

        # Part B: Flush RequestException logs sanitized warning (no secret/space leak) and closes resources
        cfg_err = SyncConfig(
            **{
                **self._base_config_kwargs(),
                "owncloud_url": "https://nasuser:super_secret_password_123@owncloud.example.com/dav/spaces/secret-space-id",
                "state_db_path": self.base / "err_state" / "state.db",
            }
        )
        daemon_err = SyncDaemon(cfg_err)
        err_resp = requests.Response()
        err_resp.status_code = 503
        err_resp.reason = "Service Unavailable"
        err_503 = requests.HTTPError(
            "503 Server Error: Service Unavailable for url: "
            "https://nasuser:super_secret_password_123@owncloud.example.com/dav/spaces/secret-space-id/f.txt",
            response=err_resp,
        )
        daemon_err.watcher.record_fs_path(self.local_dir / "Engineering" / "existing.txt")
        with (
            self.assertLogs("owncloud_sync.main", level="WARNING") as log_ctx,
            patch.object(daemon_err.watcher, "flush_now", side_effect=err_503),
            patch.object(daemon_err.client, "close", wraps=daemon_err.client.close) as mock_close,
        ):
            daemon_err.stop()

        warnings = "\n".join(r.getMessage() for r in log_ctx.records)
        self.assertNotIn("super_secret_password_123", warnings)
        self.assertNotIn("secret-space-id", warnings)
        self.assertIn("HTTP 503", warnings)
        mock_close.assert_called_once()
        self.assertTrue(daemon_err.state._closed)

        # Part C: download_only and disconnected daemons skip shutdown flush
        cfg_dl = SyncConfig(
            **{
                **self._base_config_kwargs(),
                "sync_direction": "download_only",
                "state_db_path": self.base / "dl_state" / "state.db",
            }
        )
        daemon_dl = SyncDaemon(cfg_dl)
        with patch.object(daemon_dl.watcher, "flush_now") as mock_dl_flush:
            daemon_dl.stop()
        mock_dl_flush.assert_not_called()

        cfg_off = SyncConfig(
            **{
                **self._base_config_kwargs(),
                "state_db_path": self.base / "off_state" / "state.db",
            }
        )
        daemon_off = SyncDaemon(cfg_off)
        daemon_off._remote_connected = False
        daemon_off.watcher.record_fs_path(self.local_dir / "Engineering" / "existing.txt")
        with patch.object(daemon_off.watcher, "flush_now") as mock_off_flush:
            daemon_off.stop()
        mock_off_flush.assert_not_called()

    # =========================================================================
    # 4. Bug-Exposing Adversarial Tests for Phase 1 Changes
    # =========================================================================

    def test_bug_dotenv_quoted_value_with_inline_comment_ending_in_same_quote(self) -> None:
        """
        BUG EXPOSURE (config.py:216-228): _parse_raw_dotenv checks `val[0] == val[-1]`
        BEFORE checking for a quoted value followed by an inline `#` comment.
        When a quoted value has a trailing comment that happens to end with the same quote
        (e.g., SYNC_DIRECTION='upload_only' # mode 'push'), val[1:-1] corrupts the value.
        Also fails when there is no whitespace between closing quote and `#`.
        """
        env_file = self.base / "quoted_comments.env"
        env_file.write_text(
            "\n".join(
                [
                    "OWNCLOUD_URL=\"https://cloud.example.com\" # server \"prod\"",
                    "OWNCLOUD_USERNAME='nasuser'#inline-no-space",
                    "OWNCLOUD_PASSWORD='p@ss#word' # rotated '2026'",
                    "SYNC_DIRECTION='upload_only' # mode 'push'",
                    "SYNC_CONFLICT_POLICY=\"keep_both\" # default \"safe\"",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        parsed = SyncConfig._parse_raw_dotenv(env_file)
        self.assertEqual(parsed["OWNCLOUD_URL"], "https://cloud.example.com")
        self.assertEqual(parsed["OWNCLOUD_USERNAME"], "nasuser")
        self.assertEqual(parsed["OWNCLOUD_PASSWORD"], "p@ss#word")
        self.assertEqual(parsed["SYNC_DIRECTION"], "upload_only")
        self.assertEqual(parsed["SYNC_CONFLICT_POLICY"], "keep_both")

    def test_bug_parse_raw_dotenv_explicit_missing_path_falls_back_to_cwd_dotenv(self) -> None:
        """
        BUG EXPOSURE (config.py:193-206): When an explicit dotenv_path is passed to
        _parse_raw_dotenv() and does not exist, candidates still includes Path('.env'),
        silently loading secrets/config from CWD's .env file.
        """
        isolated_cwd = self.base / "cwd_with_dotenv"
        isolated_cwd.mkdir(parents=True, exist_ok=True)
        (isolated_cwd / ".env").write_text(
            "OWNCLOUD_PASSWORD=cwd_secret_should_never_load\n"
            "SYNC_WEBHOOK_PORT=29999\n",
            encoding="utf-8",
        )
        prev_cwd = Path.cwd()
        os.chdir(isolated_cwd)
        try:
            parsed = SyncConfig._parse_raw_dotenv(dotenv_path=self.base / "explicit_missing.env")
        finally:
            os.chdir(prev_cwd)

        self.assertEqual(
            parsed,
            {},
            "Explicit missing dotenv_path silently fell back to CWD .env and loaded its variables!",
        )

    def test_bug_dotenv_dollar_recovery_when_mangled_env_still_contains_literal_dollar(self) -> None:
        """
        BUG EXPOSURE (config.py:252-262): `_get()` gates `$VAR`-mangling recovery behind
        `"$" not in env_val`. If a password has both `$var` and a literal non-var `$`
        (e.g. `$secret$!`), Docker/shell strips `$secret` leaving `$!`. Because `$` is still
        in env_val, `_get()` fails to recover the raw `.env` password even though
        `env_stripped == env_val`.
        """
        env_file = self.base / "multi_dollar.env"
        env_file.write_text(
            "\n".join(
                [
                    "OWNCLOUD_URL=https://owncloud.example.com",
                    "OWNCLOUD_USERNAME=nasuser",
                    "OWNCLOUD_PASSWORD=$secret$!",
                    "SYNC_WEBHOOK_SECRET=pre$tok$!",
                ]
            )
            + "\n",
            encoding="utf-8",
        )
        mangled_env = {
            "OWNCLOUD_URL": "https://owncloud.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "$!",
            "SYNC_WEBHOOK_SECRET": "pre$!",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
        }
        with patch.dict(os.environ, mangled_env, clear=True):
            cfg = SyncConfig.from_env(dotenv_path=env_file)

        self.assertEqual(cfg.password, "$secret$!")
        self.assertEqual(cfg.webhook_secret, "pre$tok$!")

        # An explicit unrelated override that also contains '$' must still win over .env
        override_env = {
            "OWNCLOUD_URL": "https://owncloud.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "$different_override$!",
            "SYNC_WEBHOOK_SECRET": "pre$other$!",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
        }
        with patch.dict(os.environ, override_env, clear=True):
            cfg_override = SyncConfig.from_env(dotenv_path=env_file)

        self.assertEqual(cfg_override.password, "$different_override$!")
        self.assertEqual(cfg_override.webhook_secret, "pre$other$!")

    def test_bug_log_level_non_int_logging_attr_crashes_main_and_invalid_level_not_validated(self) -> None:
        """
        BUG EXPOSURE (config.py:123 & main.py:294-307): `main()` resolves LOG_LEVEL via
        `getattr(logging, ..., logging.INFO)` and `SyncConfig.__post_init__` does not
        validate `log_level`. Setting LOG_LEVEL=BASIC_FORMAT or _STYLES returns a str/dict
        from `logging`, crashing `main()` with an unhandled ValueError/TypeError.
        """
        # 1. SyncConfig should reject invalid log_level values including non-int logging attrs
        for bad_level in ("BASIC_FORMAT", "_STYLES", "NOT_A_REAL_LEVEL"):
            with self.subTest(bad_level=bad_level):
                with self.assertRaises(ValueError):
                    SyncConfig(**{**self._base_config_kwargs(), "log_level": bad_level})

        # 2. main() must not crash with unhandled ValueError/TypeError if env has LOG_LEVEL=BASIC_FORMAT
        #    (should exit cleanly via SystemExit(2) on config validation error)
        env_file = self.base / "bad_log.env"
        env_file.write_text(
            "OWNCLOUD_URL=https://owncloud.example.com\n"
            "OWNCLOUD_USERNAME=nasuser\n"
            "OWNCLOUD_PASSWORD=pw\n"
            "LOG_LEVEL=BASIC_FORMAT\n",
            encoding="utf-8",
        )
        root_logger = logging.getLogger()
        prev_level = root_logger.level
        prev_handlers = list(root_logger.handlers)
        try:
            with (
                patch.dict(
                    os.environ,
                    {
                        "LOG_LEVEL": "BASIC_FORMAT",
                        "SYNC_DOTENV_PATH": str(env_file),
                        "SYNC_LOCAL_DIR": str(self.local_dir),
                        "SYNC_STATE_DB": str(self.state_db_path),
                    },
                    clear=True,
                ),
                self.assertRaises(SystemExit) as exit_ctx,
            ):
                main()
            self.assertEqual(exit_ctx.exception.code, 2)
        finally:
            root_logger.setLevel(prev_level)
            root_logger.handlers[:] = prev_handlers

    def test_bug_daemon_stop_before_run_leaks_http_server_and_calls_discover_endpoints(self) -> None:
        """
        BUG EXPOSURE (main.py:139-157, 250-290): If daemon.stop() runs before daemon.run()
        starts (e.g., cancelled startup or thread scheduling race), stop() marks _cleaned_up=True.
        When run() subsequently executes, it lacks an early `_stop_event.is_set()` check, so it
        starts WebhookAndHealthServer and calls discover_endpoints(), and then finally's
        _cleanup_resources() is a no-op — permanently leaking the bound HTTP server!
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        daemon.stop()
        with patch.object(
            fake_client,
            "discover_endpoints",
            return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
        ) as mock_discover:
            try:
                daemon.run()
                mock_discover.assert_not_called()
                if daemon._http_server is not None:
                    self.assertIsNone(
                        daemon._http_server._server,
                        "LEAK: WebhookAndHealthServer remained bound and running after daemon.run() exited!",
                    )
            finally:
                # Ensure test doesn't leak a socket even when the assertion fails
                if daemon._http_server is not None:
                    daemon._http_server.stop()

    def test_bug_daemon_stop_on_active_run_thread_closes_sqlite_prematurely(self) -> None:
        """
        BUG EXPOSURE (main.py:288): `stop()` checks `or running_thread is threading.current_thread()`
        and calls `_cleanup_resources()` immediately while `run()` is still active on the call stack!
        Calling `daemon.stop()` inside `sync_from_remote()` (on the `run()` thread) closes StateDB
        before `sync_from_remote()` completes, causing sqlite3.ProgrammingError.
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        fake_client.server_put_file("/doc.txt", b"hello")
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        orig_sync = daemon.engine.sync_from_remote
        sync_errors: list[Exception] = []

        def stop_mid_sync_on_same_thread() -> bool:
            daemon.stop()
            # StateDB MUST still be open while run() is actively inside sync_from_remote()
            if daemon.state._closed:
                sync_errors.append(AssertionError("StateDB was closed prematurely during active sync!"))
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
            patch.object(daemon.engine, "sync_from_remote", side_effect=stop_mid_sync_on_same_thread),
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        self.assertEqual(sync_errors, [], f"Same-thread stop() broke active sync: {sync_errors}")
        self.assertTrue((self.local_dir / "doc.txt").is_file())
        self.assertTrue(daemon.state._closed)

    def test_bug_coordinator_loop_runs_reconcile_local_untracked_after_stop_requested(self) -> None:
        """
        BUG EXPOSURE (main.py:216-219): In the coordinator loop recovery path,
        `reconcile_local_untracked()` is NOT guarded by `not self._stop_event.is_set()`.
        If stop is requested during recovery `sync_from_remote()`, the daemon still launches
        a full local tree walk and upload sweep before shutting down.
        """
        cfg = SyncConfig(**{**self._base_config_kwargs(), "root_check_interval_sec": 0.01})
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        calls = 0

        def fail_initial_then_stop_during_recovery() -> bool:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise requests.ConnectionError("transient outage")
            daemon.request_stop()
            return False

        with (
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
            patch.object(daemon.engine, "sync_from_remote", side_effect=fail_initial_then_stop_during_recovery),
            patch.object(daemon.engine, "reconcile_local_untracked") as mock_reconcile,
            patch.object(daemon.watcher, "start"),
            patch.object(daemon.watcher, "stop"),
        ):
            daemon.run()

        mock_reconcile.assert_not_called()

    def test_bug_cleanup_resources_exception_in_earlier_step_leaks_client_and_state(self) -> None:
        """
        BUG EXPOSURE (main.py:258-278): `_cleanup_resources()` has no per-step exception
        isolation. If `_http_server.stop()` or `watcher.stop()` raises, `client.close()` and
        `state.close()` are skipped permanently because `_cleaned_up` was already set to True.
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        daemon._http_server = MagicMock()
        daemon._http_server.stop.side_effect = RuntimeError("http shutdown boom")

        try:
            with patch.object(daemon.client, "close", wraps=daemon.client.close) as mock_client_close:
                try:
                    daemon.stop()
                except RuntimeError:
                    pass
                mock_client_close.assert_called_once()
                self.assertTrue(
                    daemon.state._closed,
                    "StateDB was leaked because an earlier cleanup step raised RuntimeError!",
                )
        finally:
            daemon.client.close()
            daemon.state.close()

    def test_bug_cleanup_resources_stops_watcher_before_flushing_pending_events(self) -> None:
        """
        BUG EXPOSURE (main.py:262-276): `_cleanup_resources()` calls `watcher.flush_now()`
        BEFORE `watcher.stop()`, leaving the observer/worker active during flush. Events
        arriving while `flush_now()` runs (or just before `watcher.stop()`) are dropped.
        Stopping the watcher first ensures zero concurrency and flushes all buffered events.
        """
        cfg = SyncConfig(**{**self._base_config_kwargs(), "local_debounce_sec": 30.0})
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)
        daemon.watcher.engine = daemon.engine

        daemon.engine.sync_from_remote()
        call_order: list[str] = []
        p = self.local_dir / "pending.txt"
        p.write_bytes(b"data")
        daemon.watcher.record_fs_path(p)

        orig_stop = daemon.watcher.stop
        orig_flush = daemon.watcher.flush_now

        def tracked_stop() -> None:
            call_order.append("watcher.stop")
            orig_stop()

        def tracked_flush() -> int:
            call_order.append("watcher.flush_now")
            return orig_flush()

        with (
            patch.object(daemon.watcher, "stop", side_effect=tracked_stop),
            patch.object(daemon.watcher, "flush_now", side_effect=tracked_flush),
        ):
            daemon.stop()

        self.assertIn("/pending.txt", fake_client.nodes)
        self.assertEqual(
            call_order,
            ["watcher.stop", "watcher.flush_now"],
            f"watcher.flush_now() ran before watcher.stop() ({call_order}), leaving an event-drop race window!",
        )

    def test_bug_request_stop_deadlocks_if_signal_interrupts_remote_wake_event_lock(self) -> None:
        """
        BUG EXPOSURE (main.py:245-248, 311-313): `request_stop()` claims to avoid acquiring
        locks so it is async-signal-safe, but calls `threading.Event.set()` on `_remote_wake_event`,
        which acquires the non-reentrant `_remote_wake_event._cond._lock` also acquired by the
        main thread in `run()` (`_remote_wake_event.clear()` / `.wait()`).
        If SIGTERM interrupts the main thread while that lock is held, `request_stop()` deadlocks.
        """
        script = (
            "import tempfile\n"
            "from pathlib import Path\n"
            "from owncloud_sync.config import SyncConfig\n"
            "from owncloud_sync.main import SyncDaemon\n"
            "with tempfile.TemporaryDirectory() as td:\n"
            "    base = Path(td)\n"
            "    cfg = SyncConfig(\n"
            "        owncloud_url='https://owncloud.example.com',\n"
            "        username='u', password='p',\n"
            "        local_dir=base / 'sync', state_db_path=base / 'state.db',\n"
            "    )\n"
            "    d = SyncDaemon(cfg)\n"
            "    try:\n"
            "        cond = getattr(d._remote_wake_event, '_cond', None)\n"
            "        if cond is not None:\n"
            "            with cond:\n"
            "                d.request_stop()\n"
            "        else:\n"
            "            d.request_stop()\n"
            "        assert d._stop_event.is_set()\n"
            "    finally:\n"
            "        d.client.close()\n"
            "        d.state.close()\n"
        )
        env = dict(os.environ)
        env["PYTHONPATH"] = str(PROJECT_ROOT / "src")
        try:
            res = subprocess.run(
                [sys.executable, "-c", script],
                env=env,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
        except subprocess.TimeoutExpired:
            self.fail(
                "DEADLOCK: SyncDaemon.request_stop() deadlocked when called on the same thread "
                "holding _remote_wake_event._cond (simulating SIGTERM during _remote_wake_event.clear())."
            )
        self.assertEqual(res.returncode, 0, msg=res.stderr)

    def test_signal_safe_event_semantics_bounded_queue_and_signal_during_clear(self) -> None:
        """
        Verify _SignalSafeEvent:
        1. wait(timeout=0) and timed wait return False when unset, True immediately when set.
        2. Cross-thread set() wakes a blocked waiter promptly.
        3. Repeated set() calls do not grow the internal queue unboundedly.
        4. Re-entrant set() invoked during clear() (simulating a signal interrupting clear())
           never deadlocks and preserves the wakeup for the next wait().
        """
        ev = _SignalSafeEvent()
        self.assertFalse(ev.is_set())
        self.assertFalse(ev.wait(timeout=0))

        t0 = time.monotonic()
        self.assertFalse(ev.wait(timeout=0.05))
        self.assertGreaterEqual(time.monotonic() - t0, 0.03)

        # Repeated set() calls keep queue bounded
        for _ in range(500):
            ev.set()
        self.assertTrue(ev.is_set())
        self.assertLessEqual(ev._queue.qsize(), 2)
        self.assertTrue(ev.wait(timeout=0))
        self.assertTrue(ev.wait(timeout=1.0))

        ev.clear()
        self.assertFalse(ev.is_set())
        self.assertTrue(ev._queue.empty())

        # Cross-thread wakeup
        def trigger_soon() -> None:
            time.sleep(0.05)
            ev.set()

        t = threading.Thread(target=trigger_soon, daemon=True)
        t.start()
        t_start = time.monotonic()
        self.assertTrue(ev.wait(timeout=3.0))
        self.assertLess(time.monotonic() - t_start, 1.5)
        t.join(timeout=2.0)

        # Simulate a signal handler calling ev.set() mid-way through ev.clear()'s queue drain.
        # (_queue.SimpleQueue is a C extension type with read-only methods, so wrap ev._queue.)
        ev.set()
        orig_queue = ev._queue
        injected = False

        class _ReentryQueueProxy:
            def put_nowait(self, item: None) -> None:
                orig_queue.put_nowait(item)

            def empty(self) -> bool:
                return orig_queue.empty()

            def qsize(self) -> int:
                return orig_queue.qsize()

            def get(self, timeout: float | None = None) -> None:
                return orig_queue.get(timeout=timeout)

            def get_nowait(self) -> None:
                nonlocal injected
                val = orig_queue.get_nowait()
                if not injected:
                    injected = True
                    ev.set()
                return val

        ev._queue = _ReentryQueueProxy()  # type: ignore[assignment]
        try:
            ev.clear()
        finally:
            ev._queue = orig_queue
        self.assertTrue(ev.is_set())
        self.assertTrue(ev.wait(timeout=0.05))

    def test_bug_run_stop_toctou_race_before_running_thread_assigned_leaks_http_server(self) -> None:
        """
        BUG EXPOSURE (main.py:183-186): `run()` checks `self._stop_event.is_set()` BEFORE
        assigning `self._running_thread = threading.current_thread()`. If another thread calls
        `daemon.stop()` in the window between line 183 returning False and line 186 executing,
        `stop()` sees `_running_thread is None`, runs `_cleanup_resources()` (`_cleaned_up=True`),
        and then `run()` starts `WebhookAndHealthServer` whose cleanup is skipped in `finally:`!
        Setting `self._running_thread` BEFORE checking `self._stop_event.is_set()` eliminates the race.
        """
        cfg = SyncConfig(**self._base_config_kwargs())
        daemon = SyncDaemon(cfg)
        fake_client = FakeOwnCloudWebDAVClient(cfg)
        daemon.client.close()
        daemon.client = fake_client
        daemon.engine = SyncEngine(cfg, daemon.state, fake_client)

        orig_is_set = daemon._stop_event.is_set
        raced = False

        def is_set_with_concurrent_stop_race() -> bool:
            nonlocal raced
            if not raced:
                raced = True
                # Simulate another thread calling daemon.stop() right as run() checks _stop_event
                daemon.stop()
                return False
            return orig_is_set()

        with (
            patch.object(daemon._stop_event, "is_set", side_effect=is_set_with_concurrent_stop_race),
            patch.object(
                fake_client,
                "discover_endpoints",
                return_value=ServerCapabilities(server_product="oCIS", version_string="5.0"),
            ),
        ):
            try:
                daemon.run()
                if daemon._http_server is not None:
                    self.assertIsNone(
                        daemon._http_server._server,
                        "LEAK: WebhookAndHealthServer remained bound after run()/stop() startup race!",
                    )
            finally:
                if daemon._http_server is not None:
                    daemon._http_server.stop()


if __name__ == "__main__":
    unittest.main()
