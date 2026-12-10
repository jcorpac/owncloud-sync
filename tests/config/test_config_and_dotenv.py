from __future__ import annotations

import os
import unittest
from pathlib import Path
from unittest.mock import patch

from owncloud_sync.config import SyncConfig
from tests._fixtures import SeededEngineTestCase, SyncEngineTestCase, TempDirTestCase
from tests._helpers import PROJECT_ROOT


class ConfigAndDotenvTempDirTest(TempDirTestCase):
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

    def test_sync_config_post_init_normalizes_all_aliases_and_rejects_invalid(self) -> None:
        alias_expectations = [
            ("", "two_way", True, True),
            ("   ", "two_way", True, True),
            ("two_way", "two_way", True, True),
            ("two-way", "two_way", True, True),
            ("twoway", "two_way", True, True),
            ("2way", "two_way", True, True),
            ("2-way", "two_way", True, True),
            ("bidirectional", "two_way", True, True),
            ("BI-DIRECTIONAL", "two_way", True, True),
            ("both", "two_way", True, True),
            ("download_only", "download_only", True, False),
            ("download-only", "download_only", True, False),
            ("download", "download_only", True, False),
            ("one_way", "download_only", True, False),
            ("one-way", "download_only", True, False),
            ("oneway", "download_only", True, False),
            ("1way", "download_only", True, False),
            ("1-way", "download_only", True, False),
            ("one_way_download", "download_only", True, False),
            ("one-way-download", "download_only", True, False),
            ("remote_to_local", "download_only", True, False),
            ("remote-to-local", "download_only", True, False),
            ("pull", "download_only", True, False),
            ("pull_only", "download_only", True, False),
            ("pull-only", "download_only", True, False),
            ("upload_only", "upload_only", False, True),
            ("upload-only", "upload_only", False, True),
            ("upload", "upload_only", False, True),
            ("one_way_upload", "upload_only", False, True),
            ("one-way-upload", "upload_only", False, True),
            ("local_to_remote", "upload_only", False, True),
            ("  LOCAL-TO-REMOTE  ", "upload_only", False, True),
            ("push", "upload_only", False, True),
            ("push_only", "upload_only", False, True),
            ("push-only", "upload_only", False, True),
        ]
        for raw, expected, allow_down, allow_up in alias_expectations:
            with self.subTest(raw=raw):
                cfg = SyncConfig(
                    owncloud_url="https://ocis.example.com",
                    username="nasuser",
                    password="pw",
                    local_dir=self.local_dir,
                    state_db_path=self.state_db_path,
                    sync_direction=raw,
                )
                self.assertEqual(cfg.sync_direction, expected)
                self.assertEqual(cfg.allows_remote_to_local, allow_down)
                self.assertEqual(cfg.allows_local_to_remote, allow_up)

        for bad_value in ("mirror", "read_only", "two way", "none"):
            with self.subTest(bad_value=bad_value):
                with self.assertRaises(ValueError):
                    SyncConfig(
                        owncloud_url="https://ocis.example.com",
                        username="nasuser",
                        password="pw",
                        local_dir=self.local_dir,
                        state_db_path=self.state_db_path,
                        sync_direction=bad_value,
                    )

    def test_from_env_dotenv_and_os_environ_precedence_for_sync_direction_and_mode(self) -> None:
        empty_dotenv = self.base / "empty.env"
        empty_dotenv.write_text("", encoding="utf-8")

        base_env = {
            "OWNCLOUD_URL": "https://ocis.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
            "SYNC_DOTENV_PATH": str(empty_dotenv),
        }

        # Empty SYNC_DIRECTION in os.environ falls back to SYNC_MODE
        with patch.dict(
            os.environ,
            {**base_env, "SYNC_DIRECTION": "   ", "SYNC_MODE": "upload_only"},
            clear=True,
        ):
            cfg = SyncConfig.from_env()
            self.assertEqual(cfg.sync_direction, "upload_only")

        # os.environ SYNC_DIRECTION overrides .env SYNC_DIRECTION and .env SYNC_MODE
        dotenv_dl = self.base / "dl.env"
        dotenv_dl.write_text(
            "OWNCLOUD_URL='https://ocis.example.com'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='pw'\n"
            "SYNC_DIRECTION='download_only'\n"
            "SYNC_MODE='two_way'\n",
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {"SYNC_DIRECTION": "local_to_remote"},
            clear=True,
        ):
            cfg_override = SyncConfig.from_env(dotenv_path=dotenv_dl)
            self.assertEqual(cfg_override.sync_direction, "upload_only")

        # .env SYNC_DIRECTION takes precedence over os.environ SYNC_MODE when os.environ SYNC_DIRECTION unset
        with patch.dict(
            os.environ,
            {"SYNC_MODE": "upload_only"},
            clear=True,
        ):
            cfg_dotenv_dir = SyncConfig.from_env(dotenv_path=dotenv_dl)
            self.assertEqual(cfg_dotenv_dir.sync_direction, "download_only")

        # .env SYNC_MODE fallback works when SYNC_DIRECTION is omitted in both .env and os.environ
        dotenv_mode_only = self.base / "mode_only.env"
        dotenv_mode_only.write_text(
            "OWNCLOUD_URL='https://ocis.example.com'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='pw'\n"
            "SYNC_MODE='upload_only'\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg_dotenv_mode = SyncConfig.from_env(dotenv_path=dotenv_mode_only)
            self.assertEqual(cfg_dotenv_mode.sync_direction, "upload_only")


class ConfigAndDotenvEngineTest(SyncEngineTestCase):
    def test_mass_deletion_config_validation_and_env_loading(self) -> None:
        base_kwargs = dict(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        for bad_ratio in (-0.1, 1.01, float("nan"), float("inf"), True):
            with self.assertRaisesRegex(ValueError, "SYNC_MAX_REMOTE_DELETE_RATIO"):
                SyncConfig(**base_kwargs, max_remote_delete_ratio=bad_ratio)
        for bad_min in (0, -5, 1.5, True):
            with self.assertRaisesRegex(ValueError, "SYNC_MIN_FILES_FOR_DELETE_GUARD"):
                SyncConfig(**base_kwargs, min_tracked_files_for_delete_guard=bad_min)

        env_file = self.base / "guard.env"
        env_file.write_text(
            "OWNCLOUD_URL=https://owncloud.example.com\n"
            "OWNCLOUD_USERNAME=u\n"
            "OWNCLOUD_PASSWORD=p\n"
            "SYNC_MAX_REMOTE_DELETE_RATIO=0.25\n"
            "SYNC_MIN_FILES_FOR_DELETE_GUARD=10\n",
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg = SyncConfig.from_env(dotenv_path=env_file)
        self.assertEqual(cfg.max_remote_delete_ratio, 0.25)
        self.assertEqual(cfg.min_tracked_files_for_delete_guard, 10)

    def test_upload_chunk_size_config_validation_and_env_loading(self) -> None:
        base_kwargs = dict(
            owncloud_url="https://owncloud.example.com",
            username="u",
            password="p",
            local_dir=self.local_dir,
            state_db_path=self.state_db_path,
        )
        for bad in (-1, -100, 1.5, True, False):
            with self.assertRaisesRegex(ValueError, "SYNC_UPLOAD_CHUNK_SIZE_MB"):
                SyncConfig(**base_kwargs, upload_chunk_size_mb=bad)  # type: ignore[arg-type]

        cfg_zero = SyncConfig(**base_kwargs, upload_chunk_size_mb=0)
        self.assertEqual(cfg_zero.upload_chunk_size_bytes, 0)

        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg_example = SyncConfig.from_env(dotenv_path=PROJECT_ROOT / ".env.example")
        self.assertEqual(cfg_example.upload_chunk_size_mb, 50)
        self.assertEqual(cfg_example.upload_chunk_size_bytes, 50 * 1024 * 1024)

    def test_config_local_reconcile_interval_validation_and_env_loading(self) -> None:
        self.assertEqual(self.config.local_reconcile_interval_sec, 0.0)
        for bad in (-1.0, float("nan"), float("inf"), True, False):
            with self.assertRaises(ValueError):
                SyncConfig(
                    owncloud_url="https://owncloud.example.com",
                    username="u",
                    password="p",
                    local_dir=self.local_dir,
                    state_db_path=self.state_db_path,
                    local_reconcile_interval_sec=bad,  # type: ignore[arg-type]
                )
        with patch.dict(os.environ, {}, clear=True):
            cfg = SyncConfig.from_env(dotenv_path=PROJECT_ROOT / ".env.example")
        self.assertEqual(cfg.local_reconcile_interval_sec, 0.0)

        with patch.dict(
            os.environ,
            {
                "OWNCLOUD_URL": "https://owncloud.example.com",
                "OWNCLOUD_USERNAME": "u",
                "OWNCLOUD_PASSWORD": "p",
                "SYNC_LOCAL_DIR": str(self.local_dir),
                "SYNC_STATE_DB": str(self.state_db_path),
                "SYNC_LOCAL_RECONCILE_INTERVAL_SEC": "1800",
            },
            clear=True,
        ):
            cfg2 = SyncConfig.from_env(dotenv_path=self.base / "missing.env")
        self.assertEqual(cfg2.local_reconcile_interval_sec, 1800.0)


class ConfigAndDotenvSeededTest(SeededEngineTestCase):
    def test_config_from_env_and_url_helpers(self) -> None:
        env = {
            "OWNCLOUD_URL": "https://cloud.example.com/remote.php/dav/files/alice/",
            "OWNCLOUD_USERNAME": "alice",
            "OWNCLOUD_PASSWORD": "pw",
            "OWNCLOUD_REMOTE_PATH": "Backups\\NAS/",
            "SYNC_CONFLICT_POLICY": "remote_wins",
            "SYNC_IGNORE_PATTERNS": "*.bak, temp_*",
        }
        with patch.dict(os.environ, env, clear=True):
            cfg = SyncConfig.from_env()
            self.assertEqual(cfg.server_base_url(), "https://cloud.example.com")
            self.assertEqual(
                cfg.webdav_root_url(),
                "https://cloud.example.com/remote.php/dav/files/alice/Backups/NAS",
            )
            self.assertEqual(cfg.conflict_policy, "remote_wins")
            self.assertTrue(cfg.is_ignored("/folder/file.bak"))
            self.assertTrue(cfg.is_ignored("/temp_dir/a.txt"))

    def test_credentials_not_exposed_in_config_repr_or_str(self) -> None:
        """
        Credentials skill audit: SyncConfig repr() and str() must never leak
        OWNCLOUD_PASSWORD or SYNC_WEBHOOK_SECRET in plaintext.
        """
        rendered_repr = repr(self.config)
        rendered_str = str(self.config)
        self.assertNotIn(
            "super_secret_password_123",
            rendered_repr,
            "OWNCLOUD_PASSWORD leaked in repr(SyncConfig)!",
        )
        self.assertNotIn(
            "super_secret_password_123",
            rendered_str,
            "OWNCLOUD_PASSWORD leaked in str(SyncConfig)!",
        )
        self.assertNotIn(
            "my_webhook_secret_token_456",
            rendered_repr,
            "SYNC_WEBHOOK_SECRET leaked in repr(SyncConfig)!",
        )

    def test_parse_raw_dotenv_preserves_dollar_signs_in_urls_and_passwords(self) -> None:
        """
        Verify SyncConfig.from_env(dotenv_path=...) reads raw .env values literally
        (both unquoted and single-quoted) without expanding '$VAR', recovers '$'
        even when os.environ was mangled by Docker Compose, and percent-encodes '$' -> '%24'
        in webdav_root_url() without double-encoding existing '%24'.
        """
        raw_space_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555$a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        )
        encoded_space_url = (
            "https://ocis.example.com/dav/spaces/"
            "11111111-2222-3333-4444-555555555555%24a1b2c3d4-e5f6-7890-abcd-ef1234567890"
        )

        # 1. Unquoted .env file while os.environ has Docker-Compose-mangled values
        dotenv_unquoted = Path(self.tmp_dir.name) / "unquoted.env"
        dotenv_unquoted.write_text(
            f"OWNCLOUD_URL={raw_space_url}\n"
            "OWNCLOUD_USERNAME=nasuser\n"
            "OWNCLOUD_PASSWORD=p@ss$w0rd$123\n",
            encoding="utf-8",
        )
        mangled_env = {
            "OWNCLOUD_URL": "https://ocis.example.com/dav/spaces/11111111-2222-3333-4444-555555555555-e5f6-7890-abcd-ef1234567890",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "p@ss",
        }
        with patch.dict(os.environ, mangled_env, clear=True):
            cfg1 = SyncConfig.from_env(dotenv_path=dotenv_unquoted)
            self.assertEqual(cfg1.owncloud_url, raw_space_url)
            self.assertEqual(cfg1.password, "p@ss$w0rd$123")
            self.assertEqual(cfg1.webdav_root_url(), encoded_space_url)

        # 2. Single-quoted .env file and already-percent-encoded '%24' URL (no double encoding)
        dotenv_quoted = Path(self.tmp_dir.name) / "quoted.env"
        dotenv_quoted.write_text(
            f"OWNCLOUD_URL='{encoded_space_url}'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='p@ss$$w0rd$123'\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg2 = SyncConfig.from_env(dotenv_path=dotenv_quoted)
            self.assertEqual(cfg2.password, "p@ss$w0rd$123")
            self.assertEqual(cfg2.webdav_root_url(), encoded_space_url)

        # 3. Export prefix, '=' inside values (e.g. base64/query tokens), and comments
        dotenv_complex = Path(self.tmp_dir.name) / "complex.env"
        dotenv_complex.write_text(
            "# Comment line\n"
            f"export OWNCLOUD_URL='{raw_space_url}'\n"
            "export OWNCLOUD_USERNAME=\"nasuser\"\n"
            "OWNCLOUD_PASSWORD='tok=en==with$dollar='\n"
            "SYNC_WEBHOOK_SECRET=sec=ret==1\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg3 = SyncConfig.from_env(dotenv_path=dotenv_complex)
            self.assertEqual(cfg3.owncloud_url, raw_space_url)
            self.assertEqual(cfg3.username, "nasuser")
            self.assertEqual(cfg3.password, "tok=en==with$dollar=")
            self.assertEqual(cfg3.webhook_secret, "sec=ret==1")

        # 4. If os.environ explicitly sets an unrelated URL (not a $-mangled prefix of .env),
        # os.environ should be respected rather than silently overwritten by .env
        unrelated_env = {
            "OWNCLOUD_URL": "https://unrelated-override.example.com",
            "OWNCLOUD_USERNAME": "override_user",
            "OWNCLOUD_PASSWORD": "override_password",
        }
        with patch.dict(os.environ, unrelated_env, clear=True):
            cfg4 = SyncConfig.from_env(dotenv_path=dotenv_unquoted)
            self.assertEqual(
                cfg4.owncloud_url,
                "https://unrelated-override.example.com",
                "Explicit unrelated OWNCLOUD_URL in os.environ was overwritten by .env simply because .env had '$'!",
            )

    def test_sync_direction_env_parsing_and_validation(self) -> None:
        """Verify SYNC_DIRECTION (and SYNC_MODE fallback) parsing, aliases, and invalid value handling."""
        empty_dotenv = Path(self.tmp_dir.name) / "empty.env"
        empty_dotenv.write_text("", encoding="utf-8")
        base_env = {
            "OWNCLOUD_URL": "https://ocis.example.com",
            "OWNCLOUD_USERNAME": "nasuser",
            "OWNCLOUD_PASSWORD": "pw",
            "SYNC_LOCAL_DIR": str(self.local_dir),
            "SYNC_STATE_DB": str(self.state_db_path),
            "SYNC_DOTENV_PATH": str(empty_dotenv),
        }

        with patch.dict(os.environ, base_env, clear=True):
            cfg_default = SyncConfig.from_env()
            self.assertEqual(cfg_default.sync_direction, "two_way")
            self.assertTrue(cfg_default.allows_remote_to_local)
            self.assertTrue(cfg_default.allows_local_to_remote)

        cases = [
            ("two_way", "two_way", True, True),
            ("bidirectional", "two_way", True, True),
            ("download_only", "download_only", True, False),
            ("one_way", "download_only", True, False),
            ("one-way", "download_only", True, False),
            ("remote_to_local", "download_only", True, False),
            ("pull", "download_only", True, False),
            ("upload_only", "upload_only", False, True),
            ("local_to_remote", "upload_only", False, True),
            ("push", "upload_only", False, True),
        ]
        for raw, expected, allow_down, allow_up in cases:
            with self.subTest(raw=raw):
                with patch.dict(os.environ, {**base_env, "SYNC_DIRECTION": raw}, clear=True):
                    cfg = SyncConfig.from_env()
                    self.assertEqual(cfg.sync_direction, expected)
                    self.assertEqual(cfg.allows_remote_to_local, allow_down)
                    self.assertEqual(cfg.allows_local_to_remote, allow_up)

        with patch.dict(os.environ, {**base_env, "SYNC_MODE": "one_way"}, clear=True):
            cfg_mode = SyncConfig.from_env()
            self.assertEqual(cfg_mode.sync_direction, "download_only")

        with patch.dict(
            os.environ,
            {**base_env, "SYNC_DIRECTION": "upload_only", "SYNC_MODE": "download_only"},
            clear=True,
        ):
            cfg_precedence = SyncConfig.from_env()
            self.assertEqual(cfg_precedence.sync_direction, "upload_only")

        with patch.dict(os.environ, {**base_env, "SYNC_DIRECTION": "invalid_dir"}, clear=True):
            with self.assertRaises(ValueError):
                SyncConfig.from_env()

        # .env parsing test
        dotenv_file = Path(self.tmp_dir.name) / "direction.env"
        dotenv_file.write_text(
            "OWNCLOUD_URL='https://ocis.example.com'\n"
            "OWNCLOUD_USERNAME='nasuser'\n"
            "OWNCLOUD_PASSWORD='pw'\n"
            "SYNC_DIRECTION='download_only'\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {}, clear=True):
            cfg_dotenv = SyncConfig.from_env(dotenv_path=dotenv_file)
            self.assertEqual(cfg_dotenv.sync_direction, "download_only")


if __name__ == "__main__":
    unittest.main()
