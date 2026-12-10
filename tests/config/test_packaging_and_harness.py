from __future__ import annotations

import ast
import json
import os
import re
import sqlite3
import sys
try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]
import unittest
from unittest.mock import patch

from owncloud_sync.config import SyncConfig
from owncloud_sync.engine import SyncEngine
from owncloud_sync.push_listener import WebhookAndHealthServer
from owncloud_sync.state import StateDB
from tests._fakes import FakeOwnCloudWebDAVClient
from tests._fixtures import Phase2SecretEngineTestCase, SeededEngineTestCase, SyncEngineTestCase, TempDirTestCase
from tests._helpers import PROJECT_ROOT, urlopen_local


class PackagingAndHarnessTempDirTest(TempDirTestCase):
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

    def test_all_third_party_imports_in_src_are_declared_in_pyproject_and_requirements(self) -> None:
        pyproject = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        declared = {
            dep.split(">=")[0].split("==")[0].split("<")[0].strip().lower()
            for dep in pyproject["project"]["dependencies"]
        }
        req_declared = {
            line.split("#", 1)[0].split(">=")[0].split("==")[0].split("<")[0].strip().lower()
            for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.split("#", 1)[0].strip()
        }
        self.assertEqual(declared, req_declared)

        import_to_dist = {
            "requests": "requests",
            "watchdog": "watchdog",
            "websocket": "websocket-client",
        }
        import sys as _sys

        stdlib_names = getattr(_sys, "stdlib_module_names", set())
        third_party_imports: set[str] = set()
        for py_file in (PROJECT_ROOT / "src" / "owncloud_sync").glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".", 1)[0]
                        if top not in stdlib_names and top != "owncloud_sync":
                            third_party_imports.add(top)
                elif isinstance(node, ast.ImportFrom):
                    if node.level == 0 and node.module:
                        top = node.module.split(".", 1)[0]
                        if top not in stdlib_names and top != "owncloud_sync":
                            third_party_imports.add(top)

        for mod in third_party_imports:
            self.assertIn(
                mod,
                import_to_dist,
                f"Unexpected third-party import {mod!r} in src/owncloud_sync/",
            )
            self.assertIn(import_to_dist[mod], declared)


class PackagingAndHarnessPhase2SecretTest(Phase2SecretEngineTestCase):
    def test_dotenv_example_and_stats_credentials_hygiene_for_phase2(self) -> None:
        env_example = PROJECT_ROOT / ".env.example"
        with patch.dict(
            os.environ,
            {"SYNC_LOCAL_DIR": str(self.local_dir), "SYNC_STATE_DB": str(self.state_db_path)},
            clear=True,
        ):
            cfg = SyncConfig.from_env(dotenv_path=env_example)
        self.assertEqual(cfg.max_remote_delete_ratio, 0.5)
        self.assertEqual(cfg.min_tracked_files_for_delete_guard, 20)

        # /stats and StateDB must never expose secrets
        self.client.server_put_file("/Docs/item.txt", b"ok")
        self.engine.sync_from_remote()
        server = WebhookAndHealthServer(self.config, self.engine, on_trigger=lambda _: None)
        server.start()
        try:
            assert server._server is not None
            with urlopen_local(
                f"http://127.0.0.1:{server._server.server_port}/stats", timeout=5
            ) as resp:
                body = resp.read().decode("utf-8")
            self.assertNotIn("ultra_secret_pw_phase2", body)
            self.assertNotIn("ultra_secret_hook_phase2", body)
            self.assertNotIn("1111-secret-space", body)
            json.loads(body)
        finally:
            server.stop()

        conn = sqlite3.connect(str(self.state_db_path))
        try:
            dump = repr(conn.execute("SELECT * FROM sync_state").fetchall())
        finally:
            conn.close()
        self.assertNotIn("ultra_secret_pw_phase2", dump)
        self.assertNotIn("ultra_secret_hook_phase2", dump)


class PackagingAndHarnessEngineTest(SyncEngineTestCase):
    def test_packaging_runtime_imports_match_pyproject_and_requirements(self) -> None:
        stdlib = sys.stdlib_module_names
        pkg_dir = PROJECT_ROOT / "src" / "owncloud_sync"
        third_party: set[str] = set()
        for py_file in pkg_dir.glob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top not in stdlib and top != "owncloud_sync":
                            third_party.add(top)
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    top = node.module.split(".")[0]
                    if top not in stdlib and top != "owncloud_sync":
                        third_party.add(top)

        import_to_dist = {
            "requests": "requests",
            "watchdog": "watchdog",
            "websocket": "websocket-client",
        }
        pyproject_text = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        req_text = (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8")
        for mod in third_party:
            self.assertIn(mod, import_to_dist, f"Unexpected third-party import: {mod}")
            dist = import_to_dist[mod]
            self.assertIn(dist, pyproject_text)
            self.assertIn(dist, req_text)


class PackagingAndHarnessSeededTest(SeededEngineTestCase):
    def test_env_example_contains_only_placeholders_and_no_live_secrets(self) -> None:
        """
        Credentials skill audit: .env.example must exist, document required variables,
        and contain only safe placeholder values.
        """
        env_example = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
        self.assertIn("OWNCLOUD_URL='https://cloud.example.com'", env_example)
        self.assertIn("OWNCLOUD_USERNAME='your_username'", env_example)
        self.assertIn("OWNCLOUD_PASSWORD='your_password_or_app_token'", env_example)
        self.assertIn("SYNC_WEBHOOK_PORT=18080", env_example)

    def test_webhook_port_default_18080_and_consistent_container_config(self) -> None:
        """
        Verify SYNC_WEBHOOK_PORT defaults to 18080 (avoiding Synology NAS port 8080 conflicts),
        supports custom overrides via SyncConfig.from_env(), and is consistently parameterized
        across Dockerfile and docker-compose.yml.
        """
        self.assertEqual(self.config.webhook_port, 18080)

        base_env = {
            "OWNCLOUD_URL": "https://cloud.example.com",
            "OWNCLOUD_USERNAME": "alice",
            "OWNCLOUD_PASSWORD": "pw",
        }
        with patch.dict(os.environ, base_env, clear=True):
            cfg_default = SyncConfig.from_env()
            self.assertEqual(cfg_default.webhook_port, 18080)

        with patch.dict(os.environ, {**base_env, "SYNC_WEBHOOK_PORT": "28080"}, clear=True):
            cfg_custom = SyncConfig.from_env()
            self.assertEqual(cfg_custom.webhook_port, 28080)

        compose_text = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn('"${SYNC_WEBHOOK_PORT:-18080}:${SYNC_WEBHOOK_PORT:-18080}"', compose_text)

        dockerfile_text = (PROJECT_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("SYNC_WEBHOOK_PORT=18080", dockerfile_text)
        self.assertIn("EXPOSE 18080", dockerfile_text)
        self.assertIn("http://127.0.0.1:${SYNC_WEBHOOK_PORT:-18080}/health", dockerfile_text)

    def test_pyproject_toml_and_requirements_txt_dependencies_in_sync(self) -> None:
        """
        Dependency management audit: pyproject.toml and requirements.txt must
        declare the exact same runtime dependencies so Docker layer caching and
        package metadata never drift.
        """
        pyproject_data = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        pyproject_deps = sorted(
            re.sub(r"\s+", "", dep)
            for dep in pyproject_data["project"]["dependencies"]
        )
        req_lines = [
            re.sub(r"\s+", "", line.split("#", 1)[0])
            for line in (PROJECT_ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
        ]
        req_deps = sorted(line for line in req_lines if line)
        self.assertEqual(pyproject_deps, req_deps)


if __name__ == "__main__":
    unittest.main()
