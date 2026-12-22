"""
Tests for the pure parts of install.py (no packages are installed, nothing is changed).

    python3 tests/test_installer.py
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import install  # noqa: E402


class MongoConfigTests(unittest.TestCase):
    def test_default_config_gets_authorization(self):
        text = "storage:\n  dbPath: /var/lib/mongodb\n\n#security:\n\nnet:\n  port: 27017\n"
        out = install.enable_mongod_auth(text)
        self.assertIn("security:\n  authorization: enabled", out)
        self.assertIn("dbPath: /var/lib/mongodb", out)
        self.assertEqual(install.enable_mongod_auth(out), out)               # running it twice changes nothing

    def test_existing_security_sections(self):
        self.assertIn("authorization: enabled", install.enable_mongod_auth("security:\n  authorization: disabled\n"))
        self.assertNotIn("disabled", install.enable_mongod_auth("security:\n  authorization: disabled\n"))
        self.assertEqual(install.enable_mongod_auth("security:\n  authorization: enabled\n"), "security:\n  authorization: enabled\n")
        self.assertEqual(install.enable_mongod_auth("security:\nnet:\n  port: 1\n").count("authorization"), 1)

    def test_uri_quotes_special_characters(self):
        uri = install.build_mongo_uri("wt", "p@ss/w:rd#?")
        parsed = urllib.parse.urlparse(uri)
        self.assertEqual((parsed.hostname, parsed.port), ("127.0.0.1", 27017))
        self.assertEqual(urllib.parse.unquote(parsed.password), "p@ss/w:rd#?")
        self.assertIn("authSource=admin", uri)

    def test_repository_choice(self):
        with mock.patch.object(install, "cpu_arch", return_value="amd64"):
            line, version, key = install.mongo_repo_line("ubuntu", "jammy")
            self.assertIn("repo.mongodb.org/apt/ubuntu jammy/mongodb-org/8.0 multiverse", line)
            self.assertTrue(key.endswith("server-8.0.asc"))
            self.assertIn("debian bookworm/mongodb-org/8.0 main", install.mongo_repo_line("debian", "bookworm")[0])
            self.assertEqual(install.mongo_repo_line("ubuntu", "focal")[1], "7.0")
            self.assertIsNone(install.mongo_repo_line("fedora", "40"))


class SystemTests(unittest.TestCase):
    def test_ports(self):
        s = socket.socket()
        s.bind(("0.0.0.0", 0)); s.listen(1)
        busy = s.getsockname()[1]
        self.assertFalse(install.port_is_free("0.0.0.0", busy))
        suggestion = install.next_free_port("0.0.0.0", busy)
        self.assertTrue(suggestion > busy and install.port_is_free("0.0.0.0", suggestion))
        s.close()
        self.assertTrue(install.port_is_free("0.0.0.0", busy))

    def test_find_tool_looks_beyond_path(self):
        tmp = tempfile.mkdtemp()
        tool = os.path.join(tmp, "my-fake-tool")
        with open(tool, "w") as f:
            f.write("#!/bin/sh\n")
        os.chmod(tool, 0o755)
        self.assertIsNone(install.find_tool("my-fake-tool"))
        with mock.patch.object(install, "EXTRA_BIN_DIRS", [tmp]):
            self.assertEqual(install.find_tool("my-fake-tool"), tool)
        self.assertIsNotNone(install.find_tool("sh"))

    def test_local_ip_and_arch(self):
        self.assertRegex(install.local_ip(), r"^\d+\.\d+\.\d+\.\d+$")
        with mock.patch("os.uname") as uname:
            uname.return_value.machine = "aarch64"
            self.assertEqual(install.cpu_arch(), "arm64")
            uname.return_value.machine = "riscv64"
            self.assertIsNone(install.cpu_arch())

    def test_service_file(self):
        unit = install.render_unit("alice", "alice", "0.0.0.0", 8000, extra_path="/home/alice/go/bin")
        for expected in ("User=alice", "Restart=always", "KillMode=process", "After=network-online.target mongod.service",
                         "/home/alice/go/bin", f'ExecStart="{install.VENV_PY}"', "WantedBy=multi-user.target"):
            self.assertIn(expected, unit)
        self.assertNotIn("--host", unit)                # address and port come from data/web.json
        if shutil.which("systemd-analyze"):
            path = os.path.join(tempfile.mkdtemp(), "watchtower.service")
            with open(path, "w") as f:
                f.write(unit)
            out = subprocess.run(["systemd-analyze", "verify", path], capture_output=True, text=True).stderr
            self.assertNotIn("Unknown key", out)
            self.assertNotIn("Failed to parse", out)

    def test_python_packages_come_from_both_requirement_files(self):
        """An old requirements-web.txt (only fastapi/uvicorn) must not leave pymongo out."""
        commands, checks = [], iter([1, 0])      # first check: packages missing; second: installed
        class Result:
            def __init__(self, code):
                self.returncode, self.stderr = code, "ModuleNotFoundError: No module named 'pymongo'"
        with mock.patch.object(install, "run", side_effect=lambda cmd, **kw: commands.append(list(cmd))), \
             mock.patch.object(install, "venv_python", side_effect=lambda *a, **kw: Result(next(checks))), \
             mock.patch("os.path.isfile", return_value=True):
            install.python_environment()
        pip = [c for c in commands if "install" in c and "-r" in c][0]
        self.assertIn(os.path.join(ROOT, "requirements.txt"), pip)
        self.assertIn(os.path.join(ROOT, "requirements-web.txt"), pip)

    def test_python_packages_still_missing_is_an_error(self):
        class Result:
            returncode, stderr = 1, "ModuleNotFoundError: No module named 'pymongo'"
        with mock.patch.object(install, "run"), mock.patch.object(install, "venv_python", return_value=Result()), \
             mock.patch("os.path.isfile", return_value=True), self.assertRaises(SystemExit):
            install.python_environment()

    def test_dry_run_changes_nothing(self):
        tmp = tempfile.mkdtemp()
        env = dict(os.environ)
        out = subprocess.run([sys.executable, os.path.join(ROOT, "install.py"), "--dry-run", "--yes", "--db-mode", "existing",
                              "--db-uri", "mongodb://127.0.0.1:27017", "--port", "8123", "--skip-system"],
                             capture_output=True, text=True, env=env, cwd=ROOT, timeout=120)
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        self.assertIn("dry run", out.stdout)
        self.assertIn("Listening on 0.0.0.0:8123", out.stdout)
        self.assertFalse(os.path.exists(os.path.join(ROOT, "data", "web.json")))


if __name__ == "__main__":
    unittest.main(verbosity=1)
