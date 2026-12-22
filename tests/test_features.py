"""
Tests for: scan readiness checks, first-run guide, setup-code file, updates from GitHub,
and the saved address/port of the launcher.

    python3 tests/test_features.py
"""
import os
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest
import warnings
from unittest import mock

warnings.filterwarnings("ignore")
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import test_phase2 as base  # noqa: E402  (sets the test environment and fakes MongoDB)

os.environ["WATCHTOWER_SKIP_TOOL_CHECK"] = "1"
os.environ.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com")

from core import preflight, run_control  # noqa: E402
from web import auth, db, onboarding, updater  # noqa: E402

ROOT = os.path.dirname(HERE)
TARGETS = os.environ["WATCHTOWER_TARGETS"]
INITIAL = open(TARGETS).read()


def write_targets(text):
    with open(TARGETS, "w") as f:
        f.write(text)


def git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


class PreflightTests(unittest.TestCase):
    def tearDown(self):
        write_targets(INITIAL)

    def test_ready(self):
        self.assertEqual(preflight.problems(), [])

    def test_no_targets_and_no_database_and_no_tools(self):
        write_targets("targets: []\n")
        self.assertEqual(preflight.domain_count(), 0)
        self.assertIn("nothing to scan", " ".join(preflight.problems()))
        write_targets("targets:\n  - name: empty\n    domains: []\n")
        self.assertEqual(preflight.domain_count(), 0)
        with mock.patch.object(preflight, "mongo_ok", return_value=False):
            self.assertIn("database", " ".join(preflight.problems()).lower())
        empty_bin = tempfile.mkdtemp()
        with mock.patch.dict(os.environ, {"PATH": empty_bin, "WATCHTOWER_SKIP_TOOL_CHECK": ""}):
            self.assertIn("Required tool not installed: httpx, dnsx", " ".join(preflight.problems()))

    def test_api_reports_why_a_scan_cannot_start(self):
        app, _ = base.fresh()
        client = base.signed_in(app)
        write_targets("targets: []\n")
        app.state.ready_cache["at"] = 0
        status = client.get("/api/scan/status").json()
        self.assertTrue(status["problems"])
        self.assertTrue(client.get("/api/overview").json()["scan"]["problems"])
        r = client.post("/api/scan/start")
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "cannot_scan"))
        write_targets(INITIAL)
        app.state.ready_cache["at"] = 0
        self.assertEqual(client.get("/api/scan/status").json()["problems"], [])

    def test_the_runner_fails_clearly_instead_of_hanging(self):
        tmp = tempfile.mkdtemp()
        env = dict(os.environ, WATCHTOWER_RUN_DIR=tmp + "/run", WATCHTOWER_RUNTIME_FILE=tmp + "/rt.json")
        env.pop("WATCHTOWER_SKIP_RUNNER_PREFLIGHT", None)
        env["WATCHTOWER_TARGETS"] = tmp + "/none.yml"
        r = subprocess.run([sys.executable, os.path.join(ROOT, "run_scan.py"), "--trigger", "cron"], env=env,
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        status = subprocess.run([sys.executable, os.path.join(ROOT, "run_scan.py"), "--status"], env=env, capture_output=True, text=True)
        import json
        data = json.loads(status.stdout)
        self.assertEqual((data["running"], data["last_result"]), (False, "failed"))
        self.assertIn("nothing to scan", data["last_error"])


class FirstRunTests(unittest.TestCase):
    def test_setup_code_file_and_guided_steps(self):
        app, codes = base.fresh()
        from fastapi.testclient import TestClient
        code_file = os.path.join(run_control.RUN_DIR, "setup_code")
        with TestClient(app) as client:
            self.assertEqual(open(code_file).read().strip(), codes[0])
            self.assertEqual(stat.S_IMODE(os.stat(code_file).st_mode), 0o600)
            self.assertEqual(client.get("/api/onboarding").status_code, 401)

            r = client.post("/api/auth/setup", json={"code": codes[0], "username": "owner", "password": base.PASSWORD})
            self.assertEqual(r.status_code, 200)
            self.assertFalse(os.path.exists(code_file))                       # gone once the account exists
            self.assertEqual(client.get("/api/onboarding").json(), {"keys": False, "notifications": False, "complete": False})

            blocked = client.post("/api/targets", json={"name": "first", "domains": ["first.example.net"]})
            self.assertEqual((blocked.status_code, blocked.json()["detail"]), (409, "setup_incomplete"))
            self.assertEqual(client.post("/api/targets/company1/domains", json={"domain": "x.example.net"}).status_code, 409)

            self.assertEqual(client.post("/api/onboarding/keys").json()["complete"], False)
            self.assertEqual(client.post("/api/onboarding/nope").status_code, 422)
            self.assertEqual(client.post("/api/onboarding/notifications").json()["complete"], True)
            self.assertEqual(client.post("/api/targets", json={"name": "first", "domains": ["first.example.net"]}).status_code, 201)
        write_targets(INITIAL)

    def test_older_installations_are_not_locked_out(self):
        base.fresh()
        self.assertTrue(onboarding.state()["complete"])


class UpdateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.origin = os.path.join(self.tmp, "origin.git")
        self.app_dir = os.path.join(self.tmp, "app")
        self.other = os.path.join(self.tmp, "other")
        git(self.tmp, "init", "-q", "--bare", "-b", "main", self.origin)
        git(self.tmp, "clone", "-q", self.origin, self.app_dir)
        with open(os.path.join(self.app_dir, "hello.txt"), "w") as f:
            f.write("v1\n")
        git(self.app_dir, "add", "-A")
        git(self.app_dir, "commit", "-q", "-m", "first")
        git(self.app_dir, "push", "-q", "origin", "HEAD:main")
        git(self.app_dir, "branch", "-q", "--set-upstream-to", "origin/main")
        git(self.tmp, "clone", "-q", self.origin, self.other)
        patcher = mock.patch.object(updater, "REPO_DIR", self.app_dir)
        patcher.start()
        self.addCleanup(patcher.stop)

    def publish(self, text, name="hello.txt", message="second"):
        with open(os.path.join(self.other, name), "w") as f:
            f.write(text)
        git(self.other, "add", "-A")
        git(self.other, "commit", "-q", "-m", message)
        git(self.other, "push", "-q", "origin", "HEAD:main")

    def test_up_to_date_then_behind(self):
        info = updater.status(check=True)
        self.assertEqual((info["supported"], info["behind"], info["branch"]), (True, 0, "main"))
        self.assertEqual(info["current"]["subject"], "first")
        self.assertFalse(updater.apply(restart=False)["updated"])

        self.publish("v2\n", message="add feature")
        info = updater.status(check=True)
        self.assertEqual(info["behind"], 1)
        self.assertEqual(info["latest"]["subject"], "add feature")
        self.assertTrue(info["changes"][0].endswith("add feature"))

    def test_apply_updates_files_and_keeps_local_edits(self):
        self.publish("v2\n")
        self.publish("other\n", name="second.txt", message="third")
        with open(os.path.join(self.app_dir, "local.txt"), "w") as f:       # a tracked local change (like targets.yml)
            f.write("mine\n")
        git(self.app_dir, "add", "local.txt")
        git(self.app_dir, "commit", "-q", "-m", "local")
        git(self.app_dir, "reset", "-q", "--soft", "HEAD~1")                 # staged, uncommitted
        result = updater.apply(restart=False, install_requirements=False)
        self.assertTrue(result["updated"])
        self.assertEqual(open(os.path.join(self.app_dir, "hello.txt")).read(), "v2\n")
        self.assertEqual(open(os.path.join(self.app_dir, "local.txt")).read(), "mine\n")
        self.assertEqual(updater.status(check=True)["behind"], 0)

    def test_refused_while_scanning_or_without_git(self):
        self.publish("v2\n")
        fd = run_control.acquire(retries=1)
        try:
            with self.assertRaises(updater.UpdateError) as cm:
                updater.apply(restart=False)
            self.assertEqual(cm.exception.code, "scan_running")
        finally:
            os.close(fd)
        with mock.patch.object(updater, "REPO_DIR", self.tmp):
            info = updater.status(check=True)
            self.assertFalse(info["supported"])
            with self.assertRaises(updater.UpdateError) as cm:
                updater.apply(restart=False)
            self.assertEqual(cm.exception.code, "unsupported")

    def test_unreachable_remote_is_reported(self):
        git(self.app_dir, "remote", "set-url", "origin", os.path.join(self.tmp, "gone.git"))
        self.assertIn("error", updater.status(check=True))

    def test_api(self):
        app, _ = base.fresh()
        client = base.signed_in(app)
        plain = client.get("/api/update").json()
        self.assertEqual((plain["supported"], "behind" in plain), (True, False))
        self.publish("v2\n")
        self.assertEqual(client.get("/api/update?check=true").json()["behind"], 1)
        r = client.post("/api/update/apply")
        self.assertEqual((r.status_code, r.json()["updated"]), (200, True))
        self.assertEqual(client.get("/api/update?check=true").json()["behind"], 0)
        from fastapi.testclient import TestClient
        self.assertEqual(TestClient(app).post("/api/update/apply").status_code, 401)


class LauncherTests(unittest.TestCase):
    def test_saved_address_and_busy_port(self):
        import importlib.util, json
        spec = importlib.util.spec_from_file_location("run_web", os.path.join(ROOT, "run_web.py"))
        run_web = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(run_web)
        tmp = tempfile.mkdtemp()
        run_web.WEB_JSON = os.path.join(tmp, "web.json")
        self.assertEqual(run_web.saved_address(), ("127.0.0.1", 8000))
        with open(run_web.WEB_JSON, "w") as f:
            json.dump({"host": "0.0.0.0", "port": 8791}, f)
        self.assertEqual(run_web.saved_address(), ("0.0.0.0", 8791))

        s = socket.socket()
        s.bind(("127.0.0.1", 0)); s.listen(1)
        port = s.getsockname()[1]
        self.assertFalse(run_web.port_is_free("127.0.0.1", port))
        out = subprocess.run([sys.executable, os.path.join(ROOT, "run_web.py"), "--host", "127.0.0.1", "--port", str(port)],
                             capture_output=True, text=True, timeout=30,
                             env=dict(os.environ, WATCHTOWER_RUN_DIR=tmp + "/run"))
        s.close()
        self.assertNotEqual(out.returncode, 0)
        self.assertIn("already in use", out.stdout + out.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1, warnings="ignore")
