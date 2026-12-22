"""
Tests for runtime_config, run_control and run_scan.py (standard library only).

    python3 tests/test_phase1.py
"""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="wt-test-")
os.environ["WATCHTOWER_RUN_DIR"] = os.path.join(TMP, "run")
os.environ["WATCHTOWER_SKIP_RUNNER_PREFLIGHT"] = "1"   # these tests use a stand-in scanner
os.environ["WATCHTOWER_RUNTIME_FILE"] = os.path.join(TMP, "runtime.json")
sys.path.insert(0, ROOT)

from config import runtime_config  # noqa: E402
from core import run_control  # noqa: E402

DUMMY = os.path.join(TMP, "dummy_main.py")
PID_FILE = os.path.join(TMP, "grandchild.pid")

with open(DUMMY, "w") as f:
    f.write(
        "import os, subprocess, sys, time\n"
        "mode = os.environ.get('DUMMY_MODE', 'sleep')\n"
        "if mode == 'fail':\n"
        "    sys.exit(3)\n"
        "if mode == 'quick':\n"
        "    sys.exit(0)\n"
        "p = subprocess.Popen(['sleep', '300'])\n"
        "open(os.environ['DUMMY_PID_FILE'], 'w').write(str(p.pid))\n"
        "time.sleep(300)\n"
    )


def run_scan(*args, **env):
    full_env = dict(os.environ, DUMMY_PID_FILE=PID_FILE, **env)
    return subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "run_scan.py"), "--main-script", DUMMY, *args],
        env=full_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def wait_for(condition, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if condition():
            return True
        time.sleep(0.2)
    return False


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False


class RuntimeConfigTests(unittest.TestCase):
    def setUp(self):
        if os.path.exists(runtime_config.RUNTIME_FILE):
            os.remove(runtime_config.RUNTIME_FILE)

    def test_missing_file_gives_no_overrides(self):
        self.assertEqual(runtime_config.load(), {})

    def test_save_load_merge_and_remove(self):
        runtime_config.save({"THREADS": 7, "TELEGRAM_CHAT_ID": "123"})
        runtime_config.save({"DISCORD_WEBHOOK_URL": "https://example.invalid/hook"})
        self.assertEqual(runtime_config.load(), {
            "THREADS": 7, "TELEGRAM_CHAT_ID": "123",
            "DISCORD_WEBHOOK_URL": "https://example.invalid/hook"})
        runtime_config.save({"THREADS": None})
        self.assertNotIn("THREADS", runtime_config.load())

    def test_file_is_private(self):
        runtime_config.save({"TELEGRAM_BOT_TOKEN": "secret"})
        mode = os.stat(runtime_config.RUNTIME_FILE).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_invalid_values_are_rejected_and_nothing_is_written(self):
        for bad in ({"THREADS": 0}, {"THREADS": 21}, {"THREADS": "5"}, {"THREADS": True},
                    {"NOPE": "x"}, {"TELEGRAM_CHAT_ID": 5}, {"MONGO_URI": "  "}):
            with self.assertRaises(ValueError, msg=bad):
                runtime_config.save(bad)
        self.assertFalse(os.path.exists(runtime_config.RUNTIME_FILE))

    def test_corrupt_file_is_ignored(self):
        with open(runtime_config.RUNTIME_FILE, "w") as f:
            f.write("{not json")
        self.assertEqual(runtime_config.load(), {})

    def test_invalid_entries_in_file_are_skipped(self):
        with open(runtime_config.RUNTIME_FILE, "w") as f:
            json.dump({"THREADS": 99, "TELEGRAM_CHAT_ID": "42", "UNKNOWN": 1}, f)
        self.assertEqual(runtime_config.load(), {"TELEGRAM_CHAT_ID": "42"})

    def test_settings_apply_overrides_and_keep_defaults(self):
        runtime_config.save({"THREADS": 9, "TELEGRAM_CHAT_ID": "777"})
        out = subprocess.run(
            [sys.executable, "-c",
             "from config import settings as s; print(s.THREADS, s.TELEGRAM_CHAT_ID, s.TELEGRAM_BOT_TOKEN)"],
            cwd=ROOT, env=dict(os.environ), capture_output=True, text=True)
        self.assertEqual(out.stdout.split(), ["9", "777", "your_bot_token"], out.stderr)


class RunControlTests(unittest.TestCase):
    def setUp(self):
        for name in ("scan_state.json",):
            path = os.path.join(run_control.RUN_DIR, name)
            if os.path.exists(path):
                os.remove(path)

    def test_second_acquire_fails_while_first_holds_the_lock(self):
        fd = run_control.acquire(retries=1)
        self.assertIsNotNone(fd)
        self.assertTrue(run_control.lock_is_held())
        self.assertIsNone(run_control.acquire(retries=1, delay=0))
        os.close(fd)
        self.assertFalse(run_control.lock_is_held())

    def test_dead_scan_is_reported_as_failed_not_running(self):
        run_control.write_state({"status": "running", "pid": 999999,
                                 "started_at": run_control.utc_now(), "trigger": "cron"})
        status = run_control.get_status()
        self.assertFalse(status["running"])
        self.assertEqual(status["last_result"], "failed")
        self.assertEqual(status["last_trigger"], "cron")

    def test_stop_with_nothing_running(self):
        self.assertFalse(run_control.request_stop())


class RunnerEndToEndTests(unittest.TestCase):
    def setUp(self):
        for name in ("scan_state.json",):
            path = os.path.join(run_control.RUN_DIR, name)
            if os.path.exists(path):
                os.remove(path)
        if os.path.exists(PID_FILE):
            os.remove(PID_FILE)

    def test_finished_and_failed_runs_are_recorded(self):
        p = run_scan("--trigger", "cron", DUMMY_MODE="quick")
        self.assertEqual(p.wait(timeout=30), 0, p.stdout.read())
        status = run_control.get_status()
        self.assertFalse(status["running"])
        self.assertEqual((status["last_result"], status["last_trigger"]), ("finished", "cron"))

        p = run_scan("--trigger", "manual", DUMMY_MODE="fail")
        self.assertEqual(p.wait(timeout=30), 1)
        status = run_control.get_status()
        self.assertEqual((status["last_result"], status["last_exit_code"]), ("failed", 3))

    def test_second_run_is_skipped_and_stop_kills_everything(self):
        first = run_scan("--trigger", "manual", "--threads", "4")
        self.assertTrue(wait_for(lambda: run_control.get_status()["running"]), "scan did not start")
        self.assertTrue(wait_for(lambda: os.path.exists(PID_FILE) and open(PID_FILE).read().strip()))
        grandchild = int(open(PID_FILE).read())

        status = run_control.get_status()
        self.assertEqual((status["trigger"], status["threads"]), ("manual", 4))

        # a cron run while a scan is running does nothing
        second = run_scan("--trigger", "cron")
        self.assertEqual(second.wait(timeout=30), 75)
        self.assertEqual(run_control.get_status()["trigger"], "manual")

        self.assertTrue(run_control.request_stop())
        self.assertEqual(first.wait(timeout=40), 0, first.stdout.read())

        status = run_control.get_status()
        self.assertFalse(status["running"])
        self.assertEqual(status["last_result"], "stopped")
        self.assertTrue(wait_for(lambda: not pid_alive(grandchild), timeout=5),
                        "a tool started by the scan was left running")

    def test_cli_status_and_stop_flags(self):
        out = subprocess.run([sys.executable, os.path.join(ROOT, "run_scan.py"), "--status"],
                             env=dict(os.environ), capture_output=True, text=True)
        self.assertFalse(json.loads(out.stdout)["running"])
        out = subprocess.run([sys.executable, os.path.join(ROOT, "run_scan.py"), "--stop"],
                             env=dict(os.environ), capture_output=True, text=True)
        self.assertEqual(out.returncode, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
