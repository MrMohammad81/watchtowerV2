"""
Tests for adding/removing targets, the schedule, scan start/stop and settings.

    python3 tests/test_phase3.py
"""
import os
import stat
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

from config import runtime_config  # noqa: E402
from core import run_control  # noqa: E402
from web import auth, cron, db  # noqa: E402
from web.app import create_app  # noqa: E402

TMP = base.TMP
TARGETS = os.environ["WATCHTOWER_TARGETS"]
def read(path):
    with open(path) as f:
        return f.read()


INITIAL_TARGETS = read(TARGETS)

# a stand-in for the system `crontab` command that keeps the table in a file
BIN = os.path.join(TMP, "bin")
os.makedirs(BIN, exist_ok=True)
CRON_STORE = os.path.join(TMP, "fake-crontab.txt")
with open(os.path.join(BIN, "crontab"), "w") as f:
    f.write('#!/bin/sh\nif [ "$1" = "-l" ]; then\n  if [ -f "$FAKE_CRONTAB_FILE" ]; then cat "$FAKE_CRONTAB_FILE"; exit 0; fi\n'
            '  echo "no crontab for tester" >&2; exit 1\nelif [ "$1" = "-" ]; then cat > "$FAKE_CRONTAB_FILE"; exit 0\nfi\nexit 2\n')
os.chmod(os.path.join(BIN, "crontab"), 0o755)
os.environ["PATH"] = BIN + os.pathsep + os.environ["PATH"]
os.environ["FAKE_CRONTAB_FILE"] = CRON_STORE

os.environ["WATCHTOWER_SKIP_TOOL_CHECK"] = "1"
os.environ["WATCHTOWER_SKIP_RUNNER_PREFLIGHT"] = "1"   # the stand-in scanner has no database
SLEEPER = os.path.join(TMP, "sleeper.py")
QUICK = os.path.join(TMP, "quick.py")
BROKEN = os.path.join(TMP, "broken.py")
for path, code in ((SLEEPER, "import time\ntime.sleep(300)\n"), (QUICK, "pass\n"), (BROKEN, "import sys\nsys.exit(3)\n")):
    with open(path, "w") as f:
        f.write(code)


def reset_files():
    for path in (CRON_STORE, runtime_config.RUNTIME_FILE, os.path.join(run_control.RUN_DIR, "scan_state.json")):
        if os.path.exists(path):
            os.remove(path)
    with open(TARGETS, "w") as f:
        f.write(INITIAL_TARGETS)
    cron.set_backend(cron.SystemCrontab())


def client():
    reset_files()
    app, _ = base.fresh()
    return base.signed_in(app)


def wait_for(cond, timeout=15):
    end = time.time() + timeout
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.2)
    return False


class TargetTests(unittest.TestCase):
    def setUp(self):
        self.c = client()

    def names(self):
        return {c["name"]: [d["name"] for d in c["domains"]] for c in self.c.get("/api/tree").json()["companies"]}

    def test_needs_a_session(self):
        from fastapi.testclient import TestClient
        anon = TestClient(self.c.app)
        self.assertEqual(anon.post("/api/targets", json={"name": "x1", "domains": []}).status_code, 401)
        self.assertEqual(anon.delete("/api/targets/company1").status_code, 401)

    def test_add_company_cleans_domains_and_updates_the_file(self):
        r = self.c.post("/api/targets", json={"name": "company3", "domains": [
            "https://Example.NET/some/path", "*.example.net", "  other.example.net:8443 ", "mail.example.net."]})
        self.assertEqual(r.status_code, 201, r.text)
        self.assertEqual(r.json(), {"name": "company3", "domains": ["example.net", "other.example.net", "mail.example.net"]})
        text = read(TARGETS)
        self.assertIn("company3", text)
        self.assertIn("other.example.net", text)
        self.assertEqual(self.names()["company3"], ["example.net", "mail.example.net", "other.example.net"])  # visible at once
        self.assertEqual(self.c.get("/api/overview").json()["companies"], 3)

    def test_rejects_bad_input_without_touching_the_file(self):
        for body in ({"name": "bad name!", "domains": []}, {"name": "../x", "domains": []}, {"name": "", "domains": []},
                     {"name": "ok1", "domains": ["not a domain"]}, {"name": "ok1", "domains": ["localhost"]},
                     {"name": "ok1", "domains": ["exa$mple.com"]}, {"name": "ok1", "domains": ["a..com"]}):
            r = self.c.post("/api/targets", json=body)
            self.assertEqual(r.status_code, 400, body)
        self.assertEqual(read(TARGETS), INITIAL_TARGETS)

    def test_duplicates_are_refused(self):
        self.assertEqual(self.c.post("/api/targets", json={"name": "company1", "domains": []}).status_code, 409)
        self.assertEqual(self.c.post("/api/targets", json={"name": "my-co", "domains": []}).status_code, 201)
        self.assertEqual(self.c.post("/api/targets", json={"name": "my.co", "domains": []}).status_code, 409)  # same database name
        r = self.c.post("/api/targets/company1/domains", json={"domain": "EXAMPLE.com/"})
        self.assertEqual((r.status_code, r.json()["detail"]), (409, "domain_exists"))

    def test_add_domain(self):
        r = self.c.post("/api/targets/company1/domains", json={"domain": "https://new.example.net/x"})
        self.assertEqual(r.status_code, 201)
        self.assertIn("new.example.net", r.json()["domains"])
        self.assertIn("new.example.net", self.names()["company1"])
        self.assertEqual(self.c.post("/api/targets/nope/domains", json={"domain": "a.example.net"}).status_code, 404)
        self.assertEqual(self.c.post("/api/targets/company1/domains", json={"domain": "nonsense"}).status_code, 400)

    def test_remove_domain_deletes_its_data(self):
        r = self.c.delete("/api/targets/company1/domains/example.org")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn("example.org", self.names()["company1"])
        self.assertNotIn("example.org", read(TARGETS))
        names = db.get_client()["company1_db"].list_collection_names()
        self.assertFalse([n for n in names if n.startswith("example_org")])
        self.assertTrue([n for n in names if n.startswith("example_com")])   # the other domain is untouched
        self.assertEqual(self.c.delete("/api/targets/company1/domains/nope.com").status_code, 404)

    def test_delete_company_drops_its_database(self):
        self.assertEqual(self.c.delete("/api/targets/company2").status_code, 200)
        self.assertNotIn("company2_db", db.get_client().list_database_names())
        self.assertNotIn("company2", self.names())
        self.assertNotIn("company2", read(TARGETS))
        self.assertEqual(self.c.get("/api/overview").json()["subdomains"], 7)
        self.assertEqual(self.c.delete("/api/targets/company2").status_code, 404)

    def test_company_that_only_exists_in_the_database_can_be_removed(self):
        db.get_client()["ghost_db"]["a_example_com_httpx_results"].insert_one(base.doc("https://a.example.com"))
        db.invalidate_catalog()
        self.assertIn("ghost", self.names())
        self.assertEqual(self.c.delete("/api/targets/ghost").status_code, 200)
        self.assertNotIn("ghost_db", db.get_client().list_database_names())

    def test_removing_is_blocked_while_a_scan_runs_but_adding_is_not(self):
        fd = run_control.acquire(retries=1)
        try:
            r = self.c.delete("/api/targets/company1/domains/example.org")
            self.assertEqual((r.status_code, r.json()["detail"]), (409, "scan_running"))
            self.assertEqual(self.c.delete("/api/targets/company2").status_code, 409)
            self.assertEqual(self.c.post("/api/targets/company1/domains", json={"domain": "ok.example.net"}).status_code, 201)
        finally:
            os.close(fd)
        self.assertEqual(self.c.delete("/api/targets/company1/domains/example.org").status_code, 200)

    def test_other_yaml_keys_survive_and_a_broken_file_is_never_overwritten(self):
        with open(TARGETS, "w") as f:
            f.write(INITIAL_TARGETS + "note: keep me\n")
        self.assertEqual(self.c.post("/api/targets", json={"name": "company3", "domains": []}).status_code, 201)
        self.assertIn("note: keep me", read(TARGETS))
        with open(TARGETS, "w") as f:
            f.write("targets: [unclosed\n")
        r = self.c.post("/api/targets", json={"name": "company4", "domains": []})
        self.assertEqual((r.status_code, r.json()["detail"]), (500, "targets_unreadable"))
        self.assertEqual(read(TARGETS), "targets: [unclosed\n")


class ScheduleTests(unittest.TestCase):
    def setUp(self):
        self.c = client()

    def table(self):
        return read(CRON_STORE) if os.path.exists(CRON_STORE) else ""

    def test_default_then_enable_with_time_and_threads(self):
        info = self.c.get("/api/schedule").json()
        self.assertEqual((info["supported"], info["enabled"], info["time"], info["threads"]), (True, False, None, 1))
        self.assertIn("timezone", info)

        with open(CRON_STORE, "w") as f:
            f.write("MAILTO=me@example.com\n0 1 * * * echo keep-this\n")
        r = self.c.put("/api/schedule", json={"enabled": True, "time": "03:30", "threads": 7})
        self.assertEqual(r.status_code, 200, r.text)
        info = r.json()
        self.assertEqual((info["enabled"], info["time"], info["threads"]), (True, "03:30", 7))
        self.assertRegex(info["next_run"], r"^\d{4}-\d\d-\d\dT03:30")

        text = self.table()
        self.assertIn("MAILTO=me@example.com", text)
        self.assertIn("0 1 * * * echo keep-this", text)
        self.assertEqual(text.count(cron.BEGIN), 1)
        self.assertRegex(text, r"(?m)^30 3 \* \* \* cd .+run_scan\.py --trigger cron >> data/run/cron\.log 2>&1$")
        self.assertIn("PATH=", text)
        self.assertEqual(runtime_config.load()["THREADS"], 7)

    def test_changing_the_time_replaces_the_block_and_disable_keeps_the_time(self):
        self.c.put("/api/schedule", json={"enabled": True, "time": "03:30"})
        self.c.put("/api/schedule", json={"time": "04:05"})
        text = self.table()
        self.assertEqual((text.count(cron.BEGIN), text.count("run_scan.py")), (1, 1))
        self.assertTrue(self.c.get("/api/schedule").json()["enabled"])

        off = self.c.put("/api/schedule", json={"enabled": False}).json()
        self.assertEqual((off["enabled"], off["time"], off["next_run"]), (False, "04:05", None))
        self.assertRegex(self.table(), r"(?m)^# 5 4 \* \* \* cd ")
        on = self.c.put("/api/schedule", json={"enabled": True}).json()
        self.assertEqual((on["enabled"], on["time"]), (True, "04:05"))

    def test_bad_values_change_nothing(self):
        self.c.put("/api/schedule", json={"enabled": True, "time": "03:30"})
        before = self.table()
        for body in ({"time": "25:00"}, {"time": "3:30"}, {"time": "03:30", "threads": 0}, {"threads": 99}):
            self.assertEqual(self.c.put("/api/schedule", json=body).status_code, 400, body)
        self.assertEqual(self.table(), before)
        self.assertNotIn("THREADS", runtime_config.load())

    def test_threads_alone_do_not_touch_cron(self):
        r = self.c.put("/api/schedule", json={"threads": 12})
        self.assertEqual((r.status_code, r.json()["threads"]), (200, 12))
        self.assertEqual(self.table(), "")

    def test_without_cron_only_threads_can_be_saved(self):
        class NoCron:
            def available(self): return False
        cron.set_backend(NoCron())
        info = self.c.get("/api/schedule").json()
        self.assertEqual((info["supported"], info["enabled"]), (False, False))
        r = self.c.put("/api/schedule", json={"enabled": True, "time": "03:00"})
        self.assertEqual((r.status_code, r.json()["detail"]), (501, "cron_unsupported"))
        self.assertEqual(self.c.put("/api/schedule", json={"threads": 4}).status_code, 200)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.c = client()
        self.addCleanup(self.stop_everything)

    def stop_everything(self):
        os.environ.pop("WATCHTOWER_MAIN_SCRIPT", None)
        if run_control.lock_is_held():
            run_control.request_stop()
            wait_for(lambda: not run_control.lock_is_held())

    def test_start_second_start_and_stop(self):
        os.environ["WATCHTOWER_MAIN_SCRIPT"] = SLEEPER
        r = self.c.post("/api/scan/start")
        self.assertEqual(r.status_code, 202, r.text)
        self.assertEqual((r.json()["running"], r.json()["trigger"]), (True, "manual"))
        self.assertTrue(self.c.get("/api/scan/status").json()["running"])
        self.assertTrue(self.c.get("/api/overview").json()["scan"]["running"])

        again = self.c.post("/api/scan/start")
        self.assertEqual((again.status_code, again.json()["detail"]), (409, "scan_running"))

        self.assertEqual(self.c.post("/api/scan/stop").status_code, 200)
        self.assertTrue(wait_for(lambda: not self.c.get("/api/scan/status").json()["running"], 20))
        self.assertEqual(self.c.get("/api/scan/status").json()["last_result"], "stopped")
        none = self.c.post("/api/scan/stop")
        self.assertEqual((none.status_code, none.json()["detail"]), (409, "not_running"))

    def test_a_scan_that_cannot_start_is_reported(self):
        os.environ["WATCHTOWER_MAIN_SCRIPT"] = BROKEN
        r = self.c.post("/api/scan/start")
        self.assertEqual((r.status_code, r.json()["detail"]), (500, "start_failed"))

    def test_a_scan_that_finishes_at_once(self):
        os.environ["WATCHTOWER_MAIN_SCRIPT"] = QUICK
        r = self.c.post("/api/scan/start")
        self.assertEqual(r.status_code, 202)
        self.assertTrue(wait_for(lambda: self.c.get("/api/scan/status").json()["last_result"] == "finished"))

    def test_needs_a_session(self):
        from fastapi.testclient import TestClient
        anon = TestClient(self.c.app)
        self.assertEqual(anon.post("/api/scan/start").status_code, 401)
        self.assertEqual(anon.post("/api/scan/stop").status_code, 401)


class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.c = client()

    def test_secrets_are_never_returned(self):
        r = self.c.get("/api/settings")
        self.assertEqual(r.status_code, 200)
        data = r.json()
        self.assertEqual(data["values"]["THREADS"], 1)
        self.assertFalse(data["secrets"]["TELEGRAM_BOT_TOKEN"])      # still the placeholder
        self.assertNotIn("MONGO_URI", data["secrets"])      # the database address is set by the installer only
        self.assertNotIn("admin:password", r.text)
        self.assertEqual(set(data["tools"]), {"subfinder", "chaos", "dnsx", "httpx", "massdns", "puredns", "shosubgo", "github-subdomains"})
        self.assertTrue(all(isinstance(v, bool) for v in data["tools"].values()))

    def test_save_and_read_back(self):
        r = self.c.put("/api/settings", json={"values": {
            "TELEGRAM_BOT_TOKEN": "123456:SECRET-TOKEN", "TELEGRAM_CHAT_ID": "555", "DISCORD_WEBHOOK_URL": "https://discord.test/hook",
            "WORDLIST_PATH": "/tmp/words.txt", "THREADS": 9}})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertNotIn("SECRET-TOKEN", r.text)
        data = r.json()
        self.assertEqual((data["values"]["TELEGRAM_CHAT_ID"], data["values"]["THREADS"], data["values"]["WORDLIST_PATH"]), ("555", 9, "/tmp/words.txt"))
        self.assertTrue(data["secrets"]["TELEGRAM_BOT_TOKEN"] and data["secrets"]["DISCORD_WEBHOOK_URL"])
        self.assertEqual(stat.S_IMODE(os.stat(runtime_config.RUNTIME_FILE).st_mode), 0o600)
        self.assertEqual(runtime_config.load()["TELEGRAM_BOT_TOKEN"], "123456:SECRET-TOKEN")
        self.assertEqual(self.c.get("/api/overview").json()["notifications"], {"telegram": True, "discord": True})

    def test_invalid_values_change_nothing(self):
        for values in ({"THREADS": 0}, {"THREADS": "5"}, {"NOPE": "x"}, {"MONGO_URI": "mongodb://x"}, {"TELEGRAM_CHAT_ID": 5},
                       {"TELEGRAM_CHAT_ID": "1", "THREADS": 99}):
            r = self.c.put("/api/settings", json={"values": values})
            self.assertEqual((r.status_code, r.json()["detail"]), (400, "invalid_input"), values)
        self.assertFalse(os.path.exists(runtime_config.RUNTIME_FILE))
        self.assertEqual(self.c.put("/api/settings", json={"values": {}, "extra": 1}).status_code, 422)

    def test_the_database_address_cannot_be_changed_from_the_web(self):
        r = self.c.put("/api/settings", json={"values": {"MONGO_URI": "mongodb://other:27017"}})
        self.assertEqual((r.status_code, r.json()["detail"]), (400, "invalid_input"))
        self.assertFalse(os.path.exists(runtime_config.RUNTIME_FILE))

    def test_needs_a_session(self):
        from fastapi.testclient import TestClient
        anon = TestClient(self.c.app)
        self.assertEqual(anon.get("/api/settings").status_code, 401)
        self.assertEqual(anon.put("/api/settings", json={"values": {}}).status_code, 401)


if __name__ == "__main__":
    unittest.main(verbosity=1, warnings="ignore")
