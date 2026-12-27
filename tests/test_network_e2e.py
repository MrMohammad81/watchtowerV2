"""
Runs the real run_network.py and web functions against fake naabu, dnsx and
MongoDB (tests/fakes). No packet leaves the machine.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FAKES = os.path.join(ROOT, "tests", "fakes")
TMP = tempfile.mkdtemp(prefix="wt-e2e-")
os.environ.update(WATCHTOWER_RUN_DIR=os.path.join(TMP, "run"), WATCHTOWER_TARGETS=os.path.join(TMP, "targets.yml"),
                  WATCHTOWER_RUNTIME_FILE=os.path.join(TMP, "runtime.json"), FAKE_MONGO=os.path.join(TMP, "mongo.json"),
                  FAKE_LOG=os.path.join(TMP, "naabu.log"),
                  PYTHONPATH=FAKES + os.pathsep + ROOT, PATH=os.path.join(FAKES, "bin") + os.pathsep + os.environ["PATH"])
sys.path[:0] = [FAKES, ROOT]

from network import control  # noqa: E402
from web import db, network, targets  # noqa: E402

db.TARGETS_FILE = os.environ["WATCHTOWER_TARGETS"]


def cli(*args, **env):
    return subprocess.run([sys.executable, os.path.join(ROOT, "run_network.py"), *args],
                          capture_output=True, text=True, timeout=60, env={**os.environ, **env})


def calls():
    try:
        with open(os.environ["FAKE_LOG"]) as f:
            return [json.loads(line) for line in f]
    except OSError:
        return []


def alive(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split(") ")[1][0] != "Z"
    except OSError:
        return False


class EndToEnd(unittest.TestCase):
    def setUp(self):
        control.stop()
        shutil.rmtree(os.environ["WATCHTOWER_RUN_DIR"], ignore_errors=True)
        for path in (os.environ["FAKE_MONGO"], os.environ["FAKE_LOG"], os.environ["FAKE_LOG"] + ".curl"):
            if os.path.exists(path):
                os.remove(path)
        os.environ.pop("FAKE_NAABU", None)
        targets._save({"targets": [{"name": "t1", "domains": ["example.com"]}]})
        network.add("t1", "lab | 141.203.0.0/24")
        network.add("t1", "141.203.0.128/25", True)

    def rows(self, query=""):
        return {(r["ip"], r["port"]): r for r in network.results("t1", query, 1)["rows"]}

    def test_full_scan_search_and_close(self):
        run = cli("--company", "t1")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        rows = self.rows()
        self.assertEqual(set(rows), {("141.203.0.5", 443), ("141.203.0.5", 8081), ("141.203.0.9", 22)})
        self.assertEqual({r["state"] for r in rows.values()}, {"open"})
        self.assertEqual(rows["141.203.0.5", 443]["names"], ["mail.example.com"])
        for call in calls():                                   # excluded addresses get no packets
            self.assertTrue(all(int(ip.split(".")[3]) < 128 for ip in call["ips"]))
        self.assertEqual(set(self.rows("22")), {("141.203.0.9", 22)})
        self.assertEqual(len(self.rows("mail.ex")), 2)
        self.assertEqual(control.status()["result"], "finished")

    def test_service_details_and_changes(self):
        self.assertEqual(cli("--company", "t1").returncode, 0)
        row = self.rows()["141.203.0.5", 443]
        self.assertEqual(row["service"]["version"], "1.18.0")
        self.assertEqual(row["web"]["title"], "<b>Login</b>")
        self.assertEqual(row["tls"]["cn"], "app.example.com")
        self.assertIsNone(self.rows()["141.203.0.9", 22]["web"])
        self.assertEqual(set(self.rows("app.example")), {("141.203.0.5", 443), ("141.203.0.5", 8081)})
        cli("--company", "t1", FAKE_VERSION="1.20.0")          # identified recently: not repeated
        self.assertEqual(self.rows()["141.203.0.5", 443]["service"]["version"], "1.18.0")
        with open(os.environ["FAKE_MONGO"]) as f:
            data = json.load(f)
        for doc in data["t1_db.net_services"]:
            doc["identified_at"] = "2000-01-01"
        with open(os.environ["FAKE_MONGO"], "w") as f:
            json.dump(data, f)
        cli("--company", "t1", FAKE_VERSION="1.20.0")
        with open(os.environ["FAKE_MONGO"]) as f:
            changes = json.load(f)["t1_db.net_changes"]
        self.assertIn(["service"], [c.get("what") for c in changes])

    def test_names_vhosts_and_domain_handoff(self):
        network.add("t1", "vpn.example.com", True)             # excluded subdomain
        with open(os.environ["FAKE_MONGO"], "w") as f:          # what the domain scan already knows
            json.dump({"t1_db.example_com_httpx_results": [{"url": "https://old.example.com"}]}, f)
        run = cli("--company", "t1")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        domains = {d["name"]: d for d in self.rows()["141.203.0.5", 443]["domains"]}
        self.assertTrue(domains["mail.example.com"]["verified"])
        self.assertFalse(domains["vpn.example.com"]["in_scope"])
        self.assertIn("certificate", domains["app.example.com"]["sources"])
        self.assertEqual([v["name"] for v in self.rows()["141.203.0.5", 443]["vhosts"]], ["app.example.com"])
        self.assertIn("old.example.com", [d["name"] for d in self.rows()["141.203.0.9", 22]["domains"]])
        with open(os.environ["FAKE_LOG"] + ".curl") as f:
            sent = f.read()
        self.assertNotIn("vpn.example.com", sent)              # no request for out-of-scope names

        import pymongo
        from unittest import mock
        sys.modules.setdefault("tldextract", mock.MagicMock())
        from cli import cli_handler
        processor = mock.Mock()
        processor.mongo.db = pymongo.MongoClient()["t1_db"]
        merged = cli_handler.with_network_finds(["www.example.com"], processor, "example.com")
        self.assertIn("app.example.com", merged)
        self.assertNotIn("vpn.example.com", merged)

    def test_cves_and_priority(self):
        self.assertEqual(cli("--company", "t1").returncode, 0)
        row = self.rows()["141.203.0.5", 443]
        self.assertEqual((row["priority"], row["cves"][0]["id"]), ("high", "CVE-0000-0001"))
        self.assertIn("kev", row["tags"])
        for query in ("priority:high", "tag:kev", "cve-0000-0001"):
            self.assertIn(("141.203.0.5", 443), self.rows(query), query)
        self.assertNotIn(("141.203.0.9", 22), self.rows("tag:database"))

    def test_changes_host_page_and_export(self):
        self.assertEqual(cli("--company", "t1").returncode, 0)
        host = network.host("t1", "141.203.0.5")
        self.assertEqual([s["port"] for s in host["services"]], [443, 8081])
        self.assertIn("new-vhost", [c["event"] for c in host["changes"]])
        with open(os.environ["FAKE_MONGO"]) as f:
            data = json.load(f)
        self.assertTrue(all(c.get("sent") for c in data["t1_db.net_changes"]))
        self.assertIn("baseline", [d["_id"] for d in data["t1_db.net_meta"]])
        exported = network.export_csv("t1")
        self.assertIn("141.203.0.5,443,open,high", exported)
        with self.assertRaises(targets.TargetError):
            network.host("t1", "not-an-ip")

    def test_ipv6_discovery(self):
        network.add("t1", "2a00:1ba0:2::/48")
        run = cli("--company", "t1")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        rows = self.rows()
        self.assertIn(("2a00:1ba0:2::5", 443), rows)            # from reverse DNS
        self.assertIn(("2a00:1ba0:2::7", 22), rows)             # neighbour of it

    def test_full_port_scan_of_one_address(self):
        cli("--company", "t1")
        self.assertNotIn(("141.203.0.5", 40000), self.rows())
        run = cli("--company", "t1", "--full-port", "141.203.0.5")
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn(("141.203.0.5", 40000), self.rows())
        self.assertEqual(calls()[-1]["ips"], ["141.203.0.5"])
        for bad in ("8.8.8.8", "141.203.0.200", "nope"):        # outside scope or excluded
            with self.assertRaises(targets.TargetError):
                network.start("t1", False, None, bad)

    def test_passive_sends_nothing(self):
        # Without InternetDB, a passive scan is reverse-DNS only: no ports, no active probing.
        self.assertEqual(cli("--company", "t1", "--passive").returncode, 0)
        self.assertEqual(calls(), [])
        self.assertEqual(self.rows(), {})
        self.assertEqual(network.host("t1", "141.203.0.5")["ptr"], ["mail.example.com"])

    def test_failure_is_reported(self):
        # A failing tool must not crash the whole scan: it is reported and retried, not fatal.
        self.assertEqual(cli("--company", "t1", FAKE_NAABU="fail").returncode, 1)
        self.assertEqual(control.status()["result"], "finished_with_errors")
        self.assertEqual(self.rows(), {})                       # the failed block saved nothing
        self.assertEqual(cli("--company", "t1").returncode, 0)  # retried cleanly next time
        self.assertEqual(control.status()["result"], "finished")
        self.assertNotEqual(self.rows(), {})

    def test_web_start_and_stop(self):
        os.environ["FAKE_NAABU"] = "slow"
        self.assertTrue(network.start("t1", False)["running"])
        child = calls()[0]["pid"]
        with self.assertRaises(targets.TargetError):           # second start
            network.start("t1", False)
        with self.assertRaises(targets.TargetError):           # no removal mid-scan
            network.remove("t1", "141.203.0.0/24")
        self.assertTrue(control.stop())
        time.sleep(1)
        self.assertFalse(control.running())
        self.assertFalse(alive(child), "naabu survived Stop")
        self.assertEqual(control.status()["result"], "stopped")

    def test_removing_range_deletes_results(self):
        cli("--company", "t1")
        network.remove("t1", "141.203.0.0/24")
        self.assertEqual(self.rows(), {})


if __name__ == "__main__":
    unittest.main()
