import ipaddress
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("WATCHTOWER_RUN_DIR", tempfile.mkdtemp(prefix="wt-net-"))

from network import cve, ipv6, names, notify, ports, runner, schedule, store  # noqa: E402
from web import cron, tools  # noqa: E402


class FakeStore:
    def __init__(self):
        self.saved = []

    def known_ports(self, ips):
        return {}

    def save(self, ips, info, ptrs, found, active):
        self.saved.append((len(ips), found))

    def open_services(self, ip):
        return []

    def known_names(self, roots):
        return set()

    def pending(self, found):
        return []


class VhostTests(unittest.TestCase):
    """Real curl against a local server: the name must reach the pinned address."""

    def test_pinned_request(self):
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                named = self.headers["Host"].startswith("app.example.com")
                body = b"<title>App</title>" if named else b"<title>Default</title>"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            found = names.vhosts("http", "127.0.0.1", server.server_port, {"app.example.com", "www.example.com"})
        finally:
            server.shutdown()
            server.server_close()
        self.assertEqual(found, [{"name": "app.example.com", "status": 200, "title": "App"}])

    def test_name_checks(self):
        self.assertIsNone(names.clean("-o/etc/passwd"))
        self.assertIsNone(names.clean("a.com;id"))
        self.assertFalse(names.in_domain_scope("notexample.com", ["example.com"]))
        self.assertTrue(names.in_domain_scope("a.example.com", ["*.example.com"]))


class PriorityTests(unittest.TestCase):
    def test_cpe_and_priority(self):
        self.assertEqual(cve.cpe23("cpe:/a:f5:nginx:1.18.0"), "cpe:2.3:a:f5:nginx:1.18.0")
        for skipped in ("cpe:/o:linux:linux_kernel", "cpe:/a:f5:nginx", ""):
            self.assertIsNone(cve.cpe23(skipped))
        self.assertEqual(cve.priority(cve.tags(6379, {}), []), "high")
        self.assertEqual(cve.priority(cve.tags(22, {}), []), "medium")
        self.assertEqual(cve.priority(cve.tags(8000, {}), []), "low")


class NotifyAndScheduleTests(unittest.TestCase):
    def test_message_and_csv_are_safe(self):
        events = [{"event": "opened", "ip": "141.203.0.5", "port": 443}]
        self.assertNotIn("141.203.0.5", notify.message("t", events, True))
        self.assertIn("opened 141.203.0.5:443", notify.message("t", events, False))
        self.assertLess(len(notify.message("t", events * 500, False)), 2000)
        self.assertEqual(notify.safe_cell("=1+1"), "'=1+1")

    def test_unsent_until_a_channel_succeeds(self):
        store_ = mock.Mock()
        store_.unsent_changes.return_value = [{"event": "opened", "ip": "141.203.0.5", "port": 443}]
        channel = mock.Mock()
        with mock.patch.object(notify.settings, "DISCORD_WEBHOOK_URL", "https://hook.example"), \
             mock.patch.object(notify, "DiscordNotifier", return_value=channel):
            channel.send.return_value = False
            notify.send("t", store_)
            store_.mark_sent.assert_not_called()
            channel.send.return_value = True
            notify.send("t", store_)
        store_.mark_sent.assert_called_once()
        channel.send_file.assert_called_once()

    def test_schedule_leaves_other_cron_lines_alone(self):
        class Fake:
            text = "0 1 * * * backup\n"

            def available(self):
                return True

            def read(self):
                return self.text

            def write(self, text):
                self.text = text

        fake, old = Fake(), cron.backend
        cron.set_backend(fake)
        try:
            cron.set_schedule(True, "03:00")
            domain_block = fake.text
            self.assertEqual(schedule.put(True, "04:30", "weekly", 5, 500, True)["rate"], 500)
            self.assertIn("30 4 * * 5 ", fake.text)
            self.assertIn("run_network.py --rate 500 --passive", fake.text)
            self.assertEqual(cron.get()["time"], "03:00")
            schedule.put(True, "04:30", "3days", 5, 500, False)
            self.assertIn("30 4 1,4,7,10,13,16,19,22,25,28,31 * * ", fake.text)
            self.assertNotIn("--passive", fake.text)
            schedule.put(True, "04:30", "daily", 5, 500, True)
            self.assertIn("30 4 * * * ", fake.text)
            off = schedule.put(False, "04:30", "monthly", 5, 500, True)
            self.assertEqual((off["enabled"], off["every"], off["rate"]), (False, "monthly", 500))
            self.assertEqual(fake.text, domain_block)
            with self.assertRaises(cron.CronError):
                schedule.put(True, "04:30", "hourly", 5, 500, True)
        finally:
            cron.set_backend(old)


class ToolInstallTests(unittest.TestCase):
    def test_installs_once_per_version_and_only_when_needed(self):
        with mock.patch.dict(os.environ, {"INVOCATION_ID": "x"}), \
             mock.patch.object(tools, "can_install", return_value=True), \
             mock.patch.object(tools, "missing", return_value=["naabu"]), \
             mock.patch.object(tools, "_commit", return_value="abc"), \
             mock.patch.object(tools, "install", return_value=True) as install:
            self.assertTrue(tools.install_after_update())
            self.assertFalse(tools.install_after_update())      # same version: not again
            install.assert_called_once()
        with mock.patch.object(tools, "can_install", return_value=False):
            self.assertFalse(tools.install_after_update())


class Ipv6Tests(unittest.TestCase):
    def test_tree_walk_and_blocks(self):
        hosts = ["2a00:1ba0:2::5", "2a00:1ba0:2:ff::1"]
        live = [ipv6.reverse_name(int(ipaddress.ip_address(h)), 32) for h in hosts]

        def answer(names_):
            return {n for n in names_ if any(x == n or x.endswith("." + n) for x in live)}

        with mock.patch.object(ipv6, "noerror", answer):
            self.assertEqual(sorted(ipv6.walk("2a00:1ba0:2::/48")), sorted(hosts))
            self.assertEqual(ipv6.walk("2a00:1ba0:2::/50"), ["2a00:1ba0:2::5", "2a00:1ba0:2:ff::1"])
        with mock.patch.object(ipv6, "noerror", lambda n: set(n)):      # wildcard zone
            self.assertEqual(ipv6.walk("2a00:1ba0:2::/48"), [])
        self.assertEqual(ipv6.neighbours(["2a00:1ba0:2::5", "2a00:1ba0:2::9"]), ["2a00:1ba0:2::/120"])


class DiscoveryTests(unittest.TestCase):
    def test_parse_both_naabu_formats(self):
        out = '{"ip":"141.203.0.1","port":80}\nnoise\n{"ip":"141.203.0.1","port":{"Port":443}}'
        self.assertEqual(ports.parse(out), {("141.203.0.1", 80), ("141.203.0.1", 443)})

    def test_port_states(self):
        self.assertEqual(store.transition(None, True, True, False), ("open", 0, "opened"))
        self.assertEqual(store.transition({"state": "open"}, True, False, True), ("open", 1, None))
        self.assertEqual(store.transition({"state": "open", "misses": 1}, True, False, False), ("closed", 2, "closed"))
        self.assertEqual(store.transition({"state": "open"}, False, False, False), ("open", 0, None))
        self.assertEqual(store.transition(None, True, False, True), ("passive", 0, None))

    def test_resume_and_scope(self):
        fake, calls = FakeStore(), []

        def naabu(ips, rate, wanted=None):
            calls.append(ips[0])
            if ips[0].startswith("141.203.1.") and len(calls) == 2:
                raise ports.PortScanError("stop here")
            return {("8.8.8.8", 80), (ips[0], 80)}

        values = ["141.203.0.0/23"]
        with mock.patch.object(runner.passive, "internetdb", return_value={}), \
             mock.patch.object(runner.passive, "ptr", return_value={}), \
             mock.patch.object(runner.ports, "naabu", naabu):
            # One bad block must not raise and must not stop the rest of the scan.
            failed = runner.run("t", values, [], fake)
            self.assertEqual(failed, 1)
            runner.run("t", values, [], fake)      # the failed block alone is retried
        self.assertEqual(calls, ["141.203.0.0", "141.203.1.0", "141.203.1.0"])
        self.assertEqual([f for _, f in fake.saved], [{("141.203.0.0", 80)}, {("141.203.1.0", 80)}])

    def test_block_failure_does_not_abort_the_scan(self):
        fake, seen = FakeStore(), []

        def scan_unit(unit, *a, **k):
            seen.append(unit)
            if unit == "10.0.1.0/24":
                raise RuntimeError("simulated tool crash")

        with mock.patch.object(runner, "scan_unit", scan_unit), \
             mock.patch.object(runner, "work_units", return_value=["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"]), \
             mock.patch.object(runner.ipv6, "discover", return_value=[]), \
             mock.patch.object(runner.names, "resolve", return_value={}):
            failed = runner.run("isolation-test", ["10.0.0.0/22"], [], fake, fresh=True)
            self.assertEqual(seen, ["10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24"])  # all three attempted
            self.assertEqual(failed, 1)
            seen.clear()
            runner.run("isolation-test", ["10.0.0.0/22"], [], fake)   # not fresh: only the failed one is retried
        self.assertEqual(seen, ["10.0.1.0/24"])


if __name__ == "__main__":
    unittest.main()
