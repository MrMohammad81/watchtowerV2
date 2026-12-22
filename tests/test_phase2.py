"""
Tests for the web backend (login, setup, reset, read-only API).

    pip install -r requirements-dev.txt
    python3 tests/test_phase2.py

MongoDB is replaced by mongomock, so no database is needed.
"""
import os
import sys
import tempfile
import unittest
import warnings
from datetime import datetime, timedelta
from unittest import mock

warnings.filterwarnings("ignore")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="wt-web-test-")
os.environ["WATCHTOWER_AUTH_FILE"] = os.path.join(TMP, "auth.json")
os.environ["WATCHTOWER_TARGETS"] = os.path.join(TMP, "targets.yml")
os.environ["WATCHTOWER_RUNTIME_FILE"] = os.path.join(TMP, "runtime.json")
os.environ["WATCHTOWER_RUN_DIR"] = os.path.join(TMP, "run")
sys.path.insert(0, ROOT)

import mongomock  # noqa: E402
import pymongo  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

pymongo.MongoClient = mongomock.MongoClient

from core import run_control  # noqa: E402
from web import auth, db, onboarding  # noqa: E402
from web.app import create_app  # noqa: E402

PASSWORD = "correct horse battery"
NOW = datetime.utcnow()

with open(os.environ["WATCHTOWER_TARGETS"], "w") as f:
    f.write("targets:\n  - name: company1\n    domains:\n      - example.com\n      - example.org\n"
            "  - name: company2\n    domains:\n      - test.com\n")


def doc(url, status="200", title="Home", tech=None, size=1000, bf=False, age_hours=100):
    return {"url": url, "status": status, "title": title, "tech": tech or [], "content_length": size,
            "bruteforce": bf, "created_at": NOW - timedelta(hours=age_hours),
            "updated_at": NOW - timedelta(hours=age_hours)}


def seed():
    client = db.get_client()
    c1 = client["company1_db"]
    c1["example_com_httpx_results"].insert_many([
        doc("https://admin.example.com", "403", "Admin Login", ["nginx", "php"], 4300, True, age_hours=2),
        doc("https://api.example.com", "200", "API Gateway", ["nginx", "node"], 12800, False, age_hours=50),
        doc("https://old.example.com", "404", "Not Found", ["apache"], 315, False, age_hours=90),
        doc("https://nosize.example.com", "200", "No size yet", [], None, False, age_hours=60),
        doc("https://evil.example.com", "200", "=HYPERLINK(\"http://x\")", [], 10, False, age_hours=70),
    ])
    c1["example_org_httpx_results"].insert_many([
        doc("https://staging.example.org", "403", "Forbidden", ["cloudflare"], 1100, True, age_hours=5),
        doc("https://jenkins.example.org", "200", "Dashboard [Jenkins]", ["jenkins", "java"], 48600, False, age_hours=40),
    ])
    c1["example_com_update_logs"].insert_many([
        {"url": "https://api.example.com", "diff": {"tech": {"old": ["nginx"], "new": ["nginx", "cloudflare"]}},
         "updated_at": NOW - timedelta(hours=1)},
        {"url": "https://old.example.com", "diff": {"status": {"old": "200", "new": "404"}},
         "updated_at": NOW - timedelta(hours=30)},
    ])
    c1["example_org_update_logs"].insert_one(
        {"url": "https://staging.example.org", "diff": {"status": {"old": "200", "new": "403"}},
         "updated_at": NOW - timedelta(hours=3)})
    client["company2_db"]["test_com_httpx_results"].insert_one(
        doc("https://beta.test.com", "200", "Beta Portal", ["nginx", "react"], 9700, False, age_hours=10))


def fresh():
    """New app, empty database seeded with test data, no account."""
    db.reset()
    seed()
    if os.path.exists(auth.AUTH_FILE):
        os.remove(auth.AUTH_FILE)
    for leftover in (onboarding.FILE, os.path.join(run_control.RUN_DIR, "setup_code")):
        if os.path.exists(leftover):
            os.remove(leftover)
    codes = []
    app = create_app(announce=codes.append)
    return app, codes


def signed_in(app):
    auth.create_user("owner", PASSWORD)
    client = TestClient(app)
    assert client.post("/api/auth/login", json={"username": "owner", "password": PASSWORD}).status_code == 200
    return client


class SetupAndLoginTests(unittest.TestCase):
    def test_first_run_setup_flow(self):
        app, codes = fresh()
        with TestClient(app) as client:
            self.assertEqual(len(codes), 1)
            self.assertRegex(codes[0], r"^[A-Z2-9]{4}-[A-Z2-9]{4}$")
            state = client.get("/api/auth/state").json()
            self.assertTrue(state["setup_required"])
            self.assertEqual(client.get("/api/overview").status_code, 401)

            bad = client.post("/api/auth/setup", json={"code": "AAAA-AAAA", "username": "owner", "password": PASSWORD})
            self.assertEqual(bad.status_code, 403)
            short = client.post("/api/auth/setup", json={"code": codes[0], "username": "owner", "password": "short"})
            self.assertEqual(short.status_code, 400)

            ok = client.post("/api/auth/setup", json={"code": codes[0].lower(), "username": "owner", "password": PASSWORD})
            self.assertEqual(ok.status_code, 200)
            self.assertEqual(client.get("/api/auth/state").json()["authenticated"], True)

            # the setup page is gone once an account exists
            again = client.post("/api/auth/setup", json={"code": codes[0], "username": "x1x", "password": PASSWORD})
            self.assertEqual(again.status_code, 404)
            self.assertEqual(os.stat(auth.AUTH_FILE).st_mode & 0o777, 0o600)
            with open(auth.AUTH_FILE) as f:
                self.assertNotIn(PASSWORD, f.read())

    def test_guessing_the_setup_code_gets_a_new_code(self):
        app, codes = fresh()
        with TestClient(app) as client:
            for _ in range(5):
                client.post("/api/auth/setup", json={"code": "ZZZZ-ZZZZ", "username": "owner", "password": PASSWORD})
            self.assertEqual(len(codes), 2)
            old = client.post("/api/auth/setup", json={"code": codes[0], "username": "owner", "password": PASSWORD})
            self.assertEqual(old.status_code, 403)

    def test_login_cookie_rate_limit_and_logout(self):
        app, _ = fresh()
        auth.create_user("owner", PASSWORD)
        client = TestClient(app)
        for _ in range(5):
            r = client.post("/api/auth/login", json={"username": "owner", "password": "wrong-password"})
            self.assertEqual(r.status_code, 401)
        limited = client.post("/api/auth/login", json={"username": "owner", "password": PASSWORD})
        self.assertEqual(limited.status_code, 429)
        self.assertIn("Retry-After", limited.headers)

        app, _ = fresh()
        auth.create_user("owner", PASSWORD)
        client = TestClient(app)
        r = client.post("/api/auth/login", json={"username": "owner", "password": PASSWORD})
        cookie = r.headers["set-cookie"].lower()
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=strict", cookie)
        self.assertIn("max-age=108000", cookie)
        self.assertEqual(client.get("/api/tree").status_code, 200)
        client.post("/api/auth/logout")
        self.assertEqual(client.get("/api/tree").status_code, 401)

    def test_session_expiry_is_reported(self):
        app, _ = fresh()
        client = signed_in(app)
        self.assertEqual(client.get("/api/tree").status_code, 200)
        with mock.patch.object(auth, "SESSION_HOURS", -1):
            expired = TestClient(app)
            expired.cookies.set("wt_session", auth.make_token())
        r = expired.get("/api/tree")
        self.assertEqual((r.status_code, r.json()["detail"]), (401, "session_expired"))
        self.assertTrue(expired.get("/api/auth/state").json()["session_expired"])
        forged = TestClient(app)
        forged.cookies.set("wt_session", "abc.def")
        self.assertEqual(forged.get("/api/tree").json()["detail"], "not_authenticated")

    def test_change_password_signs_out_other_sessions(self):
        app, _ = fresh()
        client = signed_in(app)
        other = TestClient(app)
        other.cookies.set("wt_session", client.cookies.get("wt_session"))

        wrong = client.post("/api/auth/change-password", json={"current_password": "nope-nope-nope", "new_password": "another long password"})
        self.assertEqual(wrong.status_code, 401)
        ok = client.post("/api/auth/change-password", json={"current_password": PASSWORD, "new_password": "another long password"})
        self.assertEqual(ok.status_code, 200)
        self.assertEqual(client.get("/api/tree").status_code, 200)   # this session was renewed
        self.assertEqual(other.get("/api/tree").status_code, 401)    # the old one was not
        again = TestClient(app).post("/api/auth/login", json={"username": "owner", "password": "another long password"})
        self.assertEqual(again.status_code, 200)

    def test_bad_origin_is_refused_and_docs_are_hidden(self):
        app, _ = fresh()
        client = signed_in(app)
        r = client.post("/api/auth/logout", headers={"Origin": "http://evil.example"})
        self.assertEqual(r.status_code, 403)
        ok = client.post("/api/auth/logout", headers={"Origin": "http://testserver"})
        self.assertEqual(ok.status_code, 200)
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(client.get(path).status_code, 404)


class ResetTests(unittest.TestCase):
    def setUp(self):
        self.app, _ = fresh()
        auth.create_user("owner", PASSWORD)
        self.client = TestClient(self.app)
        self.sent = []
        patches = [mock.patch("web.notify.is_configured", lambda c: c == "telegram"),
                   mock.patch("web.notify.send_reset_code", lambda c, code: self.sent.append((c, code)) or True)]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def test_reset_with_code(self):
        r = self.client.post("/api/auth/reset/request", json={"channel": "telegram"})
        self.assertEqual(r.status_code, 200)
        channel, code = self.sent[0]
        self.assertEqual((channel, len(code)), ("telegram", 6))

        new = "brand new password"
        self.assertEqual(self.client.post("/api/auth/reset/confirm", json={"code": "000000" if code != "000000" else "111111", "new_password": new}).status_code, 403)
        self.assertEqual(self.client.post("/api/auth/reset/confirm", json={"code": code, "new_password": "short"}).status_code, 400)
        self.assertEqual(self.client.post("/api/auth/reset/confirm", json={"code": code, "new_password": new}).status_code, 200)
        self.assertEqual(self.client.post("/api/auth/reset/confirm", json={"code": code, "new_password": new}).status_code, 403)  # single use
        login = TestClient(self.app).post("/api/auth/login", json={"username": "owner", "password": new})
        self.assertEqual(login.status_code, 200)

    def test_unconfigured_channel_failed_send_and_rate_limit(self):
        self.assertEqual(self.client.post("/api/auth/reset/request", json={"channel": "discord"}).status_code, 409)
        with mock.patch("web.notify.send_reset_code", lambda c, code: False):
            self.assertEqual(self.client.post("/api/auth/reset/request", json={"channel": "telegram"}).status_code, 502)
        self.assertEqual(self.client.post("/api/auth/reset/request", json={"channel": "telegram"}).status_code, 200)
        limited = self.client.post("/api/auth/reset/request", json={"channel": "telegram"})   # 4th request in 15 minutes
        self.assertEqual((limited.status_code, limited.json()["detail"]), (429, "too_many_attempts"))

    def test_code_dies_after_too_many_wrong_tries(self):
        self.client.post("/api/auth/reset/request", json={"channel": "telegram"})
        code = self.sent[0][1]
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.client.post("/api/auth/reset/confirm", json={"code": wrong, "new_password": "brand new password"})
        r = self.client.post("/api/auth/reset/confirm", json={"code": code, "new_password": "brand new password"})
        self.assertEqual(r.status_code, 403)


class ApiTests(unittest.TestCase):
    def setUp(self):
        self.app, _ = fresh()
        self.client = signed_in(self.app)

    def urls(self, path, **params):
        r = self.client.get(path, params=params)
        self.assertEqual(r.status_code, 200, r.text)
        return [i["url"] for i in r.json()["items"]], r.json()

    def test_everything_needs_a_session(self):
        anon = TestClient(self.app)
        for path in ("/api/tree", "/api/overview", "/api/subdomains", "/api/new", "/api/updates",
                     "/api/export.csv", "/api/scan/status"):
            self.assertEqual(anon.get(path).status_code, 401, path)

    def test_tree_uses_original_names_and_counts(self):
        data = self.client.get("/api/tree").json()["companies"]
        self.assertEqual([c["name"] for c in data], ["company1", "company2"])
        c1 = data[0]
        self.assertEqual([d["name"] for d in c1["domains"]], ["example.com", "example.org"])
        self.assertEqual((c1["subdomains"], c1["new_24h"]), (7, 2))
        self.assertEqual(c1["domains"][0]["subdomains"], 5)
        self.assertEqual(c1["domains"][0]["bruteforce"], 1)

    def test_company_domain_and_unknown(self):
        urls, body = self.urls("/api/subdomains", company="company1", per_page=50)
        self.assertEqual(body["total"], 7)
        urls, body = self.urls("/api/subdomains", company="company1", domain="example.org", per_page=50)
        self.assertEqual(sorted(urls), ["https://jenkins.example.org", "https://staging.example.org"])
        urls, body = self.urls("/api/subdomains", company="company1", domain="example_org", per_page=50)
        self.assertEqual(body["total"], 2)
        self.assertEqual(self.client.get("/api/subdomains", params={"company": "nope"}).status_code, 404)
        self.assertEqual(self.client.get("/api/subdomains", params={"company": "company1", "domain": "nope.com"}).status_code, 404)
        self.assertEqual(self.urls("/api/subdomains", per_page=50)[1]["total"], 8)

    def test_search(self):
        s = lambda q: sorted(self.urls("/api/subdomains", company="company1", q=q, per_page=50)[0])
        self.assertEqual(s("status:403"), ["https://admin.example.com", "https://staging.example.org"])
        self.assertEqual(s("tech:nginx status:200"), ["https://api.example.com"])
        self.assertEqual(s("tech:nginx -status:200"), ["https://admin.example.com"])
        self.assertEqual(s("title:\"admin login\""), ["https://admin.example.com"])
        self.assertEqual(s("bruteforce:true"), ["https://admin.example.com", "https://staging.example.org"])
        self.assertEqual(len(s("bruteforce:false")), 5)
        self.assertEqual(s("size:>10kb"), ["https://api.example.com", "https://jenkins.example.org"])
        self.assertEqual(s("size:1k-5k"), ["https://admin.example.com", "https://staging.example.org"])
        self.assertEqual(s("status:4xx"), ["https://admin.example.com", "https://old.example.com", "https://staging.example.org"])
        self.assertEqual(s("jenkins"), ["https://jenkins.example.org"])
        self.assertEqual(s("domain:example.org"), ["https://jenkins.example.org", "https://staging.example.org"])
        self.assertEqual(s(".*"), [])  # characters are matched literally, never as a pattern
        for bad in ("size:big", "bruteforce:maybe", "x " * 20):
            r = self.client.get("/api/subdomains", params={"q": bad})
            self.assertEqual((r.status_code, r.json()["detail"]), (400, "bad_search"), bad)

    def test_sorting_and_pagination_across_domains(self):
        everything, _ = self.urls("/api/subdomains", company="company1", sort="url", order="asc", per_page=50)
        self.assertEqual(everything, sorted(everything))

        paged = []
        for page in range(1, 5):
            urls, body = self.urls("/api/subdomains", company="company1", sort="url", order="asc", per_page=2, page=page)
            paged += urls
            self.assertEqual(body["total"], 7)
        self.assertEqual(paged, everything)

        asc, _ = self.urls("/api/subdomains", company="company1", sort="size", order="asc", per_page=50)
        desc, _ = self.urls("/api/subdomains", company="company1", sort="size", order="desc", per_page=50)
        self.assertEqual(asc[0], "https://nosize.example.com")      # no size yet sorts first when ascending
        self.assertEqual(desc[0], "https://jenkins.example.org")
        self.assertEqual(desc[-1], "https://nosize.example.com")
        by_age, _ = self.urls("/api/subdomains", company="company1", per_page=50)   # newest first
        self.assertEqual(by_age[:2], ["https://admin.example.com", "https://staging.example.org"])

        self.assertEqual(self.client.get("/api/subdomains", params={"per_page": 500}).status_code, 422)
        self.assertEqual(self.client.get("/api/subdomains", params={"page": 0}).status_code, 422)
        self.assertEqual(self.client.get("/api/subdomains", params={"sort": "tech"}).status_code, 422)

    def test_new_last_24_hours(self):
        urls, body = self.urls("/api/new", company="company1", per_page=50)
        self.assertEqual(sorted(urls), ["https://admin.example.com", "https://staging.example.org"])
        urls, _ = self.urls("/api/new", company="company1", domain="example.com", per_page=50)
        self.assertEqual(urls, ["https://admin.example.com"])
        urls, _ = self.urls("/api/new", company="company1", hours=72, q="status:200", per_page=50)
        self.assertEqual(sorted(urls), ["https://api.example.com", "https://evil.example.com",
                                        "https://jenkins.example.org", "https://nosize.example.com"])

    def test_updates(self):
        urls, body = self.urls("/api/updates", company="company1", per_page=50)
        self.assertEqual(urls, ["https://api.example.com", "https://staging.example.org", "https://old.example.com"])
        self.assertEqual(body["items"][0]["diff"]["tech"]["new"], ["nginx", "cloudflare"])
        self.assertEqual(self.urls("/api/updates", company="company1", field="status", per_page=50)[0],
                         ["https://staging.example.org", "https://old.example.com"])
        self.assertEqual(self.urls("/api/updates", company="company1", q="status:403", per_page=50)[0],
                         ["https://staging.example.org"])
        self.assertEqual(self.client.get("/api/updates", params={"q": "size:1"}).status_code, 400)

    def test_overview(self):
        data = self.client.get("/api/overview").json()
        self.assertEqual((data["companies"], data["domains"], data["subdomains"]), (2, 3, 8))
        self.assertEqual((data["new_24h"], data["updated_24h"], data["bruteforce"]), (3, 2, 2))
        self.assertEqual(data["recent_changes"][0]["url"], "https://api.example.com")
        self.assertEqual(len(data["latest_subdomains"]), 8)
        self.assertEqual(data["scan"]["running"], False)
        self.assertEqual(data["notifications"], {"telegram": False, "discord": False})

    def test_csv_export(self):
        r = self.client.get("/api/export.csv", params={"company": "company1", "domain": "example.com"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("attachment", r.headers["content-disposition"])
        lines = r.text.strip().splitlines()
        self.assertEqual(lines[0], "Company,Domain,URL,Status,Size,Title,Tech,BruteForce,First seen")
        self.assertEqual(len(lines), 6)
        self.assertIn("'=HYPERLINK", r.text)          # formulas are neutralised
        self.assertNotIn(",=HYPERLINK", r.text)
        filtered = self.client.get("/api/export.csv", params={"company": "company1", "q": "bruteforce:true"})
        self.assertEqual(len(filtered.text.strip().splitlines()), 3)
        self.assertEqual(self.client.get("/api/export.csv", params={"q": "size:x"}).status_code, 400)

    def test_database_down_gives_503(self):
        with mock.patch.object(db, "catalog", side_effect=pymongo.errors.ServerSelectionTimeoutError("down")):
            r = self.client.get("/api/tree")
        self.assertEqual((r.status_code, r.json()["detail"]), (503, "database_unavailable"))


if __name__ == "__main__":
    unittest.main(verbosity=1)
