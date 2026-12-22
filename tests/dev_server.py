"""
Preview the web interface with sample data. Needs no MongoDB and no scan.

    pip install -r requirements-dev.txt
    python3 tests/dev_server.py        # http://127.0.0.1:8001  (user: demo / demo-password-1)

Data and the demo account live in a temporary folder and disappear when it stops.
"""
import os
import random
import sys
import tempfile
import warnings
from datetime import datetime, timedelta

warnings.filterwarnings("ignore")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TMP = tempfile.mkdtemp(prefix="wt-demo-")
os.environ.setdefault("WATCHTOWER_AUTH_FILE", os.path.join(TMP, "auth.json"))
os.environ.setdefault("WATCHTOWER_TARGETS", os.path.join(TMP, "targets.yml"))
os.environ.setdefault("WATCHTOWER_RUNTIME_FILE", os.path.join(TMP, "runtime.json"))
os.environ.setdefault("WATCHTOWER_RUN_DIR", os.path.join(TMP, "run"))
sys.path.insert(0, ROOT)

import mongomock  # noqa: E402
import pymongo  # noqa: E402

pymongo.MongoClient = mongomock.MongoClient

from web import auth, cron, db  # noqa: E402

# Preview only: a crontab kept in memory, and a "scan" that just waits 25 seconds.
SLEEPER = os.path.join(TMP, "demo_scan.py")
with open(SLEEPER, "w") as f:
    f.write("import time\ntime.sleep(25)\n")
os.environ.setdefault("WATCHTOWER_MAIN_SCRIPT", SLEEPER)
os.environ.setdefault("WATCHTOWER_SKIP_TOOL_CHECK", "1")
os.environ.setdefault("WATCHTOWER_SKIP_RUNNER_PREFLIGHT", "1")


class MemoryCrontab:
    text = ""

    def available(self):
        return True

    def read(self):
        return self.text

    def write(self, text):
        self.text = text


cron.set_backend(MemoryCrontab())

with open(os.environ["WATCHTOWER_TARGETS"], "w") as f:
    f.write("targets:\n  - name: company1\n    domains:\n      - example.com\n      - example.org\n"
            "  - name: company2\n    domains:\n      - test.com\n")

rnd = random.Random(7)
NOW = datetime.utcnow()
WORDS = ["admin", "api", "staging", "dev", "beta", "vpn", "mail", "grafana", "jenkins", "shop", "cdn", "git", "portal",
         "auth", "docs", "status", "metrics", "sso", "files", "intranet"]
TITLES = ["Admin Login", "API Gateway", "Forbidden", "Not Found", "Dashboard [Jenkins]", "Webmail", "Beta Portal",
          "Access Denied", "Welcome to nginx!", "Sign in", "Grafana", "Redirect", ""]
TECHS = ["nginx", "php", "node", "apache", "cloudflare", "jenkins", "java", "react", "grafana", "go", "roundcube", "f5"]


def make(domain, count):
    docs = []
    for i in range(count):
        status = rnd.choices(["200", "403", "404", "301", "500"], [60, 15, 12, 10, 3])[0]
        age = rnd.choice([1, 3, 6, 12, 30, 60, 120, 300, 700])
        docs.append({"url": f"https://{WORDS[i % len(WORDS)]}{i // len(WORDS) or ''}.{domain}", "status": status,
                     "title": rnd.choice(TITLES), "tech": rnd.sample(TECHS, rnd.randint(0, 3)),
                     "content_length": rnd.choice([None, 315, 512, 1100, 4300, 12800, 48600, 250000]),
                     "bruteforce": rnd.random() < 0.25, "created_at": NOW - timedelta(hours=age),
                     "updated_at": NOW - timedelta(hours=age // 2)})
    # scanned sites control titles: this one must be shown as plain text
    docs[0]["title"] = '<img src=x onerror="document.title=\'hacked\'"> =cmd|calc'
    return docs


client = db.get_client()
SEED = [] if os.environ.get("WATCHTOWER_DEMO_EMPTY") else [("company1", "example.com", 83), ("company1", "example.org", 41), ("company2", "test.com", 17)]
if not SEED:   # an empty installation, to see the first-run experience
    with open(os.environ["WATCHTOWER_TARGETS"], "w") as f:
        f.write("targets: []\n")
for company, domain, count in SEED:
    key = domain.replace(".", "_")
    docs = make(domain, count)
    client[f"{company}_db"][f"{key}_httpx_results"].insert_many(docs)
    logs = []
    for d in rnd.sample(docs, 6):
        logs.append({"url": d["url"], "updated_at": NOW - timedelta(hours=rnd.randint(1, 80)),
                     "diff": rnd.choice([{"status": {"old": "200", "new": "403"}}, {"title": {"old": "Sign in", "new": d["title"]}},
                                         {"tech": {"old": ["nginx"], "new": ["nginx", "cloudflare"]}},
                                         {"status": {"old": "200", "new": "404"}, "tech": {"old": [], "new": ["apache"]}}])})
    client[f"{company}_db"][f"{key}_update_logs"].insert_many(logs)

if not auth.has_user() and not os.environ.get("WATCHTOWER_DEMO_FRESH"):
    auth.create_user("demo", "demo-password-1")

if __name__ == "__main__":
    import uvicorn
    from web.app import app

    print("\n  Preview with sample data: http://127.0.0.1:8001/   user: demo   password: demo-password-1\n", flush=True)
    uvicorn.run(app, host="127.0.0.1", port=8001, log_level="warning")
