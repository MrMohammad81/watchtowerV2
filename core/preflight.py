"""
What must be true before a scan can do anything useful.

Used by the web interface (to grey out "Run scan" and say why) and by
run_scan.py (so cron fails with a clear message instead of hanging).
"""
import importlib
import os
import shutil

import yaml

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REQUIRED_TOOLS = ["httpx", "dnsx"]


def targets_path():
    return os.environ.get("WATCHTOWER_TARGETS") or os.path.join(BASE_DIR, "data", "targets.yml")


def domain_count(path=None):
    try:
        with open(path or targets_path(), "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError):
        return 0
    total = 0
    for target in data.get("targets") or []:
        if isinstance(target, dict):
            total += len(target.get("domains") or [])
    return total


def mongo_ok(timeout_ms=3000):
    try:
        import pymongo
        from config import settings
        importlib.reload(settings)    # pick up a MongoDB address saved after this process started
        client = pymongo.MongoClient(settings.MONGO_URI, serverSelectionTimeoutMS=timeout_ms)
        client.admin.command("ping")
        return True
    except Exception:
        return False


def problems(targets_file=None):
    """A list of plain-language reasons a scan cannot start (empty = ready)."""
    found = []
    if not mongo_ok():
        found.append("Cannot connect to the database (MongoDB).")
    if domain_count(targets_file) == 0:
        found.append("There is nothing to scan yet: add a company with at least one domain.")
    if not os.environ.get("WATCHTOWER_SKIP_TOOL_CHECK"):
        missing = [t for t in REQUIRED_TOOLS if shutil.which(t) is None]
        if missing:
            found.append("Required tool not installed: " + ", ".join(missing) + ".")
    return found
