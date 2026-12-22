"""
First-run guide: API keys, then notifications, then the first company.

The steps are only enforced on a fresh install (the file is created when the
account is created). Without the file everything counts as finished, so older
installations are not locked out.
"""
import json
import os
import tempfile

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FILE = os.environ.get("WATCHTOWER_ONBOARDING_FILE") or os.path.join(BASE_DIR, "data", "onboarding.json")
STEPS = ("keys", "notifications")


def _read():
    try:
        with open(FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _write(data):
    os.makedirs(os.path.dirname(FILE), exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(FILE), prefix=".onboarding-", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, FILE)


def start():
    _write({step: False for step in STEPS})


def mark(step):
    if step not in STEPS:
        raise ValueError("Unknown step")
    data = _read() or {s: True for s in STEPS}
    data[step] = True
    _write(data)


def state():
    data = _read()
    if data is None:
        return {"keys": True, "notifications": True, "complete": True}
    result = {step: bool(data.get(step)) for step in STEPS}
    result["complete"] = all(result.values())
    return result
