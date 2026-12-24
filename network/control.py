"""Lock, state and resume progress for network scans, separate from domain scans."""
import json
import os
import signal
import tempfile

try:
    import fcntl
except ImportError:
    fcntl = None

from core import run_control

LOCK_FILE = os.path.join(run_control.RUN_DIR, "network.lock")
STATE_FILE = os.path.join(run_control.RUN_DIR, "network_state.json")


def _dir():
    os.makedirs(run_control.RUN_DIR, mode=0o700, exist_ok=True)


def acquire():
    """Return a file descriptor to keep open while scanning, or None if busy."""
    _dir()
    fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None


def running():
    _dir()
    fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    _dir()
    fd, tmp = tempfile.mkstemp(dir=run_control.RUN_DIR, prefix=".net-", suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(data, f)
    os.replace(tmp, path)


def progress_file(company):
    safe = "".join(c if c.isalnum() else "_" for c in company)
    return os.path.join(run_control.RUN_DIR, f"network_progress_{safe}.json")


def status():
    state = read_json(STATE_FILE, {})
    state["running"] = running()
    if not state["running"] and state.get("result") == "running":
        state["result"] = "interrupted"
    return state


def stop():
    """Stop the running scan and the tools it started. Finished chunks are kept."""
    state = status()
    if not state["running"] or not state.get("pid"):
        return False
    try:
        os.killpg(state["pid"], signal.SIGTERM)
    except ProcessLookupError:
        return False
    write_json(STATE_FILE, {**state, "result": "stopped", "running": False})
    return True
