"""
Shared scan control: lock, state file, status and stop.

Used by run_scan.py (cron and the UI's Run scan button) and, later, by the
web backend. Only one scan can run at a time: the running scan holds an
exclusive flock on data/run/scan.lock, and the OS releases it automatically if
the process dies, so a crash can never leave the scanner "stuck".

State lives in data/run/scan_state.json (written atomically).
"""
try:
    import fcntl
except ImportError:  # Windows: scanning is Linux/macOS only, the web UI can still run
    fcntl = None
import json
import os
import signal
import tempfile
import time
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RUN_DIR = os.environ.get("WATCHTOWER_RUN_DIR") or os.path.join(BASE_DIR, "data", "run")
LOCK_FILE = os.path.join(RUN_DIR, "scan.lock")
STATE_FILE = os.path.join(RUN_DIR, "scan_state.json")


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _ensure_dir():
    os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)


# ----------------------------- lock ----------------------------- #

def acquire(retries=3, delay=0.2):
    """
    Take the scan lock. Returns an open file descriptor that must stay open for
    as long as the scan runs, or None if another scan holds the lock.
    A few short retries cover the moment a status check briefly holds the lock.
    """
    if fcntl is None:
        raise RuntimeError("Scan control needs Linux or macOS")
    _ensure_dir()
    fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)

    for attempt in range(retries):
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if attempt < retries - 1:
                time.sleep(delay)

    os.close(fd)
    return None


def lock_is_held():
    """True if some process currently holds the scan lock."""
    if fcntl is None:
        return False
    _ensure_dir()
    fd = os.open(LOCK_FILE, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    finally:
        os.close(fd)


# ----------------------------- state ----------------------------- #

def read_state():
    try:
        with open(STATE_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def write_state(state):
    _ensure_dir()
    fd, tmp_path = tempfile.mkstemp(dir=RUN_DIR, prefix=".state-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, STATE_FILE)
    except BaseException:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)
        raise


def update_state(**changes):
    state = read_state()
    state.update(changes)
    write_state(state)
    return state


# ----------------------------- status / stop ----------------------------- #

def get_status():
    """
    What the UI shows. `running` comes from the lock, not from the state file,
    so a scan that died without cleaning up is reported as failed instead of
    running forever.
    """
    state = read_state()
    running = lock_is_held()

    if state.get("status") == "running" and not running:
        state = update_state(
            status="idle",
            pid=None,
            started_at=None,
            last_result="failed",
            last_exit_code=None,
            last_finished_at=utc_now(),
            last_started_at=state.get("started_at"),
            last_trigger=state.get("trigger"),
            last_duration_sec=None,
        )

    status = {
        "running": running,
        "pid": state.get("pid") if running else None,
        "trigger": state.get("trigger") if running else None,
        "started_at": state.get("started_at") if running else None,
        "threads": state.get("threads") if running else None,
        "elapsed_sec": None,
        "last_result": state.get("last_result"),
        "last_trigger": state.get("last_trigger"),
        "last_started_at": state.get("last_started_at"),
        "last_finished_at": state.get("last_finished_at"),
        "last_duration_sec": state.get("last_duration_sec"),
        "last_exit_code": state.get("last_exit_code"),
        "last_error": state.get("last_error"),
    }

    if running and status["started_at"]:
        try:
            started = datetime.fromisoformat(status["started_at"])
            status["elapsed_sec"] = int((datetime.now(timezone.utc) - started).total_seconds())
        except ValueError:
            pass

    return status


def request_stop():
    """
    Ask the running scan to stop. Returns True if a stop signal was sent,
    False if nothing is running. The runner then stops the scan and records
    the result as "stopped".
    """
    status = get_status()
    pid = status["pid"]

    if not status["running"] or not pid:
        return False

    try:
        os.kill(pid, signal.SIGTERM)
    except ProcessLookupError:
        return False

    return True
