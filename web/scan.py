"""Start and stop scans from the web interface (the same runner cron uses)."""
import os
import subprocess
import sys
import threading
import time

from core import preflight, run_control

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class ScanError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def start():
    if run_control.fcntl is None:
        raise ScanError(501, "scan_unsupported", "Scanning needs Linux or macOS (use WSL2 on Windows).")
    if run_control.lock_is_held():
        raise ScanError(409, "scan_running", "A scan is already running.")

    reasons = preflight.problems()
    if reasons:
        raise ScanError(409, "cannot_scan", " ".join(reasons))

    os.makedirs(run_control.RUN_DIR, mode=0o700, exist_ok=True)
    log_path = os.path.join(run_control.RUN_DIR, "manual.log")
    cmd = [sys.executable, os.path.join(BASE_DIR, "run_scan.py"), "--trigger", "manual"]
    if os.environ.get("WATCHTOWER_MAIN_SCRIPT"):          # used by the sample-data preview and tests
        cmd += ["--main-script", os.environ["WATCHTOWER_MAIN_SCRIPT"]]

    with open(log_path, "ab") as log:
        proc = subprocess.Popen(cmd, cwd=BASE_DIR, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True)
    threading.Thread(target=proc.wait, daemon=True).start()   # collect the exit status, no zombie

    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        code = proc.poll()
        if code == 75:
            raise ScanError(409, "scan_running", "A scan is already running.")
        if code not in (None, 0):
            raise ScanError(500, "start_failed", f"The scan could not start (see {log_path}).")
        if code == 0 or run_control.get_status()["running"]:
            break
        time.sleep(0.1)
    return run_control.get_status()


def stop():
    if not run_control.request_stop():
        raise ScanError(409, "not_running", "No scan is running.")
