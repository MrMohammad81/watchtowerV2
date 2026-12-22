#!/usr/bin/env python3
"""
Run Watchtower scans under a lock, and control them.

    python3 run_scan.py --trigger cron      # what the cron job runs
    python3 run_scan.py --trigger manual    # what the UI's "Run scan" runs
    python3 run_scan.py --status            # print the scan status as JSON
    python3 run_scan.py --stop              # stop the running scan

Only one scan runs at a time. If a scan is already running (started by cron or
by hand), a new run exits immediately with code 75 and does nothing, so a
scheduled run is skipped while a scan is still going.

The thread count comes from settings (data/runtime.json overrides
config/settings.py); --threads overrides it for one run.
"""
import argparse
import json
import os
import signal
import subprocess
import sys
import time

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from core import preflight, run_control  # noqa: E402

EXIT_ALREADY_RUNNING = 75
STOP_GRACE_SECONDS = 20


def _killpg(pid, sig):
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def run_scan(args):
    from config import settings  # read here so --status/--stop stay lightweight

    lock_fd = run_control.acquire()

    if lock_fd is None:
        print("A scan is already running; skipping this run.")
        return EXIT_ALREADY_RUNNING

    # The scanner process inherits the lock, so it stays held until the scan
    # itself ends, even if this runner is killed.
    os.set_inheritable(lock_fd, True)

    reasons = [] if os.environ.get("WATCHTOWER_SKIP_RUNNER_PREFLIGHT") else preflight.problems(args.targets_file)
    if reasons:
        now = run_control.utc_now()
        run_control.update_state(status="idle", pid=None, started_at=None, trigger=None, threads=None,
                                 last_result="failed", last_exit_code=None, last_error=" ".join(reasons),
                                 last_started_at=now, last_finished_at=now, last_trigger=args.trigger, last_duration_sec=0)
        os.close(lock_fd)
        print("Scan not started: " + " ".join(reasons))
        return 1

    threads = args.threads or settings.THREADS
    targets_file = args.targets_file or os.path.join(BASE_DIR, "data", "targets.yml")

    cmd = [sys.executable, args.main_script, "--targets-file", targets_file]
    if args.threads:
        cmd += ["--threads", str(args.threads)]

    started_at = run_control.utc_now()
    started_clock = time.monotonic()
    stop = {"requested": False, "at": None}
    holder = {"child": None}

    def on_signal(signum, frame):
        stop["requested"] = True
        if stop["at"] is None:
            stop["at"] = time.monotonic()
        if holder["child"] is not None:
            _killpg(holder["child"].pid, signal.SIGTERM)

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    run_control.update_state(
        status="running",
        pid=os.getpid(),
        started_at=started_at,
        trigger=args.trigger,
        threads=threads,
    )

    # New session: the scanner and every tool it starts share one process
    # group, so a stop can end all of them together.
    child = subprocess.Popen(cmd, cwd=BASE_DIR, start_new_session=True, pass_fds=[lock_fd])
    holder["child"] = child

    if stop["requested"]:
        _killpg(child.pid, signal.SIGTERM)

    while True:
        try:
            exit_code = child.wait(timeout=1)
            break
        except subprocess.TimeoutExpired:
            if stop["requested"] and time.monotonic() - stop["at"] > STOP_GRACE_SECONDS:
                _killpg(child.pid, signal.SIGKILL)

    if stop["requested"]:
        # Tools started by the scanner may outlive it; end the whole group.
        _killpg(child.pid, signal.SIGTERM)
        time.sleep(2)
        _killpg(child.pid, signal.SIGKILL)
        result = "stopped"
    elif exit_code == 0:
        result = "finished"
    else:
        result = "failed"

    run_control.update_state(
        status="idle",
        pid=None,
        started_at=None,
        trigger=None,
        threads=None,
        last_result=result,
        last_error=None,
        last_exit_code=exit_code,
        last_started_at=started_at,
        last_finished_at=run_control.utc_now(),
        last_trigger=args.trigger,
        last_duration_sec=int(time.monotonic() - started_clock),
    )

    os.close(lock_fd)
    print(f"Scan {result} (exit code {exit_code}).")
    return 1 if result == "failed" else 0


def main():
    parser = argparse.ArgumentParser(description="Run and control Watchtower scans")
    parser.add_argument("--trigger", choices=["cron", "manual"], default="manual",
                        help="who started this run (recorded in the status)")
    parser.add_argument("--threads", type=int, help="threads for this run only")
    parser.add_argument("--targets-file", help="targets YAML (default: data/targets.yml)")
    parser.add_argument("--main-script", default=os.path.join(BASE_DIR, "main.py"),
                        help=argparse.SUPPRESS)
    parser.add_argument("--status", action="store_true", help="print scan status as JSON")
    parser.add_argument("--stop", action="store_true", help="stop the running scan")
    args = parser.parse_args()

    if args.status:
        print(json.dumps(run_control.get_status(), indent=2))
        return 0

    if args.stop:
        if run_control.request_stop():
            print("Stop requested.")
            return 0
        print("No scan is running.")
        return 1

    return run_scan(args)


if __name__ == "__main__":
    sys.exit(main())
