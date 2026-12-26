#!/usr/bin/env python3
"""
Network discovery for one company (or all).

    python3 run_network.py --company NAME [--passive] [--rate 1000] [--fresh]
"""
import argparse
import os
import shutil
import sys
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)
os.environ["PATH"] += os.pathsep + os.path.expanduser("~/go/bin") + os.pathsep + "/usr/local/bin"

from config import runtime_config, settings  # noqa: E402
from network import control, notify, runner  # noqa: E402
from network.store import Store  # noqa: E402
from utils import logger  # noqa: E402


def now():
    return datetime.now(timezone.utc).isoformat()


def main():
    parser = argparse.ArgumentParser(description="WatchTower network discovery")
    parser.add_argument("--company", help="Only this company (default: all with a network scope)")
    parser.add_argument("--passive", action="store_true", help="Do not send packets to the targets")
    parser.add_argument("--rate", type=int, default=1000, help="Packets per second")
    parser.add_argument("--fresh", action="store_true", help="Ignore saved progress")
    parser.add_argument("--full-port", metavar="IP", help="All ports of one in-scope address (needs --company)")
    args = parser.parse_args()
    if args.full_port and (args.passive or not args.company):
        parser.error("--full-port needs --company and cannot be passive")
    if not 1 <= args.rate <= 10000:
        parser.error("--rate must be between 1 and 10000")

    missing = [t for t in (["dnsx"] if args.passive else ["dnsx", "naabu", "nmap", "tlsx", "httpx", "curl"]) if not shutil.which(t)]
    if missing:
        logger.error(f"Missing tools: {', '.join(missing)}. Run the installer again (sudo python3 install.py).")
        return 2

    import pymongo
    from web import targets

    companies = [t for t in targets._load()["targets"]
                 if t.get("networks") and (not args.company or str(t.get("name")) == args.company)]
    if not companies:
        logger.error("No network scope found. Add it on the Network page first.")
        return 2

    lock = control.acquire()
    if lock is None:
        logger.warning("A network scan is already running.")
        return 0
    try:
        os.setpgrp()                     # so that Stop also ends naabu and dnsx
    except OSError:
        pass
    state = {"result": "running", "pid": os.getpid(), "started": now(), "passive": args.passive}
    control.write_json(control.STATE_FILE, state)
    client = pymongo.MongoClient(runtime_config.load().get("MONGO_URI") or settings.MONGO_URI,
                                 serverSelectionTimeoutMS=5000)
    any_failed = False
    try:
        for entry in companies:
            name = str(entry["name"])

            def report(done, total, name=name):
                state.update(company=name, done=done, total=total)
                control.write_json(control.STATE_FILE, state)
                logger.info(f"{name}: {done}/{total} chunks")

            store = Store(client, name)
            roots = [str(d).lower() for d in entry.get("domains") or []]
            try:
                if args.full_port:
                    report(0, 1)
                    runner.scan_host(args.full_port, [i["value"] for i in entry["networks"]],
                                     entry.get("exclude") or [], store, args.rate, roots)
                    report(1, 1)
                else:
                    failed = runner.run(name, [i["value"] for i in entry["networks"]], entry.get("exclude") or [],
                                        store, args.rate, not args.passive, args.fresh, report, roots)
                    any_failed = any_failed or bool(failed)
            except Exception as e:
                # One company must not stop every other company from being scanned this run.
                any_failed = True
                logger.error(f"{name}: network scan failed, continuing with the next company: {e!r}")
                continue
            try:
                notify.send(name, store)
                if not args.passive and not args.full_port:
                    store.set_baseline()
            except Exception as e:          # a message problem must not fail the scan
                logger.error(f"Notification failed: {e}")
        state.update(result="finished_with_errors" if any_failed else "finished")
        return 1 if any_failed else 0
    except Exception as e:
        logger.error(f"Network scan failed: {e}")
        state.update(result="failed", error=str(e)[:300])
        return 1
    finally:
        state["finished"] = now()
        control.write_json(control.STATE_FILE, state)


if __name__ == "__main__":
    sys.exit(main())
