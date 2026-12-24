"""Sources that never touch the target: Shodan InternetDB and reverse DNS."""
import json
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import requests

URL = "https://internetdb.shodan.io/{}"


class PassiveError(RuntimeError):
    pass


def _one(session, ip):
    for attempt in range(5):
        try:
            r = session.get(URL.format(ip), timeout=20)
            if r.status_code == 404:        # nothing known about this address
                return ip, None
            if r.status_code == 200:
                return ip, r.json()
        except (requests.RequestException, ValueError):
            pass
        time.sleep(2 ** attempt)            # rate limit or temporary error
    raise PassiveError(f"InternetDB kept failing for {ip}")


def internetdb(ips, workers=5):
    with requests.Session() as session, ThreadPoolExecutor(max_workers=workers) as pool:
        return {ip: data for ip, data in pool.map(lambda ip: _one(session, ip), ips) if data}


def ptr(ips):
    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(ips))
        run = subprocess.run(["dnsx", "-l", path, "-ptr", "-json", "-silent"],
                             capture_output=True, text=True, timeout=600)
        if run.returncode != 0:
            raise PassiveError(f"dnsx failed: {run.stderr.strip()[-200:]}")
        found = {}
        for line in run.stdout.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("ptr"):
                found[row.get("host")] = [n.rstrip(".").lower() for n in row["ptr"]]
        return found
    finally:
        os.remove(path)
