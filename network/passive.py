"""Passive enrichment: reverse DNS only.

An earlier version also queried Shodan InternetDB, but its free endpoint
rate-limits hard (repeated HTTP 429) and often returns stale or empty
records, which made scans far slower without reliably better data. It has
been removed; port and service data now comes only from naabu/nmap (active)
and from ports already known from a previous scan (network/store.py).
Reverse-DNS failures remain visible to the caller through PassiveError.
"""

import json
import os
import subprocess
import tempfile


class PassiveError(RuntimeError):
    """Raised when a passive helper fails outright (not just finds nothing)."""


def ptr(ips):
    """Resolve reverse DNS names using dnsx."""
    addresses = list(dict.fromkeys(str(ip) for ip in ips))
    if not addresses:
        return {}

    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write("\n".join(addresses))

        run = subprocess.run(
            ["dnsx", "-l", path, "-ptr", "-json", "-silent"],
            capture_output=True,
            text=True,
            timeout=600,
        )
        if run.returncode != 0:
            raise PassiveError(f"dnsx failed: {run.stderr.strip()[-200:]}")

        found = {}
        for line in run.stdout.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue

            ptr_names = row.get("ptr")
            host = row.get("host")
            if host and isinstance(ptr_names, list):
                names = [
                    name.rstrip(".").lower()
                    for name in ptr_names
                    if isinstance(name, str) and name.strip()
                ]
                if names:
                    found[host] = names

        return found
    except subprocess.TimeoutExpired as exc:
        raise PassiveError("dnsx reverse-DNS lookup timed out") from exc
    except OSError as exc:
        raise PassiveError(f"could not run dnsx: {exc}") from exc
    finally:
        try:
            os.remove(path)
        except FileNotFoundError:
            pass
