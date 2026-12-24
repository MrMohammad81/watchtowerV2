"""Passive enrichment: Shodan InternetDB and reverse DNS.

InternetDB is optional enrichment. A missing record (including Shodan's
"No information available" response) must never abort the network scan.
Reverse-DNS failures remain visible to the caller through PassiveError.
"""

import json
import logging
import os
import subprocess
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor

import requests

URL = "https://internetdb.shodan.io/{}"
LOG = logging.getLogger(__name__)

# Retry only conditions that may be temporary. A missing InternetDB record
# is a normal result, not an error.
_RETRIES = 4
_TIMEOUT = 15
_RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class PassiveError(RuntimeError):
    """Raised when a passive helper other than optional InternetDB fails."""


def _is_no_data(payload):
    """Recognize Shodan's no-record JSON response."""
    if not isinstance(payload, dict):
        return True

    detail = payload.get("detail")
    if isinstance(detail, str) and (
        "no information available" in detail.strip().lower()
        or "not found" in detail.strip().lower()
    ):
        return True

    # InternetDB records normally contain one or more of these fields.
    known_fields = {"ip", "ports", "hostnames", "cpes", "vulns", "tags"}
    return not any(key in payload for key in known_fields)


def _one(ip):
    """Return (ip, data); data=None means no usable InternetDB record."""
    for attempt in range(_RETRIES):
        try:
            response = requests.get(URL.format(ip), timeout=_TIMEOUT)

            if response.status_code == 404:
                # Shodan commonly uses 404 for an address with no record.
                return ip, None

            if response.status_code == 200:
                try:
                    payload = response.json()
                except ValueError:
                    LOG.warning("InternetDB returned invalid JSON for %s", ip)
                    return ip, None

                if _is_no_data(payload):
                    return ip, None

                return ip, payload

            if response.status_code not in _RETRYABLE_STATUS:
                LOG.warning(
                    "InternetDB returned HTTP %s for %s; continuing without enrichment",
                    response.status_code,
                    ip,
                )
                return ip, None

            LOG.warning(
                "InternetDB temporarily returned HTTP %s for %s (attempt %s/%s)",
                response.status_code,
                ip,
                attempt + 1,
                _RETRIES,
            )

        except requests.RequestException as exc:
            LOG.warning(
                "InternetDB request failed for %s (attempt %s/%s): %s",
                ip,
                attempt + 1,
                _RETRIES,
                exc,
            )

        if attempt + 1 < _RETRIES:
            time.sleep(min(2 ** attempt, 8))

    # Do not raise here: InternetDB is optional and must not stop discovery.
    LOG.warning("InternetDB unavailable for %s; continuing without enrichment", ip)
    return ip, None


def internetdb(ips, workers=5):
    """Return {ip: InternetDB_record}; missing/failed lookups are omitted.

    The return shape is intentionally unchanged for network.runner and the
    storage layer. A missing key means InternetDB had no usable data.
    """
    unique_ips = list(dict.fromkeys(str(ip) for ip in ips))
    if not unique_ips:
        return {}

    try:
        worker_count = max(1, int(workers))
    except (TypeError, ValueError):
        worker_count = 5

    results = {}
    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        for ip, data in pool.map(_one, unique_ips):
            if data:
                results[ip] = data

    return results


def ptr(ips):
    """Resolve reverse DNS names using dnsx (existing behavior preserved)."""
    addresses = list(dict.fromkeys(str(ip) for ip in ips))
    if not addresses:
        return {}

    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write("\\n".join(addresses))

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
