"""
Find addresses inside IPv6 ranges, which are far too large to sweep.
Reverse-DNS tree walk: a name under ip6.arpa that answers NOERROR has records
below it, NXDOMAIN means the whole branch is empty.
"""
import ipaddress
import json
import os
import secrets
import subprocess
import tempfile

from network import scope
from utils import logger

MAX_QUERIES = 60000     # per range
MAX_BRANCHES = 2000     # live branches followed per level


def reverse_name(value, nibbles):
    digits = f"{value:032x}"[:nibbles]
    return ".".join(reversed(digits)) + ".ip6.arpa"


def noerror(names):
    """The names that answer NOERROR."""
    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(names))
        run = subprocess.run(["dnsx", "-l", path, "-a", "-rcode", "noerror", "-json", "-silent"],
                             capture_output=True, text=True, timeout=900)
        if run.returncode != 0:
            raise RuntimeError(f"dnsx failed: {run.stderr.strip()[-200:]}")
        found = set()
        for line in run.stdout.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if row.get("status_code") == "NOERROR":
                found.add(str(row.get("host", "")).rstrip(".").lower())
        return found
    finally:
        os.remove(path)


def walk(network):
    """Addresses with reverse DNS inside `network`."""
    net = ipaddress.ip_network(network)
    start = net.prefixlen // 4                      # whole nibbles fixed by the prefix
    base = int(net.network_address)
    # a zone that says NOERROR to anything cannot be walked
    random_address = base | secrets.randbits(128 - net.prefixlen)
    if noerror([reverse_name(random_address, 32)]):
        logger.warning(f"{network}: reverse DNS answers every name, tree walk skipped")
        return []
    branches, queries = [base >> (128 - 4 * start)], 0
    for depth in range(start + 1, 33):
        names = {}
        for prefix in branches:
            for nibble in range(16):
                value = ((prefix << 4) | nibble) << (128 - 4 * depth)
                if ipaddress.ip_address(value) in net or depth * 4 < net.prefixlen:
                    names[reverse_name(value, depth)] = (prefix << 4) | nibble
        queries += len(names)
        if queries > MAX_QUERIES:
            logger.warning(f"{network}: reverse DNS walk stopped at its query limit")
            return []
        alive = noerror(names)
        branches = sorted(names[n] for n in alive if n in names)
        if len(branches) > MAX_BRANCHES:
            logger.warning(f"{network}: too many reverse DNS branches, following the first {MAX_BRANCHES}")
            branches = branches[:MAX_BRANCHES]
        if not branches:
            return []
    return [str(ipaddress.ip_address(v)) for v in branches if ipaddress.ip_address(v) in net]


def neighbours(addresses):
    """Servers are often numbered ::1, ::2 ... so try the first 256 of each known /64."""
    return sorted({str(ipaddress.ip_network(f"{a}/64", strict=False).network_address) + "/120" for a in addresses})


def discover(values, exclude, known_addresses, active):
    """Work units (/128 addresses and /120 blocks) for the IPv6 ranges in scope."""
    ranges = [n for n in scope.effective(values, exclude, 6) if n.prefixlen < 128]
    if not ranges:
        return []
    found = {a for a in known_addresses if ":" in a and scope.in_scope(a, values, exclude)}
    for net in ranges:
        found.update(a for a in walk(str(net)) if scope.in_scope(a, values, exclude))
    blocks = neighbours(found) if active else []
    covered = [ipaddress.ip_network(b) for b in blocks]
    singles = sorted(f"{a}/128" for a in found if not any(ipaddress.ip_address(a) in b for b in covered))
    return blocks + singles
