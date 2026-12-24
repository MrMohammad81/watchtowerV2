"""Active port discovery with naabu (no shell, arguments only)."""
import json
import os
import subprocess
import tempfile


class PortScanError(RuntimeError):
    pass


def parse(output):
    found = set()
    for line in output.splitlines():
        try:
            row = json.loads(line)
            ip = row.get("ip") or row.get("host")
            port = row["port"]
            if isinstance(port, dict):          # older naabu versions
                port = port.get("Port", port.get("port"))
            if ip and port:
                found.add((ip, int(port)))
        except (ValueError, KeyError, TypeError, AttributeError):
            continue
    return found


def naabu(ips, rate, ports=None, full=False):
    """Scan top 100 ports, or exactly `ports`. Returns {(ip, port)}."""
    if not ips:
        return set()
    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(ips))
        cmd = ["naabu", "-list", path, "-rate", str(rate), "-retries", "1", "-json", "-silent"]
        if full:
            cmd += ["-p", "-"]                  # all 65535 ports
        else:
            cmd += ["-p", ",".join(map(str, sorted(ports)))] if ports else ["-top-ports", "100"]
        run = subprocess.run(cmd, capture_output=True, text=True, timeout=3600)
        if run.returncode != 0:
            raise PortScanError(f"naabu failed: {run.stderr.strip()[-200:]}")
        return parse(run.stdout)
    finally:
        os.remove(path)
