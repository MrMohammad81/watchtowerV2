"""What runs on the open ports: nmap -sV, tlsx and httpx. Only ip:port is sent, never a name."""
import json
import os
import subprocess
import tempfile
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor


class ServiceError(RuntimeError):
    pass


def address(ip, port):
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def _run(cmd, timeout=1800):
    run = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
    if run.returncode != 0:
        raise ServiceError(f"{cmd[0]} failed: {run.stderr.strip()[-200:]}")
    return run.stdout


def _json_tool(cmd, targets):
    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(address(*t) for t in targets))
        rows = []
        for line in _run(cmd + ["-l", path, "-json", "-silent"]).splitlines():
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
        return rows
    finally:
        os.remove(path)


def parse_nmap(xml, ip):
    found = {}
    for port in ET.fromstring(xml).iter("port"):
        service = port.find("service")
        if service is None:
            continue
        found[(ip, int(port.get("portid")))] = {
            k: service.get(k, "")[:200] for k in ("name", "product", "version") if service.get(k)}
        cpes = [c.text for c in service.findall("cpe") if (c.text or "").startswith("cpe:/a:")]
        if cpes:
            found[(ip, int(port.get("portid")))]["cpe"] = cpes[0][:200]
    return found


def nmap(targets, rate):
    by_ip = {}
    for ip, port in targets:
        by_ip.setdefault(ip, []).append(port)

    def one(item):
        ip, ports = item
        cmd = ["nmap", "-sV", "--version-light", "-Pn", "-n", "--max-rate", str(max(1, rate // 5)),
               "--host-timeout", "5m", "-p", ",".join(map(str, sorted(ports))), "-oX", "-"]
        return parse_nmap(_run(cmd + (["-6"] if ":" in ip else []) + [ip], 600), ip)

    found = {}
    with ThreadPoolExecutor(max_workers=5) as pool:
        for part in pool.map(one, by_ip.items()):
            found.update(part)
    return found


def identify(targets, rate):
    """{(ip, port): details} for a list of open (ip, port)."""
    wanted = {address(*t): t for t in targets}
    details = {t: {} for t in targets}
    for key, service in nmap(targets, rate).items():
        if key in details and service:
            details[key]["service"] = service
    for row in _json_tool(["tlsx"], targets):
        key = wanted.get(address(row.get("host", ""), row.get("port", "")))
        if key and row.get("subject_cn", row.get("subject_an")):
            details[key]["tls"] = {
                "cn": str(row.get("subject_cn", ""))[:200],
                "san": sorted(str(n) for n in row.get("subject_an") or [])[:100],
                "issuer": str(row.get("issuer_cn", ""))[:200],
                "expires": str(row.get("not_after", "")),
                "version": str(row.get("tls_version", "")),
            }
    # redirects are not followed, so nothing outside the scanned address is requested
    for row in _json_tool(["httpx", "-sc", "-title", "-td", "-server", "-location", "-rl", str(min(rate, 150))],
                          targets):
        key = wanted.get(row.get("input"))
        if key:
            details[key]["web"] = {
                "url": str(row.get("url", ""))[:300], "status": row.get("status_code"),
                "title": str(row.get("title", ""))[:200], "server": str(row.get("webserver", ""))[:100],
                "location": str(row.get("location", ""))[:300],
                "tech": sorted(str(t) for t in row.get("tech") or [])[:30],
            }
    return details
