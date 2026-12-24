"""
Possible CVEs (Shodan CVEDB, by product version) and a simple priority.
A version match is a lead to verify by hand, never a confirmed vulnerability.
"""
import time

import requests

URL = "https://cvedb.shodan.io/cves"
KEEP = 10
RANK = {"high": 3, "medium": 2, "low": 1}
PORT_TAGS = {
    "database": {1433, 1521, 3306, 5432, 5984, 6379, 9042, 9200, 11211, 27017},
    "remote-access": {22, 23, 3389, 5900},
    "file-share": {21, 139, 445, 873, 2049},
    "mail": {25, 110, 143, 465, 587, 993, 995},
    "dns": {53},
    "vpn": {500, 1194, 1723, 4500},
}
SERVICE_TAGS = {"mysql": "database", "postgresql": "database", "redis": "database", "mongodb": "database",
                "ssh": "remote-access", "telnet": "remote-access", "ms-wbt-server": "remote-access",
                "vnc": "remote-access", "ftp": "file-share"}
PANEL_WORDS = ("login", "sign in", "admin", "dashboard", "jenkins", "grafana", "phpmyadmin", "kibana")


def cpe23(cpe):
    """nmap's cpe:/a:vendor:product:version -> CPE 2.3, only for applications with a version."""
    parts = str(cpe).split(":")
    if len(parts) < 5 or parts[1] != "/a" or not parts[4]:
        return None
    return "cpe:2.3:a:" + ":".join(parts[2:5])


def lookup(session, cpe):
    for attempt in range(3):
        try:
            r = session.get(URL, params={"cpe23": cpe, "limit": 1000}, timeout=30)
            if r.status_code == 404:
                return []
            if r.status_code == 200:
                return r.json().get("cves", [])
        except (requests.RequestException, ValueError, AttributeError):
            pass
        time.sleep(2 ** attempt)
    return None                                 # unknown, try again on the next scan


def tags(port, detail):
    found = {tag for tag, ports in PORT_TAGS.items() if port in ports}
    name = (detail.get("service") or {}).get("name")
    if name in SERVICE_TAGS:
        found.add(SERVICE_TAGS[name])
    title = str((detail.get("web") or {}).get("title", "")).lower()
    if any(word in title for word in PANEL_WORDS):
        found.add("login-or-admin")
    if detail.get("web"):
        found.add("web")
    return found


def priority(found_tags, cves):
    if any(c["kev"] for c in cves) or found_tags & {"database", "login-or-admin"}:
        return "high"
    if any((c["cvss"] or 0) >= 7 for c in cves) or found_tags & {"remote-access", "file-share"}:
        return "medium"
    return "low"


def assess(details, cache):
    """Add cves, tags and priority to the results of services.identify()."""
    with requests.Session() as session:
        for (_, port), detail in details.items():
            cpe = cpe23((detail.get("service") or {}).get("cpe", ""))
            cves, failed = [], False
            if cpe:
                if cache.get(cpe) is None:
                    cache[cpe] = lookup(session, cpe)
                failed = cache[cpe] is None
                cves = [{"id": str(c.get("cve_id", ""))[:30], "cvss": c.get("cvss"), "epss": c.get("epss"),
                         "kev": bool(c.get("kev"))} for c in cache[cpe] or []]
            cves.sort(key=lambda c: (c["kev"], c["epss"] or 0, c["cvss"] or 0), reverse=True)
            found = tags(port, detail)
            if any(c["kev"] for c in cves):
                found.add("kev")
            level = priority(found, cves)
            detail.update(cves=cves[:KEEP], cve_total=len(cves), cve_error=failed,
                          tags=sorted(found), priority=level, rank=RANK[level])
    return details
