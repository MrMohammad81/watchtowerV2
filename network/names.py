"""IP <-> domain names, and virtual hosts. Names from certificates and DNS are untrusted input."""
import json
import os
import re
import subprocess
import tempfile
from urllib.parse import urlsplit

NAME_RE = re.compile(r"^(?=.{4,253}$)(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z]{2,63}$")
MAX_VHOSTS = 20     # names tried per ip:port


def clean(name):
    name = str(name or "").strip().rstrip(".").lower()
    return name if NAME_RE.match(name) else None


def in_domain_scope(name, roots, excluded=()):
    def under(domain):
        domain = domain.lower().removeprefix("*.")
        return name == domain or name.endswith("." + domain)
    return any(under(r) for r in roots) and not any(under(e) for e in excluded)


def resolve(names):
    """{name: set of addresses} with dnsx."""
    if not names:
        return {}
    fd, path = tempfile.mkstemp(suffix=".txt")
    try:
        with os.fdopen(fd, "w") as f:
            f.write("\n".join(sorted(names)))
        run = subprocess.run(["dnsx", "-l", path, "-a", "-aaaa", "-resp", "-json", "-silent"],
                             capture_output=True, text=True, timeout=900)
        if run.returncode != 0:
            raise RuntimeError(f"dnsx failed: {run.stderr.strip()[-200:]}")
        found = {}
        for line in run.stdout.splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            found[str(row.get("host", "")).lower()] = set(row.get("a") or []) | set(row.get("aaaa") or [])
        return found
    finally:
        os.remove(path)


def candidates(ip, info, ptrs, services):
    """{name: sources} that point at this address according to any source."""
    found = {}

    def add(raw, source):
        name = clean(raw)
        if name:
            found.setdefault(name, set()).add(source)

    for name in ptrs.get(ip, []):
        add(name, "ptr")
    for name in (info.get(ip) or {}).get("hostnames", []):
        add(name, "internetdb")
    for service in services:
        tls, web = service.get("tls") or {}, service.get("web") or {}
        for name in [tls.get("cn")] + tls.get("san", []):
            add(name, "certificate")
        try:
            add(urlsplit(web.get("location", "")).hostname, "redirect")
        except ValueError:
            pass
    return found


def request(scheme, ip, port, name=None):
    """
    One GET pinned to ip:port. With a name, Host and SNI are that name but the
    connection still goes to `ip`. Redirects are not followed; proxies and curlrc are ignored.
    """
    host = name or (f"[{ip}]" if ":" in ip else ip)
    fd, body = tempfile.mkstemp()
    os.close(fd)
    try:
        cmd = ["curl", "-q", "-sk", "--noproxy", "*", "--max-time", "10", "--max-filesize", "2000000",
               "-o", body, "-w", "%{http_code}"]
        if name:
            cmd += ["--resolve", f"{name}:{port}:{f'[{ip}]' if ':' in ip else ip}"]
        run = subprocess.run(cmd + [f"{scheme}://{host}:{port}/"], capture_output=True, text=True, timeout=20)
        if run.returncode != 0:
            return None
        with open(body, "rb") as f:
            page = f.read(200000).decode("utf-8", "replace")
        title = re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S)
        return {"status": int(run.stdout), "title": " ".join(title.group(1).split())[:200] if title else ""}
    finally:
        os.remove(body)


def vhosts(scheme, ip, port, names):
    """Names that answer differently from the bare address."""
    names = sorted(names)[:MAX_VHOSTS]
    if not names:
        return []
    bare = request(scheme, ip, port)
    found = []
    for name in names:
        answer = request(scheme, ip, port, name)
        if answer and answer != bare:
            found.append({"name": name, **answer})
    return found
