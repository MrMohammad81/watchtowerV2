"""Network scope per company, stored in data/targets.yml next to the domains."""
import csv
import io
import ipaddress
import os
import subprocess
import sys
import threading

import requests

from network import control, names, schedule, scope
from network.notify import safe_cell
from network.store import Store
from web import db, targets

RIPESTAT = "https://stat.ripe.net/data/announced-prefixes/data.json"


def _view(entry):
    items = [dict(i) for i in entry.get("networks") or []]
    exclude = [str(x) for x in entry.get("exclude") or []]
    try:
        stats = scope.summary([i["value"] for i in items], exclude)
    except (ValueError, KeyError, TypeError):
        raise targets.TargetError(500, "bad_scope", "The network scope in targets.yml is not valid")
    return {"name": str(entry["name"]), "items": items, "exclude": exclude, "summary": stats}


def _find(data, company):
    entry = targets._entry(data, company)
    if entry is None:
        raise targets.TargetError(404, "not_found", "Unknown company")
    return entry


def listing():
    return [_view(t) for t in targets._load()["targets"] if isinstance(t, dict) and t.get("name")]


def add(company, text, exclude=False):
    hosts = []
    if exclude:                             # exclusions may also be domain names
        rest = []
        for line in (text or "").splitlines():
            host = names.clean(line)
            (hosts if host else rest).append(host or line)
        text = "\n".join(rest)
    items, errors = scope.parse_lines(text)
    items += [{"label": h, "value": h, "kind": "domain"} for h in hosts]
    if exclude and any(i["kind"] == "asn" for i in items):
        errors.append("Exclusions must be IPs or CIDRs")
    if errors or not items:
        raise targets.TargetError(400, "invalid_scope", "; ".join(errors[:5]) or "Nothing to add")
    with targets._lock:
        data = targets._load()
        entry = _find(data, company)
        if exclude:
            current = list(entry.get("exclude") or [])
            entry["exclude"] = current + [v for v in dict.fromkeys(i["value"] for i in items) if v not in current]
        else:
            current = list(entry.get("networks") or [])
            known = {i["value"] for i in current}
            for item in items:
                if item["value"] not in known:
                    known.add(item["value"])
                    current.append(item)
            entry["networks"] = current
        targets._save(data)
        if exclude:
            _purge(entry)
        return _view(entry)


def remove(company, value, exclude=False):
    targets._no_scan()
    with targets._lock:
        data = targets._load()
        entry = _find(data, company)
        if exclude:
            entry["exclude"] = [v for v in entry.get("exclude") or [] if v != value]
        else:
            entry["networks"] = [i for i in entry.get("networks") or [] if i["value"] != value]
        targets._save(data)
        _purge(entry)
        return _view(entry)


def _store(company):
    return Store(db.get_client(), company)


def _purge(entry):
    _store(str(entry["name"])).purge([i["value"] for i in entry.get("networks") or []], entry.get("exclude") or [])


def results(company, query, page):
    name = str(_find(targets._load(), company)["name"])
    return _store(name).page(query, max(1, page))


def start(company, passive, rate=None, full_port=None):
    """Scan one company, or every company with a network scope when `company` is None."""
    name = str(_find(targets._load(), company)["name"]) if company else None
    if control.running():
        raise targets.TargetError(409, "scan_running", "A network scan is already running")
    rate = rate or schedule.settings()["rate"]
    command = [sys.executable, os.path.join(db.BASE_DIR, "run_network.py"), "--rate", str(min(max(rate, 1), 10000))]
    if name:
        command += ["--company", name]
    if full_port:
        entry = _find(targets._load(), company)
        try:
            allowed = scope.in_scope(full_port, [i["value"] for i in entry.get("networks") or []], entry.get("exclude") or [])
        except ValueError:
            raise targets.TargetError(400, "invalid_scope", "Not an IP address")
        if not allowed:
            raise targets.TargetError(400, "invalid_scope", "That address is not in the scope")
        command += ["--full-port", str(ipaddress.ip_address(full_port))]
    if passive:
        command.append("--passive")
    os.makedirs(control.run_control.RUN_DIR, mode=0o700, exist_ok=True)
    log = os.path.join(control.run_control.RUN_DIR, "network.log")
    with open(log, "w") as out:
        process = subprocess.Popen(command, cwd=db.BASE_DIR, stdout=out, stderr=subprocess.STDOUT,
                                   start_new_session=True)
    try:
        if process.wait(timeout=2) != 0:       # fails at once when a tool or the scope is missing
            with open(log, errors="replace") as f:
                raise targets.TargetError(400, "scan_failed", f.read()[-300:])
    except subprocess.TimeoutExpired:
        threading.Thread(target=process.wait, daemon=True).start()   # reap it when it ends
    return control.status()


def host(company, ip):
    name = str(_find(targets._load(), company)["name"])
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        raise targets.TargetError(400, "invalid_scope", "Not an IP address")
    return _store(name).host(ip)


def summary(company):
    return _store(str(_find(targets._load(), company)["name"])).summary()


def export_csv(company):
    name = str(_find(targets._load(), company)["name"])
    store, out, page = _store(name), io.StringIO(), 1
    writer = csv.writer(out)
    writer.writerow(["ip", "port", "state", "priority", "service", "title", "domains", "cves"])
    while True:
        data = store.page("", page, 500)
        for r in data["rows"]:
            service, web = r["service"] or {}, r["web"] or {}
            writer.writerow([safe_cell(v) for v in (
                r["ip"], r["port"], r["state"], r["priority"],
                " ".join(filter(None, (service.get("name"), service.get("product"), service.get("version")))),
                web.get("title"), [d["name"] for d in r["domains"]], [c["id"] for c in r["cves"]])])
        if page * 500 >= data["total"]:
            return out.getvalue()
        page += 1


def prefixes(asn):
    """Announced prefixes of an ASN (RIPEstat). Only a preview: nothing is added."""
    try:
        kind, value = scope.parse_value(asn)
    except scope.ScopeError as e:
        raise targets.TargetError(400, "invalid_scope", str(e))
    if kind != "asn":
        raise targets.TargetError(400, "invalid_scope", "Not an ASN")
    try:
        response = requests.get(RIPESTAT, params={"resource": value}, timeout=20)
        response.raise_for_status()
        found = [p["prefix"] for p in response.json()["data"]["prefixes"]]
    except (requests.RequestException, ValueError, KeyError, TypeError):
        raise targets.TargetError(502, "ripestat_unreachable", "Could not get prefixes from RIPEstat")
    return {"asn": value, "prefixes": sorted(set(found))}
