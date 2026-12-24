"""
Add and remove companies and domains.

data/targets.yml is what scans read, so it is the list of record: changes are
written there (atomically) and, when something is removed, its stored results
are deleted from MongoDB too. Dots and dashes in names are stored as
underscores in MongoDB, so two names that differ only there count as the same.
"""
import os
import re
import tempfile
import threading

import yaml

from core import run_control
from network import control as network_control
from web import db

COMPANY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")

_lock = threading.Lock()


class TargetError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def normalize_domain(raw):
    """Accept what people paste (https://Example.com/path, *.example.com) and return example.com."""
    d = (raw or "").strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = re.split(r"[/?#]", d, maxsplit=1)[0].split("@")[-1]
    d = re.sub(r":\d+$", "", d).lstrip("*.").rstrip(".")
    if not DOMAIN_RE.match(d):
        raise TargetError(400, "invalid_domain", f"“{(raw or '').strip()[:80]}” is not a valid domain")
    return d


def check_company(name):
    name = (name or "").strip()
    if not COMPANY_RE.match(name):
        raise TargetError(400, "invalid_company", "Company name: letters, digits, . _ - (up to 64 characters)")
    return name


def _load():
    try:
        with open(db.TARGETS_FILE, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f)
    except FileNotFoundError:
        return {"targets": []}
    except (OSError, yaml.YAMLError) as e:
        # never overwrite a file we could not read
        raise TargetError(500, "targets_unreadable", f"targets.yml could not be read: {e}")
    if data is None:
        data = {}
    if not isinstance(data, dict) or not isinstance(data.get("targets", []), list):
        raise TargetError(500, "targets_unreadable", "targets.yml does not have the expected format")
    data.setdefault("targets", [])
    return data


def _save(data):
    directory = os.path.dirname(db.TARGETS_FILE)
    os.makedirs(directory, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".targets-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(data, f, sort_keys=False, default_flow_style=False, allow_unicode=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, db.TARGETS_FILE)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise
    db.invalidate_catalog()


def _entry(data, company):
    key = db.norm(company)
    for t in data["targets"]:
        if isinstance(t, dict) and t.get("name") is not None and db.norm(str(t["name"])) == key:
            return t
    return None


def _domains(entry):
    return [str(d) for d in (entry.get("domains") or [])]


def _public(entry):
    return {"name": str(entry["name"]), "domains": _domains(entry)}


def _in_database(company, domain=None):
    for c in db.catalog():
        if db.norm(c["name"]) == db.norm(company) or c["key"] == db.norm(company):
            if domain is None:
                return c
            return next((d for d in c["domains"] if d["key"] == db.norm(domain)), None)
    return None


def _no_scan():
    if run_control.lock_is_held() or network_control.running():
        raise TargetError(409, "scan_running", "A scan is running. Stop it, or wait for it to finish, before removing data.")


def add_company(name, domains):
    name = check_company(name)
    cleaned, seen = [], set()
    for raw in domains or []:
        d = normalize_domain(raw)
        if db.norm(d) not in seen:
            seen.add(db.norm(d))
            cleaned.append(d)

    with _lock:
        data = _load()
        if _entry(data, name) is not None:
            raise TargetError(409, "company_exists", f"{name} already exists")
        entry = {"name": name, "domains": cleaned}
        data["targets"].append(entry)
        _save(data)
    return _public(entry)


def add_domain(company, domain):
    domain = normalize_domain(domain)

    with _lock:
        data = _load()
        entry = _entry(data, company)
        if entry is None:
            known = _in_database(company)
            if known is None:
                raise TargetError(404, "not_found", "Unknown company")
            entry = {"name": known["name"], "domains": []}   # data exists but the YAML lost the company
            data["targets"].append(entry)
        if any(db.norm(d) == db.norm(domain) for d in _domains(entry)):
            raise TargetError(409, "domain_exists", f"{domain} is already in {entry['name']}")
        entry["domains"] = _domains(entry) + [domain]
        _save(data)
    return _public(entry)


def remove_domain(company, domain):
    _no_scan()

    with _lock:
        data = _load()
        entry = _entry(data, company)
        in_yaml = entry is not None and any(db.norm(d) == db.norm(domain) for d in _domains(entry))
        in_db = _in_database(company, domain)
        if not in_yaml and not in_db:
            raise TargetError(404, "not_found", "Unknown domain")

        if in_yaml:
            entry["domains"] = [d for d in _domains(entry) if db.norm(d) != db.norm(domain)]
            _save(data)
        db.drop_domain(db.norm(entry["name"] if entry else company), db.norm(domain))
    return {"ok": True}


def delete_company(company):
    _no_scan()

    with _lock:
        data = _load()
        entry = _entry(data, company)
        if entry is None and _in_database(company) is None:
            raise TargetError(404, "not_found", "Unknown company")

        if entry is not None:
            data["targets"] = [t for t in data["targets"] if t is not entry]
            _save(data)
        db.drop_company(db.norm(entry["name"] if entry else company))
    return {"ok": True}
