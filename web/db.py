"""
Read-only access to the Watchtower MongoDB data.

Layout (written by the scanner): one database per company, `<company>_db`, and
per domain two collections, `<domain>_httpx_results` and `<domain>_update_logs`.
In those names dots and dashes became underscores, so the original names are
taken from targets.yml when they are listed there.
"""
import csv
import io
import os
import threading
import time
from datetime import datetime, timedelta

import pymongo
import yaml

from config import runtime_config, settings
from web import search

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TARGETS_FILE = os.environ.get("WATCHTOWER_TARGETS") or os.path.join(BASE_DIR, "data", "targets.yml")

CATALOG_TTL = 5
SORT_FIELDS = {
    "url": "url",
    "status": "status",
    "title": "title",
    "size": "content_length",
    "first_seen": "created_at",
    "last_change": "updated_at",
}

_lock = threading.Lock()
_client = None
_catalog_cache = (0.0, None)


class NotFound(LookupError):
    pass


def norm(name):
    return name.replace(".", "_").replace("-", "_")


def get_client():
    global _client
    with _lock:
        if _client is None:
            uri = runtime_config.load().get("MONGO_URI") or settings.MONGO_URI
            _client = pymongo.MongoClient(uri, serverSelectionTimeoutMS=5000)
        return _client


def reset():
    """Forget the connection and the cached catalog (used by tests and after changes)."""
    global _client, _catalog_cache
    with _lock:
        _client = None
        _catalog_cache = (0.0, None)


def invalidate_catalog():
    global _catalog_cache
    _catalog_cache = (0.0, None)


def iso(value):
    return value.isoformat(timespec="seconds") + "Z" if isinstance(value, datetime) else value


# ----------------------------- catalog ----------------------------- #

def load_targets():
    try:
        with open(TARGETS_FILE, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        targets = data.get("targets") or []
    except (OSError, yaml.YAMLError):
        return []
    return [t for t in targets if isinstance(t, dict) and t.get("name")]


def catalog():
    """Companies and their domains, from targets.yml and from the database."""
    global _catalog_cache
    cached_at, cached = _catalog_cache
    if cached is not None and time.monotonic() - cached_at < CATALOG_TTL:
        return cached

    companies = {}

    def add(company_name, ckey, domain_name, dkey):
        company = companies.setdefault(ckey, {"name": company_name, "key": ckey, "domains": {}})
        if dkey is not None:
            company["domains"].setdefault(dkey, {"name": domain_name, "key": dkey})

    for target in load_targets():
        name = str(target["name"])
        add(name, norm(name), None, None)
        for domain in target.get("domains") or []:
            add(name, norm(name), str(domain), norm(str(domain)))

    client = get_client()
    for db_name in client.list_database_names():
        if not db_name.endswith("_db"):
            continue
        ckey = db_name[: -len("_db")]
        add(ckey, ckey, None, None)
        for coll in client[db_name].list_collection_names():
            if coll.endswith("_httpx_results"):
                dkey = coll[: -len("_httpx_results")]
                add(ckey, ckey, dkey, dkey)

    result = []
    for company in sorted(companies.values(), key=lambda c: c["name"].lower()):
        company["domains"] = sorted(company["domains"].values(), key=lambda d: d["name"].lower())
        result.append(company)

    _catalog_cache = (time.monotonic(), result)
    return result


def resolve(company=None, domain=None):
    """The (company, domain) pairs a request refers to. Names or database keys both work."""
    pairs = []
    matched_company = company is None

    for c in catalog():
        if company is not None and company not in (c["name"], c["key"]):
            continue
        matched_company = True
        for d in c["domains"]:
            if domain is None or domain in (d["name"], d["key"]):
                pairs.append({"company": c["name"], "company_key": c["key"],
                              "domain": d["name"], "domain_key": d["key"]})

    if not matched_company or (domain is not None and not pairs):
        raise NotFound("Unknown company or domain")

    return pairs


def _httpx(pair):
    return get_client()[f"{pair['company_key']}_db"][f"{pair['domain_key']}_httpx_results"]


def _updates(pair):
    return get_client()[f"{pair['company_key']}_db"][f"{pair['domain_key']}_update_logs"]


# ----------------------------- serialisation ----------------------------- #

def _subdomain(doc, pair):
    return {
        "url": doc.get("url"),
        "status": doc.get("status"),
        "title": doc.get("title"),
        "tech": doc.get("tech") or [],
        "content_length": doc.get("content_length"),
        "bruteforce": bool(doc.get("bruteforce")),
        "created_at": iso(doc.get("created_at")),
        "updated_at": iso(doc.get("updated_at")),
        "company": pair["company"],
        "domain": pair["domain"],
    }


def _update(doc, pair):
    return {
        "url": doc.get("url"),
        "diff": doc.get("diff") or {},
        "updated_at": iso(doc.get("updated_at")),
        "company": pair["company"],
        "domain": pair["domain"],
    }


# ----------------------------- queries ----------------------------- #

def _combine(*filters):
    parts = [f for f in filters if f]
    if not parts:
        return {}
    return parts[0] if len(parts) == 1 else {"$and": parts}


def _page(pairs, collection_of, serialize, mongo_filter, field, descending, page, per_page):
    skip = (page - 1) * per_page
    total = 0
    candidates = []
    direction = pymongo.DESCENDING if descending else pymongo.ASCENDING

    for pair in pairs:
        coll = collection_of(pair)
        total += coll.count_documents(mongo_filter)
        cursor = coll.find(mongo_filter).sort([(field, direction), ("url", pymongo.ASCENDING)])
        for doc in cursor.limit(skip + per_page):
            candidates.append((doc, pair))

    candidates.sort(key=lambda item: item[0].get("url") or "")
    candidates.sort(key=lambda item: (0, 0) if item[0].get(field) is None else (1, item[0][field]),
                    reverse=descending)

    items = [serialize(doc, pair) for doc, pair in candidates[skip:skip + per_page]]
    return {"items": items, "total": total, "page": page, "per_page": per_page}


def subdomains(pairs, q="", sort="first_seen", order="desc", page=1, per_page=25, new_hours=None):
    mongo_filter = search.parse(q)
    extra = {}
    if new_hours:
        extra = {"created_at": {"$gte": datetime.utcnow() - timedelta(hours=new_hours)}}

    return _page(pairs, _httpx, _subdomain, _combine(mongo_filter, extra),
                 SORT_FIELDS[sort], order == "desc", page, per_page)


def updates(pairs, q="", field=None, page=1, per_page=25):
    mongo_filter = search.parse(q, fields=search.UPDATE_FIELDS, plain=search.PLAIN_UPDATE)
    extra = {f"diff.{field}": {"$exists": True}} if field else {}

    return _page(pairs, _updates, _update, _combine(mongo_filter, extra),
                 "updated_at", True, page, per_page)


def tree():
    """Companies, domains and per-domain counts for the sidebar."""
    cutoff = datetime.utcnow() - timedelta(hours=24)
    result = []

    for company in catalog():
        domains = []
        for d in company["domains"]:
            pair = {"company": company["name"], "company_key": company["key"],
                    "domain": d["name"], "domain_key": d["key"]}
            coll = _httpx(pair)
            domains.append({
                "name": d["name"],
                "subdomains": coll.count_documents({}),
                "new_24h": coll.count_documents({"created_at": {"$gte": cutoff}}),
                "bruteforce": coll.count_documents({"bruteforce": True}),
            })
        result.append({
            "name": company["name"],
            "domains": domains,
            "subdomains": sum(d["subdomains"] for d in domains),
            "new_24h": sum(d["new_24h"] for d in domains),
        })

    return result


def overview():
    """Numbers and feeds for the Overview page, across every company."""
    cutoff = datetime.utcnow() - timedelta(hours=24)
    pairs = resolve()

    totals = {"subdomains": 0, "new_24h": 0, "updated_24h": 0, "bruteforce": 0}
    recent = []

    for pair in pairs:
        httpx, logs = _httpx(pair), _updates(pair)
        totals["subdomains"] += httpx.count_documents({})
        totals["new_24h"] += httpx.count_documents({"created_at": {"$gte": cutoff}})
        totals["bruteforce"] += httpx.count_documents({"bruteforce": True})
        totals["updated_24h"] += logs.count_documents({"updated_at": {"$gte": cutoff}})

        for doc in httpx.find({}).sort("created_at", -1).limit(8):
            recent.append({"type": "new", "at": doc.get("created_at"), "url": doc.get("url"),
                           "bruteforce": bool(doc.get("bruteforce")), "status": doc.get("status")})
        for doc in logs.find({}).sort("updated_at", -1).limit(8):
            recent.append({"type": "update", "at": doc.get("updated_at"), "url": doc.get("url"),
                           "diff": doc.get("diff") or {}})

    recent = [r for r in recent if r["at"] is not None]
    recent.sort(key=lambda r: r["at"], reverse=True)
    for r in recent:
        r["at"] = iso(r["at"])

    return {
        "companies": len(catalog()),
        "domains": len(pairs),
        **totals,
        "recent_changes": recent[:8],
        "latest_subdomains": subdomains(pairs, per_page=8)["items"],
    }


# ----------------------------- export ----------------------------- #

def _csv_safe(value):
    """Stop spreadsheet programs from running text that starts like a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


def export_csv(pairs, q="", new_hours=None):
    """Yield CSV text for every match (not paginated)."""
    mongo_filter = _combine(search.parse(q), (
        {"created_at": {"$gte": datetime.utcnow() - timedelta(hours=new_hours)}} if new_hours else {}))

    buffer = io.StringIO()
    writer = csv.writer(buffer)

    def flush():
        data = buffer.getvalue()
        buffer.seek(0)
        buffer.truncate(0)
        return data

    writer.writerow(["Company", "Domain", "URL", "Status", "Size", "Title", "Tech", "BruteForce", "First seen"])
    yield flush()

    for pair in pairs:
        for doc in _httpx(pair).find(mongo_filter).sort("url", pymongo.ASCENDING):
            writer.writerow([
                _csv_safe(pair["company"]), _csv_safe(pair["domain"]), _csv_safe(doc.get("url")),
                _csv_safe(doc.get("status")), "" if doc.get("content_length") is None else doc["content_length"],
                _csv_safe(doc.get("title")), _csv_safe(", ".join(doc.get("tech") or [])),
                bool(doc.get("bruteforce")), iso(doc.get("created_at")) or "",
            ])
            if buffer.tell() > 64 * 1024:
                yield flush()

    yield flush()


# ----------------------------- removal ----------------------------- #

def drop_domain(company_key, domain_key):
    """Delete a domain's stored results and change log."""
    database = get_client()[f"{company_key}_db"]
    database.drop_collection(f"{domain_key}_httpx_results")
    database.drop_collection(f"{domain_key}_update_logs")
    invalidate_catalog()


def drop_company(company_key):
    """Delete a company's whole database."""
    get_client().drop_database(f"{company_key}_db")
    invalidate_catalog()
