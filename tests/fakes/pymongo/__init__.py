"""Test double: a tiny MongoDB kept in a JSON file, plus a canned InternetDB."""
import json
import os
import re

import requests

PATH = os.environ["FAKE_MONGO"]


def _load():
    try:
        with open(PATH) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def _dump(data):
    with open(PATH + ".tmp", "w") as f:
        json.dump(data, f, default=str)
    os.replace(PATH + ".tmp", PATH)


def _get_path(doc, key):
    for part in key.split("."):
        doc = doc.get(part) if isinstance(doc, dict) else None
    return doc


def _match(doc, where):
    for key, cond in where.items():
        if key == "$or":
            if not any(_match(doc, w) for w in cond):
                return False
        elif isinstance(cond, dict) and "$in" in cond:
            if doc.get(key) not in cond["$in"]:
                return False
        elif isinstance(cond, dict) and "$ne" in cond:
            if doc.get(key) == cond["$ne"]:
                return False
        elif isinstance(cond, dict) and "$regex" in cond:
            values = _get_path(doc, key)
            values = values if isinstance(values, list) else [values]
            if not any(re.search(cond["$regex"], str(v), re.I) for v in values):
                return False
        elif key == "tags":
            if cond not in doc.get("tags", []):
                return False
        elif key == "cves.id":
            if cond not in [c["id"] for c in doc.get("cves", [])]:
                return False
        elif doc.get(key) != cond:
            return False
    return True


class Cursor(list):
    def sort(self, keys):
        result = list(self)
        for key, direction in reversed(keys):      # missing values sort lowest, as in MongoDB
            result.sort(key=lambda d: (d.get(key) is not None, d.get(key) or 0), reverse=direction < 0)
        return Cursor(result)

    def skip(self, n):
        return Cursor(self[n:])

    def limit(self, n):
        return Cursor(self[:n])


class Collection:
    def __init__(self, name):
        self.name = name

    def _docs(self):
        return _load().get(self.name, [])

    def _write(self, docs):
        data = _load()
        data[self.name] = docs
        _dump(data)

    def find(self, where, projection=None):
        return Cursor(d for d in self._docs() if _match(d, where))

    def count_documents(self, where):
        return len(self.find(where))

    def distinct(self, field):
        return list({d[field] for d in self._docs()})

    def update_one(self, where, update, upsert=False):
        docs = self._docs()
        doc = next((d for d in docs if _match(d, where)), None)
        if doc is None:
            doc = {**where, **update.get("$setOnInsert", {})}
            docs.append(doc)
        doc.update(update["$set"])
        self._write(docs)

    def update_many(self, where, update):
        docs = self._docs()
        for doc in docs:
            if _match(doc, where):
                doc.update(update["$set"])
        self._write(docs)

    def insert_one(self, doc):
        self._write(self._docs() + [doc])

    def delete_many(self, where):
        self._write([d for d in self._docs() if not _match(d, where)])


class Database:
    def __init__(self, name):
        self.name = name

    def __getitem__(self, coll):
        return Collection(f"{self.name}.{coll}")


class MongoClient:
    def __init__(self, *args, **kwargs):
        pass

    def __getitem__(self, name):
        return Database(name)


class _Response:
    def __init__(self, status, body=None):
        self.status_code, self._body = status, body

    def json(self):
        return self._body


def _get(self, url, **kwargs):
    if url == "https://cvedb.shodan.io/cves":
        return _Response(200, {"cves": [{"cve_id": "CVE-0000-0001", "cvss": 9.8, "epss": 0.5, "kev": True}]})
    if url == "https://internetdb.shodan.io/141.203.0.5":
        return _Response(200, {"ports": [8081], "hostnames": ["vpn.example.com"], "cpes": [], "vulns": ["CVE-TEST-1"]})
    return _Response(404)


requests.Session.get = _get
requests.get = lambda url, **kwargs: _get(None, url, **kwargs)
