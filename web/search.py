"""
Search syntax for the subdomain tables.

    status:403            exact status code      (status:4xx = any 4xx)
    tech:nginx            technology contains
    title:"admin panel"   title contains
    url:api               URL contains (domain: is the same)
    size:>10kb            size in bytes: >N  >=N  <N  <=N  N  A-B  (k/kb, m/mb)
    bruteforce:true       found by DNS bruteforce (true / false)
    -status:404           a leading minus negates a filter
    admin                 plain words match URL, title, tech or status

All terms are combined with AND. Values are matched literally (never as
regular expressions).
"""
import re

MAX_LENGTH = 300
MAX_TERMS = 12

ALIASES = {"domain": "url"}
KEYED = {"status", "tech", "title", "url", "size", "bruteforce"}

SUBDOMAIN_FIELDS = {
    "status": "status",
    "tech": "tech",
    "title": "title",
    "url": "url",
    "size": "content_length",
    "bruteforce": "bruteforce",
}

# In the Updates tab a filter looks at what a field changed to.
UPDATE_FIELDS = {
    "status": "diff.status.new",
    "tech": "diff.tech.new",
    "title": "diff.title.new",
    "url": "url",
    "size": None,
    "bruteforce": "diff.bruteforce.new",
}

PLAIN_SUBDOMAIN = ["url", "title", "tech", "status"]
PLAIN_UPDATE = ["url", "diff.title.new", "diff.status.new"]

_TOKEN = re.compile(r'(?:[^\s"]+|"[^"]*")+')
_UNITS = {"": 1, "b": 1, "k": 1024, "kb": 1024, "m": 1024 ** 2, "mb": 1024 ** 2}
_NUMBER = r"(\d+(?:\.\d+)?)\s*(b|kb|k|mb|m)?"


class SearchError(ValueError):
    pass


def _contains(field, value):
    return {field: {"$regex": re.escape(value), "$options": "i"}}


def _bytes(number, unit):
    return int(float(number) * _UNITS[(unit or "").lower()])


def _size(field, value):
    value = value.strip().lower()

    m = re.fullmatch(rf"(>=|<=|>|<)\s*{_NUMBER}", value)
    if m:
        op = {">": "$gt", ">=": "$gte", "<": "$lt", "<=": "$lte"}[m.group(1)]
        return {field: {op: _bytes(m.group(2), m.group(3))}}

    m = re.fullmatch(rf"{_NUMBER}\s*-\s*{_NUMBER}", value)
    if m:
        return {field: {"$gte": _bytes(m.group(1), m.group(2)),
                        "$lte": _bytes(m.group(3), m.group(4))}}

    m = re.fullmatch(_NUMBER, value)
    if m:
        return {field: _bytes(m.group(1), m.group(2))}

    raise SearchError(f"Invalid size filter: {value!r}")


def _status(field, value):
    value = value.strip().lower()
    if re.fullmatch(r"[1-5]xx", value):
        return {field: {"$regex": f"^{value[0]}\\d\\d$"}}
    return {field: value}


def _bool(field, value):
    value = value.strip().lower()
    if value in ("true", "yes", "1"):
        return {field: True}
    if value in ("false", "no", "0"):
        return {field: {"$ne": True}}
    raise SearchError(f"bruteforce must be true or false, not {value!r}")


def _clause(key, value, fields):
    field = fields[key]

    if field is None:
        raise SearchError(f"{key}: is not available here")
    if key == "size":
        return _size(field, value)
    if key == "status":
        return _status(field, value)
    if key == "bruteforce":
        return _bool(field, value)
    return _contains(field, value)


def parse(query, fields=None, plain=None):
    """Turn a search string into a MongoDB filter ({} when the query is empty)."""
    fields = fields or SUBDOMAIN_FIELDS
    plain = plain or PLAIN_SUBDOMAIN

    query = (query or "").strip()
    if not query:
        return {}
    if len(query) > MAX_LENGTH:
        raise SearchError("Search is too long")

    tokens = _TOKEN.findall(query)
    if len(tokens) > MAX_TERMS:
        raise SearchError("Too many search terms")

    clauses = []

    for token in tokens:
        negate = token.startswith("-") and len(token) > 1
        if negate:
            token = token[1:]

        key, sep, value = token.partition(":")
        key = ALIASES.get(key.lower(), key.lower())
        value = value.replace('"', "")

        if sep and key in KEYED and value.strip():
            clause = _clause(key, value, fields)
        else:
            text = token.replace('"', "")
            if not text.strip():
                continue
            clause = {"$or": [_status(f, text) if f.endswith("status") and text.isdigit()
                              else _contains(f, text) for f in plain]}

        clauses.append({"$nor": [clause]} if negate else clause)

    return {"$and": clauses} if clauses else {}
