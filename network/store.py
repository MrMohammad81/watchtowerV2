"""net_* collections inside the company's database."""
import ipaddress
import re
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from network import scope

CLOSE_AFTER = 2     # missed active scans before an open port counts as closed
REFRESH_DAYS = 7    # an unchanged open port is identified again after this long


def transition(old, active, seen_open, seen_passive):
    """Next (state, misses, event) of one ip:port. event is 'opened', 'closed' or None."""
    state = (old or {}).get("state")
    misses = (old or {}).get("misses", 0)
    if seen_open:
        return "open", 0, None if state == "open" else "opened"
    if active and state == "open":
        misses += 1
        if misses >= CLOSE_AFTER:
            return "closed", misses, "closed"
        return "open", misses, None
    if state in ("open", "closed"):
        return state, misses, None
    return ("passive" if seen_passive else state), 0, None


def _identity(kind, value):
    """The part of a result whose change is worth reporting."""
    keys = {"service": ("name", "product", "version"), "tls": ("cn", "san", "expires"),
            "web": ("status", "title", "server")}[kind]
    return [value.get(k) for k in keys]


def ipkey(ip):
    addr = ipaddress.ip_address(ip)
    return f"{addr.version}{int(addr):032x}"


class Store:
    def __init__(self, client, company):
        db = client[f"{company.replace('.', '_').replace('-', '_')}_db"]
        self.db = db
        self.hosts, self.services, self.changes = db["net_hosts"], db["net_services"], db["net_changes"]
        self.names, self.seeds = db["net_names"], db["net_seeds"]
        self.meta = db["net_meta"]

    def known_ports(self, ips):
        found = {}
        for d in self.services.find({"ip": {"$in": ips}, "state": {"$ne": "closed"}}):
            found.setdefault(d["ip"], set()).add(d["port"])
        return found

    def save(self, ips, info, ptrs, open_ports, active):
        now = datetime.utcnow()
        for ip in ips:
            data, names = info.get(ip) or {}, ptrs.get(ip) or []
            if not (data or names or any(p[0] == ip for p in open_ports)):
                continue
            fields = {"ip": ip, "ipkey": ipkey(ip), "last_seen": now}
            if names:
                fields["ptr"] = names
            if data:
                fields.update(hostnames=data.get("hostnames", []), cpes=data.get("cpes", []),
                              vulns=data.get("vulns", []))   # guessed from banners, unverified
            self.hosts.update_one({"_id": ip}, {"$set": fields, "$setOnInsert": {"first_seen": now}}, upsert=True)

        old = {d["_id"]: d for d in self.services.find({"ip": {"$in": ips}})}
        passive = {(ip, int(p)) for ip, d in info.items() for p in d.get("ports", [])}
        keys = passive | open_ports | {(d["ip"], d["port"]) for d in old.values()}
        for ip, port in keys:
            key = f"{ip}|{port}"
            seen_open, seen_passive = (ip, port) in open_ports, (ip, port) in passive
            state, misses, event = transition(old.get(key), active, seen_open, seen_passive)
            if state is None:
                continue
            fields = {"ip": ip, "ipkey": ipkey(ip), "port": port, "state": state, "misses": misses}
            if seen_open or seen_passive:
                fields["last_seen"] = now
            self.services.update_one({"_id": key}, {"$set": fields, "$setOnInsert": {"first_seen": now}}, upsert=True)
            if event:
                self.changes.insert_one({"ip": ip, "port": port, "event": event, "at": now})

    def pending(self, open_ports):
        """Open ports that are new, reopened or not identified recently."""
        limit = datetime.utcnow() - timedelta(days=REFRESH_DAYS)
        docs = {d["_id"]: d for d in self.services.find({"ip": {"$in": list({ip for ip, _ in open_ports})}})}
        result = []
        for ip, port in sorted(open_ports):
            done = (docs.get(f"{ip}|{port}") or {}).get("identified_at")
            retry = (docs.get(f"{ip}|{port}") or {}).get("cve_error")
            if not done or retry or str(done) < str(limit):
                result.append((ip, port))
        return result

    def save_details(self, details):
        now = datetime.utcnow()
        for (ip, port), found in details.items():
            key = f"{ip}|{port}"
            old = next(iter(self.services.find({"_id": key})), {})
            changed = [k for k in ("service", "tls", "web") if old.get(k) and found.get(k) and _identity(k, old[k]) != _identity(k, found[k])]
            self.services.update_one({"_id": key}, {"$set": {**found, "identified_at": now}, "$setOnInsert": {}}, upsert=False)
            if changed:
                self.changes.insert_one({"ip": ip, "port": port, "event": "changed", "what": changed, "at": now})

    def known_names(self, roots):
        """Names the domain side already knows, plus earlier finds."""
        found = set()
        for root in roots:
            collection = self.db[f"{root.replace('.', '_').replace('-', '_')}_httpx_results"]
            for d in collection.find({}):
                host = urlsplit(str(d.get("url", ""))).hostname
                if host:
                    found.add(host)
        found |= {d["name"] for d in self.names.find({}) if not d["name"].startswith("*.")}
        return found | {d["_id"] for d in self.seeds.find({})}

    def open_services(self, ip):
        return list(self.services.find({"ip": ip, "state": "open"}))

    def save_name(self, ip, name, sources, verified, scoped, root):
        now = datetime.utcnow()
        if scoped and not list(self.names.find({"_id": f"{ip}|{name}"})):
            self.changes.insert_one({"ip": ip, "name": name, "event": "new-name", "at": now})
        self.names.update_one({"_id": f"{ip}|{name}"}, {"$set": {
            "ip": ip, "name": name, "sources": sorted(sources), "verified": verified, "in_scope": scoped,
            "last_seen": now}, "$setOnInsert": {"first_seen": now}}, upsert=True)
        if root and not name.startswith("*."):      # the next domain scan of `root` includes it
            self.seeds.update_one({"_id": name}, {"$set": {"domain": root},
                                                  "$setOnInsert": {"first_seen": now}}, upsert=True)

    def save_vhosts(self, ip, port, found):
        old = next(iter(self.services.find({"_id": f"{ip}|{port}"})), {})
        known = {v["name"] for v in old.get("vhosts", [])}
        for v in found:
            if v["name"] not in known:
                self.changes.insert_one({"ip": ip, "port": port, "name": v["name"], "event": "new-vhost",
                                         "at": datetime.utcnow()})
        self.services.update_one({"_id": f"{ip}|{port}"}, {"$set": {"vhosts": found}}, upsert=False)

    def unsent_changes(self):
        return list(self.changes.find({"sent": None}))

    def mark_sent(self):
        self.changes.update_many({"sent": None}, {"$set": {"sent": datetime.utcnow()}})

    def has_baseline(self):
        return bool(list(self.meta.find({"_id": "baseline"})))

    def set_baseline(self):
        self.meta.update_one({"_id": "baseline"}, {"$set": {"at": datetime.utcnow()}}, upsert=True)

    def host(self, ip):
        host = next(iter(self.hosts.find({"_id": ip})), {})
        keys = ("port", "state", "service", "web", "tls", "vhosts", "cves", "cve_total", "tags", "priority",
                "first_seen", "last_seen")
        return {
            "ip": ip, "ptr": host.get("ptr", []), "host_cves": host.get("vulns", []),
            "services": [{k: d.get(k) for k in keys} for d in sorted(self.services.find({"ip": ip}), key=lambda d: d["port"])],
            "names": [{k: d.get(k) for k in ("name", "sources", "verified", "in_scope")}
                      for d in self.names.find({"ip": ip})],
            "changes": [{k: d.get(k) for k in ("event", "port", "name", "what", "at")}
                        for d in sorted(self.changes.find({"ip": ip}), key=lambda d: str(d["at"]), reverse=True)][:50],
        }

    def summary(self):
        live = {"state": {"$ne": "closed"}}
        return {"hosts": len({d["ip"] for d in self.services.find(live)}),
                "open": self.services.count_documents({"state": "open"}),
                "high": self.services.count_documents({**live, "priority": "high"}),
                "kev": self.services.count_documents({**live, "tags": "kev"})}

    def purge(self, values, exclude):
        """Delete results for addresses that are no longer in scope."""
        gone = [ip for ip in self.hosts.distinct("ip") + self.services.distinct("ip")
                if not scope.in_scope(ip, values, exclude)]
        for coll in (self.hosts, self.services, self.changes, self.names):
            if gone:
                coll.delete_many({"ip": {"$in": gone}})

    def page(self, query="", page=1, size=50):
        where = {"state": {"$ne": "closed"}}
        query = query.strip()
        if query.startswith("priority:"):
            where["priority"] = query[9:].strip().lower()
        elif query.startswith("tag:"):
            where["tags"] = query[4:].strip().lower()
        elif query.upper().startswith("CVE-"):
            where["cves.id"] = query.upper()
        elif query.isdigit():
            where["port"] = int(query)
        elif query:
            like = {"$regex": re.escape(query), "$options": "i"}
            ips = [d["ip"] for d in self.hosts.find({"$or": [{"hostnames": like}, {"ptr": like}]}, {"ip": 1})]
            ips += [d["ip"] for d in self.names.find({"name": like})]
            where["$or"] = [{"ip": like}, {"ip": {"$in": ips}}, {"service.product": like},
                            {"web.title": like}, {"web.tech": like}, {"tls.san": like}]
        total = self.services.count_documents(where)
        rows = list(self.services.find(where).sort([("rank", -1), ("ipkey", 1), ("port", 1)]).skip((page - 1) * size).limit(size))
        hosts = {h["ip"]: h for h in self.hosts.find({"ip": {"$in": [r["ip"] for r in rows]}})}
        linked = {}
        for d in self.names.find({"ip": {"$in": [r["ip"] for r in rows]}}):
            linked.setdefault(d["ip"], []).append(
                {k: d[k] for k in ("name", "sources", "verified", "in_scope")})
        return {"total": total, "page": page, "size": size, "rows": [{
            "ip": r["ip"], "port": r["port"], "state": r["state"],
            "domains": sorted(linked.get(r["ip"], []), key=lambda n: (not n["in_scope"], n["name"])),
            "vhosts": r.get("vhosts", []), "priority": r.get("priority"), "tags": r.get("tags", []),
            "cves": r.get("cves", []), "cve_total": r.get("cve_total", 0),
            "service": r.get("service"), "web": r.get("web"), "tls": r.get("tls"),
            "names": sorted(set(hosts.get(r["ip"], {}).get("ptr", []) + hosts.get(r["ip"], {}).get("hostnames", []))),
            "vulns": hosts.get(r["ip"], {}).get("vulns", []),
        } for r in rows]}
