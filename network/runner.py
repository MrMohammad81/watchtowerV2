"""One discovery cycle: passive sources, then naabu, one /24 at a time."""
import ipaddress

from network import control, cve, ipv6, names, passive, ports, scope, services
from utils import logger


def work_units(values, exclude):
    units = [str(c) for c in scope.chunks(values, exclude)]
    # single IPv6 addresses can be scanned; IPv6 ranges need discovery (a later phase)
    units += [str(n) for n in scope.effective(values, exclude, 6) if n.prefixlen == 128]
    return units


def link_names(ips, info, ptrs, store, active, roots, excluded, known):
    """Record which names belong to which address, and try in-scope ones as virtual hosts."""
    per_ip = {}
    for ip in ips:
        services_here = store.open_services(ip)
        found = names.candidates(ip, info, ptrs, services_here)
        for name, addresses in known.items():
            if ip in addresses:
                found.setdefault(name, set()).add("domains")
        if found:
            per_ip[ip] = (found, services_here)
    lookup = names.resolve({n for found, _ in per_ip.values() for n in found if not n.startswith("*.")})
    for ip, (found, services_here) in per_ip.items():
        usable = set()
        for name, sources in found.items():
            scoped = names.in_domain_scope(name.removeprefix("*."), roots, excluded)
            root = next((r for r in roots if names.in_domain_scope(name, [r])), None) if scoped else None
            store.save_name(ip, name, sources, ip in lookup.get(name, ()), scoped, root)
            if scoped and not name.startswith("*."):
                usable.add(name)
        for service in services_here if active else []:
            web = service.get("web")
            if web and usable:
                scheme = "https" if web.get("url", "").startswith("https:") or service.get("tls") else "http"
                store.save_vhosts(ip, service["port"], names.vhosts(scheme, ip, service["port"], usable))


def scan_unit(unit, values, exclude, store, rate, active, roots=(), excluded=(), known=None, full=False):
    ips = [str(a) for a in ipaddress.ip_network(unit) if scope.in_scope(str(a), values, exclude)]
    info = passive.internetdb([i for i in ips if ":" not in i])
    ptrs = passive.ptr(ips)
    found = set()
    if active:
        found = ports.naabu(ips, rate, full=True) if full else ports.naabu(ips, rate)
        # ports known from earlier scans or passive data may be outside the top 100
        extra = store.known_ports(ips)
        for ip, data in info.items():
            extra.setdefault(ip, set()).update(int(p) for p in data.get("ports", []))
        extra = {ip: p - {port for i, port in found if i == ip} for ip, p in extra.items()}
        wanted = set().union(*extra.values()) if extra else set()
        if wanted and not full:
            found |= ports.naabu([ip for ip, p in extra.items() if p], rate, wanted)
        found = {(ip, port) for ip, port in found if scope.in_scope(ip, values, exclude)}
    store.save(ips, info, ptrs, found, active)
    todo = store.pending(found) if found else []
    if todo:
        store.save_details(cve.assess(services.identify(todo, rate), {}))
    link_names(ips, info, ptrs, store, active, roots, excluded, known or {})


def run(company, values, exclude, store, rate=1000, active=True, fresh=False, report=lambda done, total: None,
        roots=()):
    """Finished units are remembered, so a stopped run continues where it was."""
    mode = "active" if active else "passive"
    path = control.progress_file(company)
    saved = {} if fresh else control.read_json(path, {})
    done = set(saved.get(mode, []))
    excluded = [v for v in exclude if names.clean(v)]
    known = names.resolve({n for n in map(names.clean, store.known_names(roots)) if n})
    units = work_units(values, exclude)
    units += [u for u in ipv6.discover(values, exclude, set().union(set(), *known.values()), active) if u not in units]
    failed = 0
    for unit in units:
        if unit not in done:
            try:
                scan_unit(unit, values, exclude, store, rate, active, roots, excluded, known)
            except Exception as e:
                # One bad block (a tool crash, a timeout, a bad response) must not cost every
                # other block and company their progress. It stays undone and is retried next run.
                failed += 1
                logger.error(f"{company}: block {unit} failed, will retry next run: {e!r}")
            else:
                done.add(unit)
                saved[mode] = sorted(done)
                control.write_json(path, saved)
        report(len(done & set(units)), len(units))
    if failed:
        # Keep the successes and retry only what failed, instead of redoing all of it.
        logger.warning(f"{company}: {failed} block(s) failed this run and will be retried next time")
        saved[mode] = sorted(done)
    else:
        saved[mode] = []        # a clean full cycle: the next run starts over, from scratch
    control.write_json(path, saved)
    return failed


def scan_host(address, values, exclude, store, rate=1000, roots=()):
    """All ports of one address that is in scope."""
    if not scope.in_scope(address, values, exclude):
        raise ValueError(f"{address} is not in the scope")
    excluded = [v for v in exclude if names.clean(v)]
    known = names.resolve({n for n in map(names.clean, store.known_names(roots)) if n})
    scan_unit(str(ipaddress.ip_network(address)), values, exclude, store, rate, True, roots, excluded, known, full=True)
