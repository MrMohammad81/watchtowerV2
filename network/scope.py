"""
Parse and check network scope: single IPs, CIDRs and ASNs (standard library only).
Nothing here sends a packet to a target.
"""
import ipaddress
import re

ASN_RE = re.compile(r"^AS(\d{1,10})$", re.I)
MIN_PREFIX = {4: 8, 6: 16}   # wider than this is almost certainly a typo
PPS, PORTS = 1000, 100       # assumptions behind the time estimate


class ScopeError(ValueError):
    pass


def parse_value(raw):
    """Return (kind, canonical value); kind is 'ip', 'cidr' or 'asn'."""
    text = (raw or "").strip()
    m = ASN_RE.match(text)
    if m:
        return "asn", f"AS{int(m.group(1))}"
    try:
        net = ipaddress.ip_network(text, strict=True)
    except ValueError as e:
        if "host bits" in str(e):
            fixed = ipaddress.ip_network(text, strict=False)
            raise ScopeError(f"{text} has host bits set. Did you mean {fixed}?")
        raise ScopeError(f"“{text[:80]}” is not an IP, CIDR or ASN")
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise ScopeError(f"{net} is too wide")
    if not net.is_global:
        raise ScopeError(f"{net} is not a public address range")
    if net.prefixlen == net.max_prefixlen:
        return "ip", str(net.network_address)
    return "cidr", str(net)


def parse_lines(text):
    """'label | value' or just 'value', one per line. Returns (items, errors)."""
    items, errors = [], []
    for number, line in enumerate((text or "").splitlines(), 1):
        if not line.strip():
            continue
        label, _, value = line.rpartition("|")
        try:
            kind, value = parse_value(value)
        except ScopeError as e:
            errors.append(f"Line {number}: {e}")
            continue
        items.append({"label": label.strip()[:80] or value, "value": value, "kind": kind})
    return items, errors


def _nets(values):
    """The address entries; ASNs and excluded domain names are skipped."""
    nets = []
    for value in values:
        try:
            nets.append(ipaddress.ip_network(value))
        except ValueError:
            continue
    return nets


def in_scope(address, values, exclude=()):
    ip = ipaddress.ip_address(address)
    if any(ip in n for n in _nets(exclude)):
        return False
    return any(ip in n for n in _nets(values))


def effective(values, exclude=(), version=4):
    """Non-overlapping networks to work on, with exclusions removed."""
    nets = list(ipaddress.collapse_addresses(n for n in _nets(values) if n.version == version))
    for ex in (e for e in _nets(exclude) if e.version == version):
        remaining = []
        for n in nets:
            if not n.overlaps(ex):
                remaining.append(n)
            elif not n.subnet_of(ex):
                remaining.extend(n.address_exclude(ex))
        nets = remaining
    return list(ipaddress.collapse_addresses(nets))


def chunks(values, exclude=()):
    """IPv4 work units of at most /24, for resumable scans."""
    for net in effective(values, exclude, 4):
        if net.prefixlen >= 24:
            yield net
        else:
            yield from net.subnets(new_prefix=24)


def summary(values, exclude=()):
    v4 = sum(n.num_addresses for n in effective(values, exclude, 4))
    return {"ipv4_addresses": v4,
            "ipv4_chunks": sum(1 for _ in chunks(values, exclude)),
            "ipv6_ranges": sum(1 for n in _nets(values) if n.version == 6),
            "top100_hours": round(v4 * PORTS / PPS / 3600, 1)}
