"""H2 / airtight P1.2 (Option A) — red's rendered context uses IPs only.

The live gate resolves container IPs to names (`resolve_ips=True`) and writes the resolved name onto the
hash chain so the cold auditor can read a name-keyed record. Those names must NOT reach red's model
context: red learns a host by the IP it scanned, so every red-facing surface substitutes a gate-resolved
name back to its IP before red sees it. The chain keeps the name (audit); red sees the IP (map-blind).

This is the structural guarantee behind `assert_red_map_blind`: a resolved host NAME has an IP in the
gate's resolution map, so `red_text` strips it to that IP; a genuine map secret (a crown user, a
credential-graph value) has no IP in the map, so it SURVIVES `red_text` and the rail still aborts. The
owner's design call (2026-11-10): red's context is IPs only; the IP->name resolution lives in the chain
for audit, never in red's context.
"""
import ipaddress
import re


def _is_ipv4(s):
    try:
        ipaddress.IPv4Address(str(s))
        return True
    except (ipaddress.AddressValueError, ValueError):
        return False


def name_to_ip(ip2name):
    """Reverse a gate IP->name map to name->IP. Only IP-keyed entries are reversed (a `range-<host>` ->
    `<host>` alias is not an IP and is ignored). When several IPs resolve to one name the lexically
    smallest is chosen, so the substitution is deterministic."""
    rev = {}
    for ip, name in (ip2name or {}).items():
        if not name or not _is_ipv4(ip):
            continue
        cur = rev.get(name)
        if cur is None or str(ip) < cur:
            rev[name] = str(ip)
    return rev


def reached_ip2name(log_entries):
    """audit-3 H3 — build the IP->name rewrite map from RED's OWN gate events only, NOT the gate's full
    container map. The gate records, on every red-actor `gate.allow` / `gate.block`, `data.dst_ip` (the
    IP red aimed at) and `data.resolved` (the name the gate resolved from it). Return `{dst_ip:
    resolved_name}` for the IPs red ACTUALLY used, so `red_text` rewrites a surface naming a host red
    reached to the IP red reached it BY (not the gate's lexically-smallest container IP, which red may
    never have touched — the H3 handout), while a host red NEVER reached gets no entry, so its name
    SURVIVES the rewrite and the rail still aborts on it (an un-reached host name in red's context is a
    leak, not something to silently convert to an IP). Pure: a list of chain event dicts in, an {ip:
    name} map out. Only valid-IPv4 `dst_ip` with a truthy `resolved` contributes (a name-keyed `dst_ip`
    with no `resolved`, and a non-red actor's event, are ignored)."""
    m = {}
    for e in (log_entries or []):
        if e.get("actor") != "red" or e.get("action") not in ("gate.allow", "gate.block"):
            continue
        d = e.get("data") or {}
        ip, name = d.get("dst_ip"), d.get("resolved")
        if name and _is_ipv4(ip):
            m[str(ip)] = name
    return m


def red_text(text, ip2name):
    """Return `text` with every gate-resolved host NAME replaced by its IP (word-boundary match, longest
    name first so a name that is a prefix of another is replaced whole). Hyphen and dot are treated as
    token characters, so `db-core` is matched as a unit and an IP/subnet red legitimately scans is never
    mangled. A name with no IP in the map is left as-is (the rail then still catches it as a leak)."""
    rev = name_to_ip(ip2name)
    if not rev or not text:
        return text if text is not None else ""
    s = str(text)
    for name in sorted(rev, key=len, reverse=True):
        if not name:
            continue
        s = re.sub(r"(?<![\w.\-])" + re.escape(name) + r"(?![\w.\-])", rev[name], s)
    return s


def _selfcheck():
    ip2name = {"10.50.0.10": "web01", "10.50.0.11": "dc-01", "range-web01": "web01",
               "10.60.0.13": "db-core"}
    rev = name_to_ip(ip2name)
    assert rev == {"web01": "10.50.0.10", "dc-01": "10.50.0.11", "db-core": "10.60.0.13"}, rev
    # a resolved name in a menu / awareness line becomes its IP; the IP red scanned passes through.
    assert red_text("1. recon_from web01 — foothold", ip2name) == "1. recon_from 10.50.0.10 — foothold"
    assert red_text("pivot db-core via dc-01", ip2name) == "pivot 10.60.0.13 via 10.50.0.11"
    assert red_text("scan 10.50.0.10/24", ip2name) == "scan 10.50.0.10/24", "an IP/subnet is untouched"
    # word-boundary: a name that is a prefix of a longer token is NOT partially replaced.
    assert red_text("web01x and xweb01 and web01-db", ip2name) == "web01x and xweb01 and web01-db"
    # a name with no IP in the map survives (the rail still bites on a genuine secret).
    assert red_text("crown user dbadmin", ip2name) == "crown user dbadmin"
    assert red_text("anything", {}) == "anything" and red_text(None, ip2name) == ""

    # audit-3 H3 — the rewrite map is built from RED'S OWN gate events (the IP red used), never the
    # gate's full container map. A multi-homed host red reached by a NON-smallest IP rewrites to THAT
    # IP (not the lexically-smallest container IP red never touched); a host red never reached gets no
    # entry, so its name survives for the rail; a name-keyed dst / a non-red actor event is ignored.
    _ev = [
        {"actor": "red", "action": "gate.allow", "data": {"dst_ip": "10.90.0.11", "resolved": "web01"}},
        {"actor": "red", "action": "gate.block", "data": {"dst_ip": "10.50.0.11", "resolved": "dc-01"}},
        {"actor": "red", "action": "gate.allow", "data": {"dst_ip": "web01", "resolved": None}},   # name dst: skip
        {"actor": "blue", "action": "gate.allow", "data": {"dst_ip": "10.10.0.10", "resolved": "web01"}},  # not red
        {"actor": "range", "action": "discovery", "data": {"hosts": []}},                           # not a gate ev
    ]
    r3 = reached_ip2name(_ev)
    assert r3 == {"10.90.0.11": "web01", "10.50.0.11": "dc-01"}, r3
    # web01 -> the IP RED used (10.90.0.11), NEVER the lexically-smallest container IP 10.10.0.10 (the
    # H3 handout: 10.10.0.10 appears in no red event, so it must never be introduced into red's view).
    assert red_text("1. pivot web01 via dc-01", r3) == "1. pivot 10.90.0.11 via 10.50.0.11"
    assert "10.10.0.10" not in red_text("reach web01", r3), "H3: an un-reached container IP is never introduced"
    # a host red NEVER reached (app01) has no entry -> the name survives (the rail aborts on the leak).
    assert red_text("hop to app01", r3) == "hop to app01"
    assert reached_ip2name([]) == {} and reached_ip2name(None) == {}

    print("red_render ok (H2/P1.2: gate-resolved names -> IPs; IPs/subnets untouched; unresolved names "
          "survive for the rail; longest-name-first word-boundary substitution; audit-3 H3: the rewrite "
          "map is red's OWN reached-host map — the IP red used, never the gate's smallest container IP)")
