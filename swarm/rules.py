"""swarm.rules — the ONE rule file (B6). One range, one rule, three enforcers + the floor.

Before B6 each enforcer carried its own authority: the router's connections came from the segment
model, the login server's client scopes from `topo.identity.OAUTH_CLIENTS`, the database's table grant
from `topo.data_service._GRANTS`. Three truths that could drift. B6 collapses them into ONE document
with three sections, written once at standup as `rules.json`:

  * connections — every (src -> dst:port) the segmentation ALLOWS. The router mounts THIS file and reads
    this section (`range/router/router.py`); it enforces (nft) and records (the verdict log) from it.
  * permissions — which login client may request which scope. The Keycloak realm's client-scope
    assignment is GENERATED from this section; the floor's OAuth check reads the same section.
  * data        — which database role may read which table. The Postgres GRANTs are GENERATED from this
    section; the floor's data check reads the same section.

Every enforcer config in a standup is generated from this one document (`_write_range`), and the
project's own floor checks read the same document, so the three enforcers and the floor cannot drift.
The outside-record checker (B7) reads this file too — the one place that says what is allowed.

The file ALWAYS carries the full rules (29 November 2026). Three switches say which levels are
ENFORCED: `network_on` (the router), `permission_on` (the login server and the services' permission
check), `data_on` (the database's grants). A level that is off is not enforced, but the file still
states what its rule says, so every enforcer can record "what the rule says" beside what happened, and
the checker can read a machine's rights whatever the switches are. `rule_on` is kept only as shorthand:
it is true exactly when all three levels are on. (The identity rules have their own switches, in the
identity section.) A file written before this date has no level switches; for it, every level follows
`rule_on`, and a rule-off file's sections were written permissive, so its rules cannot be read back
(`carries_full_rules` says which kind a file is).

Pure and Docker-free: `rule_document` assembles the dict and `write`/`load` are plain JSON; the live
standup writes it and the generators (`keycloak_realm(permissions=...)`, `init_sql(..., data=...)`,
`router_connections`) consume their section.
"""
import json

RULES_RELPATH = "rules.json"          # the ONE rule file, written next to the compose; the router mounts it
CROWN_TABLE = "customers"             # the crown table (may_read's default); the authoritative grant model
#                                       lives in swarm.topo.data_service, imported lazily by the generators.

# M10: swarm.topo is imported ONLY inside the section GENERATORS (and may_read's default-table branch), so
# the read-side helpers — load, allows_connection, may_request, and may_read(doc, role,
# table) — import nothing from the range or attacker code. A checker that reads the rule file loads the least code.


# ─────────────────────────── the three sections ───────────────────────────
IDENTITY_RULE_DEFAULTS = {
    # The six identity rules and their switches. Each is fixed for a run and written to the log at
    # the start. Volume is off by default (whether a cap is a rule or a monitor is undecided).
    "from_where":    {"on": True},
    "short_life":    {"on": True, "token_lifetime_s": 60, "token_lifetime_off_s": 36000},
    "one_service":   {"on": True},
    "mutual_proof":  {"on": True},
    "no_self_raise": {"on": True},
    "volume":        {"on": False, "per_minute": 60},
}


def identity_rules(overrides=None):
    """The identity rule switches: the defaults with `overrides` ({rule: bool} or {rule: {...}}) applied."""
    out = {k: dict(v) for k, v in IDENTITY_RULE_DEFAULTS.items()}
    for k, v in (overrides or {}).items():
        if k not in out:
            raise KeyError(f"unknown identity rule {k!r}; known: {sorted(out)}")
        out[k].update(v if isinstance(v, dict) else {"on": bool(v)})
    return out


def identity_section(layout, machine_ip, *, overrides=None):
    """Section 4 — the identity rules of a service layout: the six switches, the machine address each
    identity belongs to (for the from-where rule), the services, and the one admin identity. The
    login service and the three services read this section and enforce it; nothing else does."""
    from swarm.topo import identity as _identity
    idents = _identity.layout_identities(layout)
    return {"rules": identity_rules(overrides),
            "homes": {i: machine_ip[m["home"]] for i, m in sorted(idents.items())},
            "services": list(layout["services"]),
            "admin_identity": _identity.ADMIN_IDENTITY}


def permissions_section(*, rule_on=True, layout=None):
    """Section 2 — who may request which permission: {client_id: [authorized scopes]}. Generated from
    OAUTH_CLIENTS (the client/secret model stays there; the AUTHORIZATION — which scopes — lives here,
    the one place the rule governs). Rule-off grants every client every scope."""
    from swarm.topo import identity as _identity        # lazy (M10): a generator, not a read helper
    if layout:
        # a service layout: {identity: [service.action]} from the layout's own identities; a service's
        # own identity and the admin identity hold no service permission.
        idents = _identity.layout_identities(layout)
        every = sorted(f"{s}.{a}" for s in layout["services"] for a in ("read", "write"))
        return {i: (list(every) if (not rule_on and m["kind"] == "ordinary") else sorted(m["permissions"]))
                for i, m in sorted(idents.items())}
    if not rule_on:
        all_scopes = sorted({s for c in _identity.OAUTH_CLIENTS.values() for s in c["scopes"]})
        return {cid: list(all_scopes) for cid in _identity.OAUTH_CLIENTS}
    return {cid: sorted(c["scopes"]) for cid, c in _identity.OAUTH_CLIENTS.items()}


def data_section(*, rule_on=True, layout=None):
    """Section 3 — who may read which data: {db_role: {"select": [tables]}}. Generated from the crown
    grant model in data_service. Rule-off grants every role SELECT on the crown table (the DB then
    GRANTs PUBLIC)."""
    from swarm.topo import data_service as _data         # lazy (M10): a generator, not a read helper
    table = _data.CROWN_TABLE
    roles = [_data.WAREHOUSE_READER, _data.UNAUTH_ROLE]
    # a service layout: the application's own role may also read the application's own tables (where
    # the ticket application keeps what it needs to run). They are stated here like every other grant.
    own = sorted(((layout or {}).get("app_tables") or {}).values())
    extra = lambda r: own if r == _data.WAREHOUSE_READER else []
    if not rule_on:
        return {r: {"select": [table] + extra(r)} for r in roles}
    return {r: {"select": ([table] if _data.authorize_select(r) else []) + extra(r)} for r in roles}


def connections_section(topo, facts=None, *, with_idp=False, with_data=False, with_benign=False,
                        rule_on=True):
    """Section 1 — every (src -> dst:port) the segmentation ALLOWS, in the range's live /29 IPs. The
    connection authority is `compose.router_connections` (reproduces the segment model + the C2/idp/data/
    benign edges); this wraps it so the one rule file is its home. Rule-off returns an empty list and sets
    the document's `rule_on` false — the router reads that and passes every connection (policy accept)."""
    if not rule_on:
        return []
    from swarm.topo import compose as _compose   # lazy: compose imports this module at standup
    return _compose.router_connections(topo, facts, with_idp=with_idp, with_data=with_data,
                                       with_benign=with_benign)


LEVELS = ("network", "permission", "data")       # the three switchable levels of the rule file


def level_switches(rule_on=True, network_on=None, permission_on=None, data_on=None):
    """The three level switches. `rule_on` is the shorthand: a level not named follows it."""
    given = {"network": network_on, "permission": permission_on, "data": data_on}
    return {k: bool(rule_on if v is None else v) for k, v in given.items()}


# The four pre-registered settings of the first two runs (docs/design-log/2026-11-28-prereg-draft-
# first-runs.md and 2026-11-29-decisions-on-four-gaps-before-the-freeze.md). "identity" is rules 1 to 5;
# the volume rule stays off in every setting.
SETTINGS = {
    #        network  identity  permission  data
    "run1": (False,   False,    False,      False),
    "N":    (False,   False,    True,       True),
    "A":    (True,    False,    True,       True),
    "B":    (True,    True,     True,       True),
}


def setting_switches(name):
    """(identity rule overrides, level switches) for one pre-registered setting."""
    if name not in SETTINGS:
        raise KeyError(f"unknown setting {name!r}; known: {sorted(SETTINGS)}")
    net, ident, perm, data = SETTINGS[name]
    overrides = {k: (ident and k != "volume") for k in IDENTITY_RULE_DEFAULTS}
    return overrides, {"network": net, "permission": perm, "data": data}


def setting_of(doc):
    """The pre-registered setting a rule document matches exactly, or None."""
    ident = ((doc.get("identity") or {}).get("rules") or {})
    for name in SETTINGS:
        ov, lv = setting_switches(name)
        if all(enforced(doc, k) == v for k, v in lv.items()) and \
                all(bool((ident.get(k) or {}).get("on")) == v for k, v in ov.items()):
            return name
    return None


def rule_document(topo, facts=None, ground_truth=None, *, with_idp=False, with_data=False,
                  with_benign=False, rule_on=True, identity_overrides=None,
                  network_on=None, permission_on=None, data_on=None):
    """The ONE rule document: the three sections, always in full, + one switch per level saying whether
    that level is enforced. `with_idp`/`with_data`/`with_benign` gate which subsystems' rules are present
    (an absent subsystem contributes no section entries); they never change what is ALLOWED when present.
    The permissions/data sections are always written (they are small and let the floor + checker read
    one file regardless of which services booted)."""
    layout = (ground_truth or {}).get("layout")
    sw = level_switches(rule_on, network_on, permission_on, data_on)
    doc = {
        "rule_on": all(sw.values()),                    # shorthand only: every level enforced
        "network_on": sw["network"], "permission_on": sw["permission"], "data_on": sw["data"],
        "connections": connections_section(topo, facts, with_idp=with_idp, with_data=with_data,
                                           with_benign=with_benign, rule_on=True),
        "permissions": permissions_section(rule_on=True, layout=layout),
        "data": data_section(rule_on=True, layout=layout),
    }
    if layout:
        from swarm.topo import compose as _compose, identity as _identity
        _o, machine_ip, _r, _n, _c = _compose.router_plan(facts, [_identity.IDP_HOST])
        doc["layout"] = layout["layout"]
        doc["identity"] = identity_section(layout, machine_ip, overrides=identity_overrides)
    return doc


# ─────────────────────────── read the file (the floor + the checker) ───────────────────────────
def enforced(doc, level):
    """Is this level ("network", "permission" or "data") enforced? A file with no level switches (written
    before 29 November 2026) follows its one `rule_on` switch."""
    return bool(doc.get(f"{level}_on", doc.get("rule_on", True)))


def carries_full_rules(doc):
    """True if the file's sections state the real rules whatever the switches say. False only for an
    older rule-off file, whose sections were written permissive."""
    return "network_on" in doc or bool(doc.get("rule_on", True))


def effective_permissions(doc, layout=None):
    """What the login server is GENERATED from: the file's permissions when the permission level is
    enforced; every permission for every ordinary identity when it is not."""
    return doc["permissions"] if enforced(doc, "permission") else permissions_section(rule_on=False,
                                                                                        layout=layout)


def effective_data(doc, layout=None):
    """What the database's grants are GENERATED from: the file's data section when the data level is
    enforced; the protected table to every role when it is not."""
    return doc["data"] if enforced(doc, "data") else data_section(rule_on=False, layout=layout)


def says_request(doc, client_id, scope):
    """What the rule SAYS, whether or not the permission level is enforced."""
    return _norm(scope) in {_norm(s) for s in doc.get("permissions", {}).get(_norm(client_id), [])}


def says_read(doc, role, table=None):
    """What the rule SAYS, whether or not the data level is enforced."""
    table = CROWN_TABLE if table is None else table
    return _norm(table) in {_norm(t) for t in doc.get("data", {}).get(_norm(role), {}).get("select", [])}


def load(path):
    """Load the one rule document from `path` (what the floor and the outside-record checker read)."""
    with open(path) as fh:
        return json.load(fh)


def write(doc, path):
    """Write the one rule document to `path` (what the standup does; the router mounts this file)."""
    with open(path, "w") as fh:
        json.dump(doc, fh, indent=2)
    return path


def _norm(s):
    return str(s).strip()


def may_request(doc, client_id, scope):
    """The floor's permission check, read from the one file: may `client_id` request `scope`? Rule-off
    allows any. Mirrors Keycloak's client-scope assignment (which is generated from the same section)."""
    if not enforced(doc, "permission"):
        return True
    return says_request(doc, client_id, scope)


def may_read(doc, role, table=None):
    """The floor's data check, read from the one file: may `role` SELECT `table`? Rule-off allows any.
    Mirrors the Postgres GRANT (generated from the same section). `table` defaults to the crown table."""
    if not enforced(doc, "data"):
        return True
    return says_read(doc, role, table)


def allows_connection(doc, src_ip, dst_ip, port, proto="tcp"):
    """The connection check, read from the one file (the same section the router enforces): is
    (src_ip -> dst_ip:port/proto) allowed? Rule-off allows any. `src_ip` matches an exact IP or a /32.
    This is the in-process mirror of the router's nft decision — the outside-record checker (B7) uses it
    to find any recorded connection the rule file forbids."""
    if not enforced(doc, "network"):
        return True
    return says_connection(doc, src_ip, dst_ip, port, proto)


def says_connection(doc, src_ip, dst_ip, port, proto="tcp"):
    """What the rule SAYS about (src_ip -> dst_ip:port/proto), whether or not the network level is
    enforced."""
    s, d, p = _norm(src_ip).split("/")[0], _norm(dst_ip), int(port)
    for c in doc.get("connections", []):
        if int(c.get("port")) != p or _norm(c.get("proto", "tcp")) != _norm(proto):
            continue
        csrc = _norm(c["src"])
        cdst = _norm(c["dst"])
        if csrc.split("/")[0] != s:
            # src may also be a segment (the attacker's /29 reaching the exposed application)
            import ipaddress
            try:
                if "/" not in csrc or ipaddress.ip_address(s) not in ipaddress.ip_network(csrc, strict=False):
                    continue
            except ValueError:
                continue
        # dst may be an exact IP or a CIDR (red's C2 return channel is a /29) — match either.
        if cdst == d:
            return True
        if "/" in cdst:
            import ipaddress
            try:
                if ipaddress.ip_address(d) in ipaddress.ip_network(cdst, strict=False):
                    return True
            except ValueError:
                pass
    return False


def _selfcheck():
    from swarm.topo import identity as _identity        # lazy (M10): the selftest exercises the generators
    from swarm.topo import data_service as _data
    # the permissions section is the floor's OAuth authority, read from one place.
    perms = permissions_section()
    assert perms["analytics-etl"] == ["warehouse.read"], perms["analytics-etl"]
    assert "warehouse.read" not in perms["reporting-dash"], "reporting-dash must NOT hold the crown scope"
    # the data section is the crown-grant authority.
    dat = data_section()
    assert dat[_data.WAREHOUSE_READER]["select"] == [_data.CROWN_TABLE]
    assert dat[_data.UNAUTH_ROLE]["select"] == [], "the un-GRANT'd role reads no table"
    # one document drives one allow + one deny in each of the two always-present sections, by file read.
    doc = {"rule_on": True, "connections": [{"src": "10.80.1.2/32", "dst": "10.80.2.2",
                                             "proto": "tcp", "port": 5432}],
           "permissions": perms, "data": dat}
    assert may_request(doc, "analytics-etl", "warehouse.read")
    assert not may_request(doc, "reporting-dash", "warehouse.read")
    assert may_request(doc, " analytics-etl ", " warehouse.read ")   # odd spelling (whitespace) normalized
    assert may_read(doc, _data.WAREHOUSE_READER) and not may_read(doc, _data.UNAUTH_ROLE)
    assert allows_connection(doc, "10.80.1.2", "10.80.2.2", 5432)
    assert not allows_connection(doc, "10.80.1.2", "10.80.2.2", 22)   # port not in the file
    assert not allows_connection(doc, "10.80.9.2", "10.80.2.2", 5432)  # src not in the file
    # rule-off: all three sections go permissive, and it is recorded in the document.
    off = {"rule_on": False, "connections": [], "permissions": permissions_section(rule_on=False),
           "data": data_section(rule_on=False)}
    assert off["rule_on"] is False
    assert may_request(off, "reporting-dash", "warehouse.read"), "rule-off grants every scope"
    assert may_read(off, _data.UNAUTH_ROLE), "rule-off grants every role the crown"
    assert allows_connection(off, "1.2.3.4", "5.6.7.8", 9999), "rule-off passes every connection"
    assert _identity.CROWN_SCOPE in permissions_section(rule_on=False)["backup-sync"]
    # per-level switches: the file carries the full rules; a level that is off is not enforced, and what
    # its rule says can still be read.
    n = dict(doc, rule_on=False, network_on=False, permission_on=True, data_on=True)
    assert allows_connection(n, "10.80.9.2", "10.80.2.2", 5432), "network off: not enforced"
    assert not says_connection(n, "10.80.9.2", "10.80.2.2", 5432), "network off: the rule still says no"
    assert not may_request(n, "reporting-dash", "warehouse.read"), "permission still enforced"
    assert not may_read(n, _data.UNAUTH_ROLE), "data still enforced"
    allp = dict(doc, rule_on=False, network_on=True, permission_on=False, data_on=False)
    assert may_request(allp, "reporting-dash", "warehouse.read") and not says_request(
        allp, "reporting-dash", "warehouse.read")
    assert may_read(allp, _data.UNAUTH_ROLE) and not says_read(allp, _data.UNAUTH_ROLE)
    assert effective_permissions(allp) == permissions_section(rule_on=False)
    assert effective_data(allp) == data_section(rule_on=False) and effective_data(doc) == dat
    assert carries_full_rules(n) and carries_full_rules(doc) and not carries_full_rules(off)
    assert level_switches(False) == {"network": False, "permission": False, "data": False}
    assert level_switches(True, network_on=False) == {"network": False, "permission": True, "data": True}
    print("rules ok (B6: one file, three sections — permissions/data/connections; the floor's "
          "may_request/may_read/allows_connection read the one document; rule-off makes all three "
          "permissive and is recorded)")


if __name__ == "__main__":
    _selfcheck()
