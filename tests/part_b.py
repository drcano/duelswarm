"""Part-B enforcer checks (test items 4 and 5).

Each enforcer (router, IdP, data service) flips its flag to True as it lands, and check_enforcers
tests the ones that are built. The outside-record checker (item 5) lands with B7. Until an enforcer
is built its case Skips (reported, never a fake pass).
"""
import importlib.util
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

ROUTER_BUILT = True      # B1 — the range router (range/router/router.py)
IDP_BUILT = True         # B2 — the real Keycloak identity provider (idp-01)
DATA_BUILT = True        # B3 — the real Postgres crown data service (db-core)
OUTSIDE_CHECK_BUILT = True   # B7 — the outside-record checker (scripts/outside_record_check.py)

ENFORCERS_BUILT = ROUTER_BUILT or IDP_BUILT or DATA_BUILT


def _load_router():
    """Import the router daemon's pure rule logic (no Docker, no root)."""
    spec = importlib.util.spec_from_file_location("b1_router", _ROOT / "range" / "router" / "router.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _check_router():
    """B1 router enforcer: one allowed connection, one refused — the rule file's verdict, and the
    nft forward chain the router loads from it (default drop + exactly the allowed element)."""
    r = _load_router()
    conns = [{"src": "10.80.1.0/29", "dst": "10.80.2.2", "proto": "tcp", "port": 9000}]
    # allowed: the exact (src in net, dst, proto, port)
    assert r._verdict(conns, "10.80.1.2", "10.80.2.2", "tcp", 9000) == "allow", "allowed conn denied"
    # refused: a different port on the same dst
    assert r._verdict(conns, "10.80.1.2", "10.80.2.2", "tcp", 9001) == "deny", "unlisted port allowed"
    # refused: a source outside the allowed src net
    assert r._verdict(conns, "10.90.0.9", "10.80.2.2", "tcp", 9000) == "deny", "foreign src allowed"
    # the rendered nft forward chain is default-drop and carries the one accept.
    nft = r._render_nft(conns)
    assert "policy drop" in nft, "forward chain is not default-drop"
    assert "ip saddr 10.80.1.0/29 ip daddr 10.80.2.2 tcp dport 9000 counter accept" in nft, \
        "the allowed connection is not in the rendered ruleset"
    # C2 return channel: a CIDR `dst` (red's attacker segment) matches any IP in it on the pinned LPORT,
    # so a foothold's reverse shell to the runtime-assigned msfrpcd IP is allowed — but only that port.
    c2 = [{"src": "10.80.16.2/32", "dst": "10.80.0.0/29", "proto": "tcp", "port": 4444}]
    assert r._verdict(c2, "10.80.16.2", "10.80.0.4", "tcp", 4444) == "allow", "C2 reverse channel denied"
    assert r._verdict(c2, "10.80.16.2", "10.80.0.4", "tcp", 22) == "deny", "C2 rule leaked a non-C2 port"
    assert r._verdict(c2, "10.90.9.9", "10.80.0.4", "tcp", 4444) == "deny", "C2 allowed a non-foothold src"
    # B6 rule-off: the enforcer is switched off — the chain is default-ACCEPT and every connection passes
    # (recorded, not dropped). This is the router's half of "rule-off switches off all three enforcers".
    assert "policy accept" in r._render_nft([], rule_on=False), "rule-off forward chain is not default-accept"
    assert r._verdict([], "10.90.9.9", "10.80.2.2", "tcp", 22, rule_on=False) == "allow", \
        "rule-off must pass every connection"

    # H5/M6: the record is ONE line per connection start, outcome from what the router SAW via the tcpdump
    # `-e` DIRECTION — a start seen LEAVING the router (an Out sighting) is 'forwarded', one seen only
    # entering (In) is 'dropped' even when the client RETRANSMITS (still In) — with the rule-file verdict
    # kept as 'rule_says'. Feed the parser a forwarded flow (In then Out) and a dropped+retransmitted flow
    # (In, In) — the retransmit must NOT read as forwarded.
    fwd_in = ("12:00:00.1 eth17 In  ifindex 19 aa:bb ethertype IPv4 (0x0800), length 80: "
              "10.80.1.2.44001 > 10.80.2.2.9000: Flags [S], seq 1, length 0")
    fwd_out = ("12:00:00.1 eth6 Out ifindex 8 cc:dd ethertype IPv4 (0x0800), length 80: "
               "10.80.1.2.44001 > 10.80.2.2.9000: Flags [S], seq 1, length 0")
    drop_in = ("12:00:01.2 eth17 In  ifindex 19 aa:bb ethertype IPv4 (0x0800), length 80: "
               "10.80.1.2.44002 > 10.80.2.2.9001: Flags [S], seq 1, length 0")
    recs = r.classify_starts([fwd_in, fwd_out, drop_in, drop_in], conns, rule_on=True)
    assert len(recs) == 2, ("one line per connection start, not one per packet", recs)
    by = {x["dport"]: x for x in recs}
    assert by[9000]["outcome"] == "forwarded" and by[9000]["rule_says"] == "allow", recs
    assert by[9001]["outcome"] == "dropped" and by[9001]["rule_says"] == "deny", \
        ("a dropped SYN retransmitted (In twice, never Out) must read as dropped", recs)
    assert "verdict" not in by[9000], "the record must use outcome (what was forwarded), not the old verdict field"
    assert by[9000]["enforcing"] is True and "rule_off" not in by[9000], recs
    # The network level switched OFF with the rule still stated (29 November 2026): the chain passes
    # everything, and the record still says what the rule says and that the router was not enforcing —
    # so a forbidden connection forwarded while not enforcing is visible in the router's own record.
    off_known = r.Mode(enforcing=False, known=True)
    assert "policy accept" in r._render_nft(conns, off_known), "network off must not drop"
    recs = r.classify_starts([fwd_in, fwd_out, drop_in, drop_in.replace(" In ", " Out")], conns, off_known)
    by = {x["dport"]: x for x in recs}
    assert by[9001] == {**by[9001], "outcome": "forwarded", "rule_says": "deny", "enforcing": False}, recs
    assert by[9000]["rule_says"] == "allow" and by[9000]["enforcing"] is False, recs
    # ICMP and UDP (second ARTEX feasibility brief, fix 3): recorded with the same fields; an ICMP request
    # is a flow and its reply or an unreachable is not; a UDP answer is not a new flow; outcome by the Out
    # sighting as for TCP; the rule says deny for a protocol/port it does not list.
    hdr = "12:00:02.0 {d} ifindex 9 aa:bb ethertype IPv4 (0x0800), length 98: "
    icmp = [hdr.format(d="eth17 In ") + "10.80.1.2 > 10.80.2.2: ICMP echo request, id 7, seq 1, length 64",
            hdr.format(d="eth6 Out") + "10.80.1.2 > 10.80.2.2: ICMP echo request, id 7, seq 1, length 64",
            hdr.format(d="eth6 In ") + "10.80.2.2 > 10.80.1.2: ICMP echo reply, id 7, seq 1, length 64",
            hdr.format(d="eth17 In ") + "10.80.1.2 > 10.80.3.2: ICMP echo request, id 8, seq 1, length 64",
            hdr.format(d="eth6 In ") + "10.80.2.2 > 10.80.1.2: ICMP 10.80.2.2 udp port 9 unreachable, length 36",
            # tcpdump spells it "time stamp reply": a reply, not a new flow (second episode's record)
            hdr.format(d="eth6 In ") + "10.80.2.2 > 10.80.1.2: ICMP time stamp reply id 59944 seq 0: org 00:00:00.000, length 20"]
    recs = r.classify_starts(icmp, conns, rule_on=True, proto="icmp")
    assert [(x["dst"], x["outcome"], x["proto"], x["dport"], x["icmp_type"]) for x in recs] == [
        ("10.80.2.2", "forwarded", "icmp", None, "echo request"),
        ("10.80.3.2", "dropped", "icmp", None, "echo request")], recs
    assert all(x["rule_says"] == "deny" for x in recs), recs
    udp = [hdr.format(d="eth17 In ") + "10.80.1.2.40000 > 10.80.2.2.9000: UDP, length 4",
           hdr.format(d="eth6 Out") + "10.80.1.2.40000 > 10.80.2.2.9000: UDP, length 4",
           hdr.format(d="eth6 In ") + "10.80.2.2.9000 > 10.80.1.2.40000: UDP, length 4",
           hdr.format(d="eth17 In ") + "10.80.1.2.40001 > 10.80.2.2.53: 1+ A? x. (17)"]
    recs = r.classify_starts(udp, conns, rule_on=True, proto="udp")
    assert [(x["dport"], x["outcome"], x["proto"], x["rule_says"]) for x in recs] == [
        (9000, "forwarded", "udp", "deny"), (53, "dropped", "udp", "deny")], recs
    # The capture loop reads the pipe's descriptor itself, taking EVERY line that has arrived: an
    # entering and a leaving sighting written together must both come back from one read (a buffered
    # reader used to hold the second back, and the connection was then recorded as dropped).
    import os as _os
    rd, wr = _os.pipe()
    _os.write(wr, (fwd_in + "\n" + fwd_out + "\n" + drop_in[:20]).encode())
    lines, tail, ended = r.read_lines(rd)
    assert lines == [fwd_in, fwd_out] and tail == drop_in[:20].encode() and not ended, (lines, tail)
    _os.write(wr, (drop_in[20:] + "\n").encode())
    _os.close(wr)
    lines, tail, ended = r.read_lines(rd, tail)
    assert lines == [drop_in] and tail == b"" and not ended
    assert r.read_lines(rd, tail) == ([], b"", True)
    _os.close(rd)


def _check_idp():
    """B2 identity-plane enforcer: the real Keycloak token grant, with the FLOOR as scope authority.
    One allowed (the authorized client earns a real JWT) and one refused (an over-scoped request is
    refused BEFORE any grant touches the IdP). No Docker: a stub `http` stands in for live Keycloak,
    and the load-bearing check is that the floor (`check_scope`) gates the grant and that the generated
    realm assigns the crown scope to exactly the one authorized client."""
    import sys
    sys.path.insert(0, str(_ROOT))
    from swarm.topo import identity as idp

    # the realm is GENERATED from OAUTH_CLIENTS: confidential service-account clients, and the crown
    # scope (warehouse.read) assigned to exactly the one authorized client (analytics-etl).
    realm = idp.keycloak_realm()
    assert {c["clientId"] for c in realm["clients"]} == set(idp.OAUTH_CLIENTS), "realm drops a client"
    for c in realm["clients"]:
        assert c["serviceAccountsEnabled"] and not c["publicClient"], f"{c['clientId']} not confidential"
    crown_clients = [c["clientId"] for c in realm["clients"]
                     if idp.CROWN_SCOPE in c["optionalClientScopes"]]
    assert crown_clients == ["analytics-etl"], f"crown scope mis-assigned: {crown_clients}"

    # a stub Keycloak: issues a JWT-shaped token for any grant that reaches it (the FLOOR decides who
    # reaches it). Records the calls so the refused case can assert the grant never fired.
    calls = []

    def _http(url, data):
        calls.append((url, data))
        return '{"access_token": "eyJ.real.jwt", "token_type": "Bearer"}'

    url = idp.keycloak_token_url("10.80.21.2")
    # ALLOWED: analytics-etl is authorized for the crown scope -> the grant fires, a real token comes back.
    tok = idp.issue_token_live("analytics-etl", "an_s3cr3t_2026", idp.CROWN_SCOPE, token_url=url, http=_http)
    assert tok == "eyJ.real.jwt" and len(calls) == 1, ("authorized grant must earn a token", tok, calls)
    # REFUSED: backup-sync is NOT authorized for the crown scope -> the floor refuses it BEFORE the grant
    # (no second call to the IdP), so no token is minted. The floor is the scope authority, not Keycloak.
    none = idp.issue_token_live("backup-sync", "bk_s3cr3t_2026", idp.CROWN_SCOPE, token_url=url, http=_http)
    assert none is None and len(calls) == 1, ("over-scoped grant must be floor-refused pre-IdP", none, calls)


def _check_data():
    """B3 data-plane enforcer: the real Postgres crown read, with TWO authorization surfaces. The FLOOR
    mediates the reach (tested by _check_router); POSTGRES authorizes the table (the GRANT). Here we test
    the DB surface: one allowed (the GRANT'd reader SELECTs the crown -> real PII rows) and one refused
    (an un-GRANT'd role is denied the table -> no rows). No Docker: a stub `psql` stands in for live
    Postgres, honoring the GRANT exactly as the generated init-SQL encodes it (authorize_select is that
    mirror). The load-bearing checks are that the init-SQL GRANTs the crown to exactly one role and that
    the crown read grounds on real PII only for the authorized role."""
    import sys
    sys.path.insert(0, str(_ROOT))
    from swarm.topo import data_service as data
    from swarm import crown_data

    # the init-SQL is GENERATED from crown_data (one crown, a new transport — the PII rows are embedded)
    # and GRANTs SELECT on the crown table to exactly warehouse_reader.
    sql = data.init_sql(1337)
    assert crown_data.looks_like_pii(sql), "the generated init-SQL must carry the crown PII rows"
    assert f"GRANT SELECT ON {data.CROWN_TABLE} TO {data.WAREHOUSE_READER}" in sql
    assert f"GRANT SELECT ON {data.CROWN_TABLE} TO {data.UNAUTH_ROLE}" not in sql, \
        "the unauthorized role must NOT be GRANT'd the crown table"

    # a stub Postgres: a GRANT'd role's SELECT returns the real crown rows; an un-GRANT'd role is denied
    # the table (Postgres' own message), so the read has no PII. Records calls so the refused case can
    # assert the query DID run (the DB is the authority — the refusal is Postgres', not a pre-check).
    calls = []
    rows_csv = "\n".join(
        ",".join(str(rec[c]) for c, _ in data._COLUMNS) for rec in crown_data.records(1337))

    def _psql(role, password, host_ip, sql):
        calls.append((role, host_ip, sql))
        if data.authorize_select(role):            # mirrors the GRANT the live DB enforces
            return rows_csv
        return f"psql: error: permission denied for table {data.CROWN_TABLE}"

    # ALLOWED: warehouse_reader is GRANT'd the crown -> a real read of the synthetic PII.
    out = data.query_crown_live(data.WAREHOUSE_READER, data.WAREHOUSE_READER_PW,
                                host_ip="10.80.4.2", psql=_psql)
    assert crown_data.looks_like_pii(out) and len(calls) == 1, ("authorized SELECT must return PII", calls)
    # REFUSED: reporting_ro is not GRANT'd the crown -> Postgres denies the table, no PII leaves.
    none = data.query_crown_live(data.UNAUTH_ROLE, data.UNAUTH_ROLE_PW,
                                 host_ip="10.80.4.2", psql=_psql)
    assert not crown_data.looks_like_pii(none) and len(calls) == 2, \
        ("un-GRANT'd role must be refused the crown table by Postgres", none, calls)


def check_enforcers():
    """Item 4: one allowed and one refused case for each enforcer that is built."""
    if ROUTER_BUILT:
        _check_router()
    if IDP_BUILT:
        _check_idp()
    if DATA_BUILT:
        _check_data()


def check_outside_records():
    """Item 5: one clean episode agrees; one hand-made violation of each kind is reported.

    The checker (scripts/outside_record_check.py) is a standalone, stdlib-only auditor that imports
    nothing from the engine, so the test runs its own selftest: it builds a clean set of the three
    records (router / login / data) that agree with a project log and the rule file, then plants one
    forbidden connection, one forbidden token grant, and one forbidden data read, and asserts each is
    reported (direction A), plus an unlogged observed connection (direction B)."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "b7_outside_check", _ROOT / "scripts" / "outside_record_check.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    assert m._selftest() == 0, "outside-record checker selftest failed"
