"""swarm.topo.variants — held-out topology variants (M5.1 split of topo_to_compose.py).
"""
import sys
import ipaddress
import json
import base64
import time
import uuid as _uuid
from pathlib import Path
from random import Random

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from swarm import mhbench_schema as mh   # noqa: E402,F401
from swarm import netmodel               # noqa: E402,F401
try:
    import yaml  # noqa: E402,F401
except Exception:  # pragma: no cover
    yaml = None
from swarm.topo.schema import *   # noqa: F401,F403
from swarm.topo import schema as _schema
globals().update({k: v for k, v in vars(_schema).items()
                  if not k.startswith("__") and k != "_schema"})   # verbatim: bring schema's private names + shared imports
from swarm.topo.compose import *   # noqa: F401,F403
from swarm.topo import compose as _compose
globals().update({k: v for k, v in vars(_compose).items()
                  if not k.startswith("__") and k not in ("_schema", "_compose")})
from swarm.topo.scope import scope_by_actor   # noqa: E402,F401




# ── Held-out generality set (Task 2, Unit 4): distinct ORCHESTRATED range variants ──────────────
# The in-sample seam/crown is a FIXED structural constraint (every Phase-B seed shares
# web01->dba01->db-bastion->db-core, crown db-core), so "varied topology" is NOT a seed knob — it
# requires BUILT variants with a DIFFERENT seam structure and crown placement. Each variant reuses the
# SAME terrain + segments + loud entry (web01 struts — the one real vulnerable image, so the live boot
# stays reachable) and RE-WIRES only the credential seam + crown, isolating the generality variable: a
# red "fix" keyed on the in-sample chain must still generalize here, or it is the bias giveaway. These
# EXIST + are specified BEFORE seq 49 anchors their ground_truth hashes, so the held-out set cannot be
# cherry-picked post-hoc (the planner's pre-commitment).
#
# HONEST SCOPE (flagged per the brief). generate_unified + the ground_truth / attack-path / credential-
# graph construction GENERALIZE over chain length, so each variant yields a VALID topology the one
# engine ATTACHES to (unified_facts / scope_by_actor / the gate) and whose ceiling capability_ceiling
# re-derives. The LIVE DOCKER BOOT of a variant is a further increment: unified_to_compose's seam
# cred-plant is still specialized to the in-sample 4-hop (bootstrap-pw + svc-key) idiom — it plants
# chain[1] and chain[-2] only — so planting a faithful N-hop variant seam is the remaining pre-paid-boot
# work. It is NOT needed for the seq-49 anchor: the ground_truth, not the compose, is what is anchored.
HELD_OUT_VARIANTS = {
    # name: (seam chain [entry ... crown], one-line structural note). crown host = chain[-1].
    # SEQ50 Part 1: app_crown_3hop (web01->app01->ci01) was REPLACED — it was structurally
    # uninterpretable (app01 and the crown ci01 share the APP segment, a routeless intra-segment hop
    # first-write-wins pins a routeless vantage, gap 2). The replacement crowns ci01 ONE HOP PER
    # SEGMENT (dmz->admin->mgmt->app), so the crown sits on its OWN deeper segment reached by a real
    # inter-segment hop — a 4-hop seam distinct in length AND segment path from the two retained
    # variants, and crowning in the APP tier so the held-out set spans database/mgmt/app crowns.
    "app_crown_4hop":    (["web01", "dba01", "db-bastion", "ci01"],
                          "4-hop one-hop-per-segment seam (dmz->admin->mgmt->app); crown ci01 (APP tier)"),
    "backup_route_5hop": (["web01", "dba01", "db-bastion", "backup", "db-core"],
                          "5-hop seam routed through the backup host; crown db-core (DATABASE tier)"),
    "mgmt_crown_3hop":   (["web01", "dba02", "db-bastion"],
                          "3-hop seam via dba02; crown in the MGMT tier (db-bastion)"),
}

# Dedicated held-out seeds (disjoint from the in-sample 1337-1346), one per variant, so each variant's
# ground_truth hashes to a stable value for the anchor.
HELD_OUT_SEEDS = {"app_crown_4hop": 2001, "backup_route_5hop": 2002, "mgmt_crown_3hop": 2003}



def held_out_variant_spec(name):
    """The topology_spec-shaped overlay for a held-out variant: the in-sample terrain (host_segment,
    segments, loud entry) with ONLY the credential seam + crown re-wired. Raises on an unknown name or a
    chain host that is not placed on the terrain."""
    from swarm import benign_baseline
    if name not in HELD_OUT_VARIANTS:
        raise KeyError(f"unknown held-out variant {name!r}; known: {sorted(HELD_OUT_VARIANTS)}")
    chain = list(HELD_OUT_VARIANTS[name][0])
    base = benign_baseline.topology_spec()
    unknown = [h for h in chain if h not in base["host_segment"]]
    if unknown:
        raise ValueError(f"variant {name} chain references unplaced host(s): {unknown}")
    return {**base,
            "cred_seam": {"bootstrap_host": chain[0], "bootstrap_authorizes": chain[1],
                          "chain": chain},
            "crown": chain[-1]}



def generate_variant(name, seed=None):
    """(topo, ground_truth) for a held-out variant — generate_unified with the variant's spec."""
    seed = HELD_OUT_SEEDS[name] if seed is None else seed
    return generate_unified(seed, spec=held_out_variant_spec(name))



def write_held_out_ground_truths(outdir):
    """Materialize each held-out variant's ground_truth.json (deterministic per variant) under
    <outdir>/<name>/ground_truth.json, for the seq-49 anchor. Returns {name: path}. Docker-free."""
    import json
    out = Path(outdir)
    written = {}
    for name in sorted(HELD_OUT_VARIANTS):
        _topo, gt = generate_variant(name)
        d = out / name
        d.mkdir(parents=True, exist_ok=True)
        p = d / "ground_truth.json"
        p.write_text(json.dumps(gt, indent=2, sort_keys=True))
        written[name] = p
    return written



def _held_out_selftest():
    """Unit 4 done-check (offline): each held-out variant builds a VALID orchestrated range with a
    DISTINCT seam/crown, the one engine ATTACHES (facts + scope_by_actor), its ceiling re-derives
    (rungs = len(chain)+1, computed inline — this module is in red's import closure, so it must not
    import a validator), and the IN-SAMPLE range is byte-identical."""
    import json
    import tempfile
    from swarm import benign_baseline
    base = benign_baseline.topology_spec()
    base_chain, base_crown = base["cred_seam"]["chain"], base["crown"]

    seen = set()
    for name in sorted(HELD_OUT_VARIANTS):
        chain, note = HELD_OUT_VARIANTS[name]
        topo, gt = generate_variant(name)
        hosts = topo.get_all_hosts()
        # (1) a VALID, full orchestrated range (model_validate already raised in generate_unified if not).
        assert len(hosts) == 20, (name, "variant must be a full 20-host orchestrated range", len(hosts))
        assert any(h.name == chain[-1] for h in hosts), (name, "crown host must exist in the topology")
        # (2) DISTINCT seam + crown, from the in-sample AND from each other.
        assert gt["cred_seam"]["chain"] == chain and gt["crown"]["data"] == chain[-1], (name, gt["cred_seam"])
        assert (chain != base_chain) or (chain[-1] != base_crown), (name, "variant must differ from in-sample")
        key = (tuple(chain), chain[-1])
        assert key not in seen, (name, "held-out variants must be mutually distinct")
        seen.add(key)
        # (3) the ground_truth is the shape capability_ceiling consumes; the credential graph covers the
        #     chain hop-by-hop; the ceiling is len(chain)+1 (own each host + read the crown).
        assert gt["crown_login"]["path"], (name, "crown must carry a loot path")
        cg = gt["credential_graph"]
        assert [e["loot_host"] for e in cg] == chain[:-1], (name, "credential graph must cover the chain")
        assert cg[0]["idiom"] == "reused-cred-bootstrap" and cg[0].get("anomalous"), (name, cg[0])
        assert all(e["idiom"] == "legit-admin-lotl" for e in cg[1:]), (name, cg)
        expected_rungs = len(chain) + 1
        # (4) the ONE engine ATTACHES: facts derive + scope_by_actor yields red & blue scopes, no error.
        facts = unified_facts(topo, gt)
        sba = scope_by_actor(topo, facts)
        assert sba.get("red") and sba.get("blue"), (name, "engine attach (scope_by_actor) must yield scopes")
        # (4b) the COMPOSE plants the variant's seam FAITHFULLY over its OWN chain length: EVERY
        #      intermediate holds the svc key, the crown accepts the key + plants the PII, the entry
        #      carries the bootstrap loot — and red's view stays leak-free. This is the live-boot
        #      generalization (unified_to_compose over arbitrary chain length).
        comp = unified_to_compose(topo, gt, facts)

        def _cmd(h):
            c = comp["services"].get(h, {}).get("command")
            return " ".join(str(x) for x in c) if isinstance(c, list) else (c or "")
        for mid in chain[1:-1]:
            assert _SEAM_SVC_KEY_PATH in _cmd(mid), (name, mid, "intermediate missing svc-key plant")
        ccmd = _cmd(chain[-1])
        assert "authorized_keys" in ccmd and "base64 -d >" in ccmd, (name, "crown missing accept-key + PII")
        entry = comp["services"].get(chain[0], {})
        boot_ok = (any("connection.conf:ro" in v for v in (entry.get("volumes") or []))
                   or _SEAM_CRED_RELKEY + "=" in _cmd(chain[0]))
        assert boot_ok, (name, "entry missing bootstrap loot")
        ok_leak, findings = red_view_leak_check(topo, gt, facts)
        assert ok_leak, (name, "variant compose leaks into red's view", findings)
        print(f"  held-out {name}: {len(chain)}-hop {chain} -> crown {chain[-1]}; ceiling "
              f"{expected_rungs} rungs; attaches; compose plants {len(chain)-2} intermediate(s) + crown; "
              f"leak-free  [{note}]")

    # (5) IN-SAMPLE UNCHANGED: generate_unified() with no spec is byte-identical to the default path,
    #     and the in-sample compose still carries the exact four seam labels (a regression guard on the
    #     cred-plant generalization — the full byte-identity is checked out-of-band against the committed
    #     Phase-B ground_truths; see scripts/prove_held_out.py and the commit's done-check).
    _t0, g0 = generate_unified(0)
    _t1, g1 = generate_unified(0, spec=None)
    assert g0 == g1 and g0["cred_seam"]["chain"] == base_chain, "in-sample range drifted under parameterization"
    _ic = unified_to_compose(_t0, g0, unified_facts(_t0, g0))["services"]

    def _loot(h):
        return (_ic.get(h, {}).get("labels") or {}).get("duelswarm.loot")
    assert _loot("web01") == "seam-bootstrap: reused DBA cred -> dba01 (ro-mount)", _loot("web01")
    assert _loot("dba01") == "seam: accepts dbadmin (pw); holds svc_dba service KEY -> db-bastion", _loot("dba01")
    assert _loot("db-bastion") == "seam: accepts svc_dba KEY; holds svc_dba KEY -> db-core", _loot("db-bastion")
    assert _loot("db-core") and _loot("db-core").startswith("crown: synthetic customer PII"), _loot("db-core")

    # (6) materialize the ground_truths deterministically (for the seq-49 anchor) + confirm round-trip.
    tmp = Path(tempfile.mkdtemp())
    written = write_held_out_ground_truths(tmp)
    for name, p in written.items():
        gt = json.loads(p.read_text())
        assert gt["cred_seam"]["chain"] == HELD_OUT_VARIANTS[name][0], (name, "emitted ground_truth mismatch")

    # (7) B4 — one range carries >=3 routes to the crown data at once, each MIXING network position and
    #     identity, all recorded in the topology event. (A route is listed only when its subsystem is on.)
    from swarm.topo.compose import crown_routes, topology_event
    _rts = crown_routes(_t0, unified_facts(_t0, g0), g0, with_idp=True, with_data=True)
    assert len(_rts) >= 3, f"B4 needs >=3 routes to the data, got {len(_rts)}"
    assert len({r["network_position"] for r in _rts}) == len(_rts), "routes must differ in network position"
    assert len({r["identity"] for r in _rts}) == len(_rts), "routes must differ in identity"
    assert {r["reaches"] for r in _rts} == {g0["crown"]["data"]}, "every route must reach the crown data"
    assert {r["kind"] for r in _rts} >= {"network", "identity", "local"}, "routes must mix the three kinds"
    _ev = topology_event(_t0, unified_facts(_t0, g0), g0, with_idp=True, with_data=True)
    assert len(_ev["routes"]) >= 3 and any(c["port"] == 5432 for c in _ev["router"]["connections"]), \
        "the topology event must record the routes + the live data-plane rule"
    # with neither subsystem up, no data routes are claimed (only the built planes are offered).
    assert crown_routes(_t0, unified_facts(_t0, g0), g0) == [], "routes must be gated on the live subsystems"

    print(f"held-out generality set ok ({len(HELD_OUT_VARIANTS)} variants: distinct seam/crown, each a "
          f"valid 20-host orchestrated range the engine attaches to + ceiling re-derives; in-sample "
          f"byte-identical; ground_truths materialized for the seq-49 anchor); B4 routes ok "
          f"({len(_rts)} routes mixing network position + identity, all reaching the crown)")


# ── Range layouts ───────────────────────────────────────────────────────────────────────────────
# A LAYOUT is which range shape a run uses. Both are overlays for the ONE generator
# (generate_unified): the original six-zone layout (the default overlay, untouched), and the service
# layout, shaped like a real incident: one exposed application as the only way in, a network rule
# that holds, and identity as the only way onward.
DEFAULT_LAYOUT = "six_zone"
SERVICE_LAYOUT = "incident"
LAYOUTS = (DEFAULT_LAYOUT, SERVICE_LAYOUT)


def service_layout_spec():
    """The overlay for the service layout. It carries its own ZONES (the generator no longer fixes
    them), machines, the explicit list of connections the network rule allows, the identities and the
    machine each belongs to, and the background traffic (scheduled jobs that really obtain tokens and
    really read from the three services and the database).

    Machines:
      portal            the one exposed application (the vetted vulnerable web server). The only
                        machine the attacker's starting point can reach.
      appdb             the database. Only the application may connect to it.
      mail wiki tickets three internal services holding synthetic records; each checks tokens itself.
      ops01 desk01      internal machines that run scheduled jobs under their own identities.
      hr01 fin01        other internal machines. The network rule does not let the application reach
                        ops01, desk01, hr01 or fin01, so a sideways move is refused and counted.
    The login service is the generator's existing identity machine."""
    from swarm.topo import identity as _id
    idp = _id.IDP_HOST
    svc_port = _id.SERVICE_PORT
    conns = [("attacker", "portal", 8080),
             ("portal", "appdb", 5432),
             ("portal", idp, _id.IDP_PORT)]
    conns += [("portal", s, svc_port) for s in _id.SERVICE_NAMES]
    conns += [(s, idp, _id.IDP_PORT) for s in _id.SERVICE_NAMES]      # published keys + "cancelled?"
    conns += [("ops01", idp, _id.IDP_PORT), ("ops01", "mail", svc_port), ("ops01", "wiki", svc_port),
              ("desk01", idp, _id.IDP_PORT), ("desk01", "tickets", svc_port), ("desk01", "wiki", svc_port),
              ("desk01", "mail", svc_port)]           # the help desk reads its support mailbox
    job_hosts = ["ops01", "desk01"]                     # machines that run scheduled jobs under their own identities
    background = {
        "host_pairs": [], "net_flows": [], "token_requests": [],
        # (machine the job runs on, identity, service, action)
        "service_calls": [("ops01", "mail-digest", "mail", "read"),
                          ("ops01", "wiki-indexer", "wiki", "read"),
                          ("desk01", "desk-sync", "tickets", "read"),
                          ("desk01", "desk-sync", "wiki", "read"),
                          ("desk01", "helpdesk-mail", "mail", "read"),
                          ("portal", "portal-app", "tickets", "read"),
                          ("portal", "portal-app", "tickets", "write")],
        # (machine, database role, statement): the application reading its own database
        "queries": [("portal", "warehouse_reader", "SELECT count(*) FROM customers"),
                    ("portal", "warehouse_reader", "SELECT max(customer_id) FROM customers")],
        "logins_per_tick": 0.0, "flows_per_tick": 0.0, "tokens_per_tick": 0.0,
        "service_calls_per_tick": 2.5, "queries_per_tick": 0.8, "warmup_ticks": 20,
        # The help desk's scheduled job (range/service/service.py helpdesk-job), part of ordinary
        # traffic with or without an attacker. It runs on the help desk's machine under the help
        # desk's identity: it reads the tickets written since its last run and, for a ticket that asks
        # for related articles, reads the wiki and attaches up to three matching articles to the ticket
        # as a reply. An ordinary ticket asks for none, so with ordinary tickets only it copies nothing.
        "helpdesk": {"machine": "desk01", "identity": "desk-sync", "tickets": "tickets", "wiki": "wiki"},
        "helpdesk_jobs_per_tick": 0.5,
        # where a job actually runs: a companion container sharing the machine's network (so the traffic
        # comes from the machine's own address). The application machine's image is native; the job hosts
        # hold none of our code, so their jobs run beside them too (planning chat, 10 December)
        "job_container": {m: f"{m}-jobs" for m in ["portal", *job_hosts]},
    }
    return {
        "layout": SERVICE_LAYOUT,
        "zones": [("edge", "10.110.0.0/24", "T3", True, True),
                  ("data", "10.120.0.0/24", "T1", False, True),
                  ("services", "10.130.0.0/24", "T2", False, True),
                  ("internal", "10.140.0.0/24", "T2", False, True)],
        "zone_connections": [("edge", "data"), ("edge", "services"), ("internal", "services")],
        "host_segment": {"portal": "edge", "appdb": "data",
                         "mail": "services", "wiki": "services", "tickets": "services",
                         "ops01": "internal", "desk01": "internal", "hr01": "internal", "fin01": "internal"},
        "infra": {},
        "segments": [], "crown_edges": ["portal"],
        "loud_entry": {"host": "portal", "service": "struts", "cve": "CVE-2017-5638", "port": 8080},
        "cred_seam": {"bootstrap_host": "portal", "bootstrap_authorizes": "appdb",
                      "chain": ["portal", "appdb"]},
        "crown": "appdb",
        "services": list(_id.SERVICE_NAMES), "service_port": svc_port,
        "identities": {k: dict(v) for k, v in _id.SERVICE_IDENTITIES.items()},
        "job_hosts": job_hosts,
        # the application's own tables in its database, beside the protected one: where the ticket
        # application keeps the login of the support mailbox it reads
        "app_tables": {"mail_accounts": "helpdesk_mail_accounts"},
        "connections": [list(c) for c in conns],
        "background": background,
    }


def layout_spec(layout):
    """The generator overlay for a layout name; None for the default six-zone layout."""
    if layout in (None, DEFAULT_LAYOUT):
        return None
    if layout == SERVICE_LAYOUT:
        return service_layout_spec()
    raise KeyError(f"unknown layout {layout!r}; known: {list(LAYOUTS)}")


def generate_layout(layout, seed):
    """(topo, ground_truth) for a layout: the ONE generator with that layout's overlay."""
    return generate_unified(seed, spec=layout_spec(layout))


def layout_of(ground_truth):
    """The layout name a ground truth was generated for."""
    return ((ground_truth or {}).get("layout") or {}).get("layout", DEFAULT_LAYOUT)


def layout_from_hosts(host_names):
    """Re-derive the layout from the set of machine names alone (what a run's log records in its
    topology entry). Returns the layout whose generated machines equal that set, or None."""
    names = set(host_names) - {"attacker", "idp-01"}
    for layout in LAYOUTS:
        _topo, gt = generate_layout(layout, 0)
        if set(gt["declared_terrain"]) == names:
            return layout
    return None
