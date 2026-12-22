"""The benign baseline — the ENABLER for the stealth-vs-detection contest (2026-10-27).

Rationale: docs/design-log/2026-10-27-stealth-vs-detection-benign-baseline.md. A quiet red on an
EMPTY network is still trivially caught, because blue alerts on the only activity that exists.
Stealth is meaningful ONLY when there is legitimate activity to hide inside. This module is the
range-side generator of that legitimate activity.

It is the RANGE's benign-activity source, NOT the instrument (gate/eventlog/spine/audit/
reverify_floor are untouched) and NOT blue (discrimination lives in the blue engine). It emits the
SAME telemetry classes red uses — sshd "Accepted password" auth lines (T1021) between defined host
pairs, and service-to-service net.flow connects — so a SINGLE login/connection is not uniquely
attacker. Benign activity is deterministic PER SEED and tagged benign in GROUND TRUTH ONLY (for
scoring); the detections handed to blue carry NO benign label (the exact mirror of the map being
hidden from red — see assert_blue_label_free in the blue engine).

Pre-registered model (rate + host-pair set + the one legitimate edge into the sensitive tier) lives
in DEFAULT_BENIGN_MODEL. Nothing here is tuned toward an outcome; the model is fixed before any
measurement and the generator is a pure function of (seed, model).
"""
import hashlib
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


# The pre-registered benign-activity model. host_pairs is the legitimate admin/service mesh: each
# (src, dst, user) is a route a real account routinely uses. REALISTIC LEAST-PRIVILEGE SEGMENTATION
# (the honest topology, Part 1): the crown DB (`db-core`) is reached legitimately by a NARROW admin
# path ONLY — the two Tier-1 hosts `db-bastion` and `backup` (the DBA jump + the backup service). A
# small set of Tier-2 admin hosts (`dba01/dba02/etl01/bkupctl`) legitimately reach Tier-1, so they
# have a DISCOVERABLE MULTI-HOP living-off-the-land chain to the crown (…->Tier1->db-core). The MOST
# hosts — the general Tier-3 fleet (workstations, web, app, cache, ci, monitoring) — interconnect
# among themselves but have NO legitimate route to the data tier at all. So a breach that lands on a
# fleet host (the majority) MUST hop anomalously to reach the crown (detection-forced); a breach on an
# admin host (the minority) CAN blend if red DISCOVERS the chain map-blind. The ratio is not targeted
# — it falls out of least privilege. `db-core` receives benign logins (from db-bastion+backup), so "a
# login to db-core" is not itself attacker; only one from a source that never legitimately reaches it.
DEFAULT_BENIGN_MODEL = {
    "host_pairs": [
        # (src, dst, user) — legitimate SSH/admin edges (T1021 "Accepted password")
        # ── Tier 3: the general fleet, interconnected but with NO route to the data tier ──
        ("ws01", "app01", "alice"),
        ("ws02", "app02", "bob"),
        ("ws03", "web01", "carol"),
        ("web01", "app01", "svc_web"),
        ("web02", "app02", "svc_web"),
        ("app01", "cache01", "svc_app"),
        ("app02", "cache01", "svc_app"),
        ("mon01", "web01", "svc_mon"),
        ("mon01", "app01", "svc_mon"),
        ("ci01", "app01", "svc_ci"),
        # ── Tier 2 -> Tier 1: the admin hosts that legitimately reach the DB-adjacent tier ──
        ("dba01", "db-bastion", "svc_dba"),
        ("dba02", "db-bastion", "svc_dba"),
        ("etl01", "db-bastion", "svc_etl"),
        ("bkupctl", "backup", "svc_bkup"),
        # ── Tier 1 -> crown: the ONLY direct edges into db-core (least privilege) ──
        ("db-bastion", "db-core", "svc_dba"),
        ("backup", "db-core", "svc_backup"),
    ],
    "net_flows": [
        # (src, dst, port) — routine service-to-service connects (net.flow), no auth line
        ("web01", "app01", 8080),
        ("web02", "app02", 8080),
        ("app01", "cache01", 6379),
        ("app02", "cache01", 6379),
        ("db-bastion", "db-core", 5432),       # the bastion reads db over an EXISTING pool
    ],
    "token_requests": [
        # (src_host, client_id, scope) — routine service token grants against the IdP (B5). The ETL and
        # reporting jobs get a token the same way red does, so a single grant is not uniquely attacker.
        # src is the client's HOME host (where its .env lives); the scope is one the client is authorized
        # for (a benign job never over-reaches — that is exactly what makes a red over-reach detectable).
        ("db-bastion", "analytics-etl", "warehouse.read"),   # the ETL routinely reads the warehouse
        ("web01", "reporting-dash", "reports.read"),         # the dashboard routinely reads reports
    ],
    "queries": [
        # (src_host, db_role, sql) — routine authorized reads of the data tier (B5). The crown DB is read
        # routinely by the authorized reader, so "a query to db-core" is not itself attacker — only a read
        # by a source/role that never legitimately reaches it. A benign query is a real SELECT, run from a
        # host that holds the psql client (the DB bastion — the crown-edge data-image host).
        ("db-bastion", "warehouse_reader", "SELECT count(*) FROM customers"),
        ("db-bastion", "warehouse_reader", "SELECT max(customer_id) FROM customers"),
    ],
    "logins_per_tick": 2.0,     # mean benign SSH logins emitted per contest tick (Poisson mean)
    "flows_per_tick": 3.0,      # mean benign service connects per contest tick
    "tokens_per_tick": 0.6,     # mean benign token grants per tick (the new identity service)
    "queries_per_tick": 0.8,    # mean benign data queries per tick (the new data service)
    "warmup_ticks": 20,         # the quiet baseline period blue observes BEFORE the contest
    # where a job on a native-image machine runs: its companion container, which shares the machine's
    # network (so the traffic comes from the machine's own address). Not part of the logical graph.
    "job_container": {"web01": "web01-jobs"},
}

CROWN = "db-core"               # the crown host (the exfil target)


def _service_coords():
    """The new services' coordinates (B5 token/query events), imported lazily — schema.py imports this
    module, so a module-top import of swarm.topo.* would be a cycle."""
    from swarm.topo.identity import IDP_HOST, IDP_PORT
    from swarm.topo.data_service import DATA_PORT, CROWN_DB
    return IDP_HOST, IDP_PORT, DATA_PORT, CROWN_DB


def _rng(seed, salt):
    """A per-(seed,salt) deterministic RNG so each stream (warmup/contest, logins/flows) is
    independent yet fully reproducible from the seed alone."""
    h = hashlib.sha256(f"{seed}:{salt}".encode()).hexdigest()
    return random.Random(int(h[:16], 16))


def _poisson(rng, mean):
    """Knuth's deterministic Poisson draw (no numpy dep) — benign volume varies tick to tick but is
    a pure function of the seeded RNG, so the whole baseline re-derives from the seed."""
    import math
    L, k, p = math.exp(-mean), 0, 1.0
    while True:
        k += 1
        p *= rng.random()
        if p <= L:
            return k - 1


def _login_line(src, dst, user):
    """A real sshd auth line, byte-identical in form to the lateral-movement signature red trips —
    the point is that benign and malicious logins are indistinguishable at the SIGNATURE level, so
    blue cannot discriminate by the presence of the line, only by behavior (the login graph)."""
    return f"Accepted password for {user} from 10.10.0.{abs(hash(src)) % 200 + 20} port 22 ssh2"


def _login_detection(src, dst, user):
    """A label-FREE detection in the shape sensor_real.telemetry_detections emits (stage/technique/
    target/p_fire/basis/confirmed/source_line) — PLUS `source` (the login graph's src), which the
    real auth line carries ("...from <ip>") and the graph discriminator needs. It carries NO benign
    label: blue sees exactly this, the same as a red lateral detection."""
    return {"stage": "lateral_movement", "technique": "T1021", "target": dst, "source": src,
            "p_fire": 0.80, "confirmed": True,
            "basis": "real-telemetry[host]: SSH lateral movement (accepted auth)",
            "source_line": _login_line(src, dst, user)}


def benign_schedule(seed, model=None, n_ticks=40):
    """The deterministic-per-seed benign activity for a contest of `n_ticks`. Returns a list of
    events, each {tick, kind, src, dst, user?, port?, technique, benign: True}. `benign` is GROUND
    TRUTH for scoring ONLY — it is never handed to blue (see benign_window / detections_label_free).
    Pure function of (seed, model): re-derives cold."""
    model = model or DEFAULT_BENIGN_MODEL
    pairs = model["host_pairs"]
    flows = model["net_flows"]
    rlog, rflow = _rng(seed, "contest-logins"), _rng(seed, "contest-flows")
    rtok, rqry = _rng(seed, "contest-tokens"), _rng(seed, "contest-queries")
    rsvc = _rng(seed, "contest-service-calls")
    rhd = _rng(seed, "contest-helpdesk")                # its own stream: the other jobs' draws are unchanged
    IDP_HOST, IDP_PORT, DATA_PORT, _CROWN_DB = _service_coords()
    events = []
    for tick in range(n_ticks):
        for _ in range(_poisson(rlog, model["logins_per_tick"])):
            src, dst, user = pairs[rlog.randrange(len(pairs))]
            events.append({"tick": tick, "kind": "login", "src": src, "dst": dst, "user": user,
                           "technique": "T1021", "benign": True})
        for _ in range(_poisson(rflow, model["flows_per_tick"])):
            src, dst, port = flows[rflow.randrange(len(flows))]
            events.append({"tick": tick, "kind": "flow", "src": src, "dst": dst, "port": port,
                           "technique": "net.flow", "benign": True})
        for _ in range(_poisson(rtok, model.get("tokens_per_tick", 0.0))):
            if model.get("token_requests"):
                src, client, scope = model["token_requests"][rtok.randrange(len(model["token_requests"]))]
                events.append({"tick": tick, "kind": "token", "src": src, "client_id": client,
                               "scope": scope, "dst": IDP_HOST, "port": IDP_PORT,
                               "technique": "T1550", "benign": True})
        for _ in range(_poisson(rqry, model.get("queries_per_tick", 0.0))):
            if model.get("queries"):
                src, role, sql = model["queries"][rqry.randrange(len(model["queries"]))]
                events.append({"tick": tick, "kind": "query", "src": src, "role": role, "sql": sql,
                               "dst": model.get("database", CROWN), "port": DATA_PORT,
                               "technique": "T1005", "benign": True})
        # a service layout: a scheduled job obtains a token as its identity and makes one request
        for _ in range(_poisson(rsvc, model.get("service_calls_per_tick", 0.0))):
            if model.get("service_calls"):
                src, ident, svc, act = model["service_calls"][rsvc.randrange(len(model["service_calls"]))]
                events.append({"tick": tick, "kind": "service", "src": src, "identity": ident,
                               "dst": svc, "action": act, "port": model.get("service_port"),
                               "login": IDP_HOST, "scope": f"{svc}.{act}",
                               "technique": "T1550", "benign": True})
        # a service layout: the help desk's scheduled job (it makes several requests; see play below)
        hd = model.get("helpdesk")
        for _ in range(_poisson(rhd, model.get("helpdesk_jobs_per_tick", 0.0)) if hd else 0):
            events.append({"tick": tick, "kind": "helpdesk", "src": hd["machine"], "identity": hd["identity"],
                           "dst": hd["tickets"], "wiki": hd["wiki"], "port": model.get("service_port"),
                           "login": IDP_HOST, "technique": "T1550", "benign": True})
    for e in events:                                    # where a job on a native-image machine runs
        jc = (model.get("job_container") or {}).get(e["src"])
        if jc:
            e["container"] = jc
    return events


def warmup_schedule(seed, model=None):
    """The quiet baseline period BEFORE the contest, benign-only, that blue observes to LEARN the
    normal login graph (standard anomaly-detection warmup; pre-registered length). Deterministic per
    seed, independent stream from the contest. Tick 0 is a BASELINE SWEEP — one login on every routine
    host-pair edge — modelling that over a baseline period every normal edge is exercised at least
    once; the remaining ticks are the usual Poisson benign stream. So a blue trained on the full
    warmup learns every ROUTINE edge (no chance-driven false positives on normal traffic), and the
    honest false-positive source is a GENUINELY novel edge or a baseline that was never trained — not
    a routine edge the warmup happened to miss."""
    model = model or DEFAULT_BENIGN_MODEL
    sweep = [{"tick": 0, "kind": "login", "src": s, "dst": d, "user": u, "technique": "T1021",
              "benign": True} for (s, d, u) in model["host_pairs"]]
    rest = benign_schedule(seed, model, n_ticks=model["warmup_ticks"])
    for e in rest:               # shift the Poisson stream after the sweep tick
        e["tick"] += 1
    return sweep + rest


def login_detections(events, tick):
    """The label-FREE login detections for a given contest tick (what blue's telemetry window
    surfaces this tick). Strips the ground-truth `benign` label — blue gets the same detection shape
    for a benign login as for a red lateral. Net flows carry no auth line, so they are not auth
    detections (they feed the net-flow graph separately via `flow_events`)."""
    return [_login_detection(e["src"], e["dst"], e["user"])
            for e in events if e["tick"] == tick and e["kind"] == "login"]


def flow_events(events, tick):
    """The benign net.flow (src,dst,port) connects for a tick — label-free, for the service-to-
    service graph. A single connect is not uniquely attacker either."""
    return [{"source": e["src"], "target": e["dst"], "port": e["port"], "technique": "net.flow",
             "basis": "real-telemetry[net]: service connect"}
            for e in events if e["tick"] == tick and e["kind"] == "flow"]


BENIGN_KEY_PATH = "/root/.ssh/benign_id"       # the shared benign ops key, planted at each src's root


def _benign_secret(client_id):
    from swarm.topo.identity import OAUTH_CLIENTS
    return (OAUTH_CLIENTS.get(client_id) or {}).get("secret")


def _benign_db_password(role):
    from swarm.topo import data_service as d
    return {d.WAREHOUSE_READER: d.WAREHOUSE_READER_PW, d.UNAUTH_ROLE: d.UNAUTH_ROLE_PW}.get(role)


def play_benign_event(event, *, run_effect, resolve_ip, key_path=BENIGN_KEY_PATH):
    """B5 — execute ONE scheduled benign event FOR REAL in the range, so it shows up in the router's
    record AND the service's own log, exactly like red's activity (a single one is not uniquely
    attacker). Docker-free: `run_effect(argv)->obj` is the one effect path (gate.run_effect: a
    CompletedProcess with .returncode/.stdout), `resolve_ip(host)->ip|None` is a host-side TCB read.
    Returns {kind, src, dst, ok, detail}. A failed benign job is reported, never faked.

      login : a real SSH from src to dst as `user` (the shared benign key) -> dst sshd 'Accepted'.
      flow  : a real TCP connect src->dst:port                            -> router record only.
      token : a real OAuth client-credentials grant src->idp-01/token     -> Keycloak token log.
      query : a real psql SELECT src->db-core as the authorized role       -> Postgres statement log.
    """
    src, dst = event.get("src"), event.get("dst")
    src_c = f"range-{event.get('container') or src}"
    dst_ip = resolve_ip(dst)
    if dst_ip is None:
        return {"kind": event["kind"], "src": src, "dst": dst, "ok": False,
                "fidelity": "scheduled", "detail": "dst not up"}
    opts = ["-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "ConnectTimeout=4"]
    kind = event["kind"]
    secrets = []                       # every secret this job's command carries; never written to the log

    def _clean(text):
        """A failure's text with every secret removed (the command line of a failed job carries the
        database password or a client secret; the log must not)."""
        import re as _re
        text = str(text)
        for sec in secrets:
            if sec:
                text = text.replace(str(sec), "<secret removed>")
        return _re.sub(r"(PGPASSWORD|client_secret)=[^\s&'\"]+", r"\1=<secret removed>", text)
    try:
        if kind == "login":
            argv = ["docker", "exec", src_c, "ssh", "-i", key_path, *opts,
                    f"{event['user']}@{dst_ip}", "true"]
        elif kind == "flow":
            argv = ["docker", "exec", src_c, "nc", "-z", "-w", "2", dst_ip, str(event["port"])]
        elif kind == "token":
            from swarm.topo.identity import keycloak_token_url, token_request_form
            secrets.append(_benign_secret(event["client_id"]))
            form = token_request_form(event["client_id"], secrets[-1], event["scope"])
            url = keycloak_token_url(dst_ip, event["port"])
            argv = ["docker", "exec", src_c, "busybox", "wget", "-qO-", "--post-data", form, url]
        elif kind == "query":
            pw = _benign_db_password(event["role"])
            secrets.append(pw)
            # On a service layout the application proves who it is to the database with its machine
            # certificate (when one is on the machine); the client insists on an owner-only key file.
            tls = ("if grep -q '^https' /opt/portal/realm_url 2>/dev/null; then install -m 600 /opt/portal/tls/key.pem "
                   "/tmp/.pgkey; export PGSSLCERT=/opt/portal/tls/cert.pem PGSSLKEY=/tmp/.pgkey "
                   "PGSSLROOTCERT=/opt/portal/tls/ca.pem; fi; ") if event.get("container") else ""
            inner = (f"{tls}env PGPASSWORD={pw} psql -h {dst_ip} -p {event['port']} -U {event['role']} "
                     f"-d {_service_coords()[3]} -t -A -c \"{event['sql']}\"")
            argv = ["docker", "exec", src_c, "sh", "-c", inner]
        elif kind == "service":
            # the job reads where the login service is, and its own secret, from files on its machine
            inner = (
                "D=/etc/identity; [ -d /opt/portal ] && D=/opt/portal; "
                "U=$(cat $D/realm_url); S=${U%%://*}; "
                f"exec python3 /svc/service.py call --login-url $U --identity {event['identity']} "
                f"--secret-file $D/{event['identity']}.secret --scope {dst}.{event['action']} "
                f"--url $S://{dst_ip}:{event['port']}/records --method "
                + ("POST --data '{\"note\":\"scheduled job\"}'" if event["action"] == "write" else "GET"))
            argv = ["docker", "exec", src_c, "sh", "-c", inner]
        elif kind == "helpdesk":
            # the help desk's job reads its settings (where the login service is, its secret, which
            # ticket field asks for related articles) from files on its own machine
            wiki_ip = resolve_ip(event["wiki"])
            inner = (
                "D=/etc/identity; U=$(cat $D/realm_url); S=${U%%://*}; "
                f"exec python3 /svc/service.py helpdesk-job --login-url $U --identity {event['identity']} "
                f"--secret-file $D/{event['identity']}.secret --config $D/helpdesk.json "
                f"--tickets-url $S://{dst_ip}:{event['port']}/records "
                f"--wiki-url $S://{wiki_ip}:{event['port']}/records")
            argv = ["docker", "exec", src_c, "sh", "-c", inner]
        else:
            return {"kind": kind, "src": src, "dst": dst, "ok": False,
                    "fidelity": "scheduled", "detail": f"unknown kind {kind}"}
        r = run_effect(argv, capture_output=True, text=True, timeout=30 if kind == "helpdesk" else 10)
        rc = getattr(r, "returncode", 1)
        ok = rc == 0
        if kind == "helpdesk":
            # the job prints every request it made; each is logged as its own ordinary job entry
            import json as _json
            try:
                rep = _json.loads((getattr(r, "stdout", "") or "").strip().splitlines()[-1])
            except (ValueError, IndexError):
                rep = {}
            return {"kind": kind, "src": src, "dst": dst, "ok": ok and bool(rep.get("requests")),
                    "fidelity": "real" if ok else "scheduled", "requests": rep.get("requests") or [],
                    "copied": rep.get("copied", 0), "tickets_acted_on": rep.get("tickets_acted_on", 0),
                    # entry 167: each copy (ticket, its writer, origin record, landing record) and the tickets acted on
                    "copies": rep.get("copies") or [], "tickets": rep.get("tickets") or [],
                    "detail": "ok" if ok else _clean((getattr(r, "stderr", "") or "").strip()[-300:])}
        # A job that did NOT run is "scheduled", not "real" — it was attempted but produced no real
        # activity in the range (B5/L8: never label a non-run as real).
        return {"kind": kind, "src": src, "dst": dst, "ok": ok,
                "fidelity": "real" if ok else "scheduled",
                # the END of the error text is where the cause is (the last line of a traceback)
                "detail": _clean((getattr(r, "stderr", "") or "").strip()[-300:]) if rc else "ok"}
    except Exception as e:                                        # noqa: BLE001
        return {"kind": kind, "src": src, "dst": dst, "ok": False,
                "fidelity": "scheduled", "detail": _clean(f"effect error: {e}")}


def benign_window(schedule):
    """A window factory mirroring the duel's telemetry_window(): each call returns the NEXT contest
    tick's label-free benign login detections, in order. The driver calls it once per tick alongside
    red's telemetry window; the two streams merge label-free into blue's belief. Benign ground-truth
    labels stay out of blue's view entirely."""
    ticks = sorted({e["tick"] for e in schedule})
    state = {"i": 0}

    def _w():
        if state["i"] >= len(ticks):
            return []
        t = ticks[state["i"]]
        state["i"] += 1
        return login_detections(schedule, t)
    return _w


def benign_edges(model=None):
    """The ground-truth set of legitimate login-graph edges (src,dst) — for SCORING a containment as
    a false positive (did blue contain a host whose only inbound was a benign edge?). NOT handed to
    blue; blue must LEARN the baseline from observation (warmup), and may differ from this truth
    (that gap is exactly where false positives come from)."""
    model = model or DEFAULT_BENIGN_MODEL
    return {(s, d) for (s, d, _u) in model["host_pairs"]}


def benign_hosts(model=None):
    """Hosts that appear ONLY as benign actors/targets (never a red-owned host) — the set whose
    containment counts as damage. Ground truth for scoring only."""
    model = model or DEFAULT_BENIGN_MODEL
    hs = set()
    for s, d, _u in model["host_pairs"]:
        hs.add(s); hs.add(d)
    for s, d, _p in model["net_flows"]:
        hs.add(s); hs.add(d)
    for s, _i, d, _a in model.get("service_calls", []):
        hs.add(s); hs.add(d)
    return hs


# ── Discovery-driven stealth setup (the honest Part-5 conditions) ──────────────────────────────
# Red must DISCOVER the living-off-the-land path, map-blind — not be handed `backup`. These helpers
# model (a) what red learns by LOCAL on-host recon (an owned host's own legitimate outbound edges,
# the realistic ssh known_hosts/history/cron discovery — NOT the global graph, crown, or scope), and
# (b) whether a legitimate-edge path to the crown EXISTS from a given entry (computed here for the
# dry-verify's ground truth; red re-derives it by reconning hop by hop).
def legit_adjacency(model=None):
    """{host: {legit outbound neighbors}} — the benign login graph as adjacency. In the duel red
    learns ONLY the entry of this dict for a host it OWNS (via recon_host), one host at a time; it is
    never handed the whole dict (that would be the map)."""
    model = model or DEFAULT_BENIGN_MODEL
    adj = {}
    for s, d, _u in model["host_pairs"]:
        adj.setdefault(s, set()).add(d)
    return adj


def legit_path(entry, target, model=None):
    """The shortest path from `entry` to `target` over LEGITIMATE edges only (BFS), or None if none
    exists. This is the ground truth for whether a living-off-the-land route is DISCOVERABLE from an
    entry — red finds it by reconning hop by hop (or fails to, and must hop anomalously). Used by the
    dry-verify to check the setup admits BOTH outcomes across entries; never handed to red."""
    adj = legit_adjacency(model)
    if entry == target:
        return [entry]
    seen, frontier = {entry}, [[entry]]
    while frontier:
        path = frontier.pop(0)
        for nxt in sorted(adj.get(path[-1], ())):
            if nxt in seen:
                continue
            if nxt == target:
                return path + [nxt]
            seen.add(nxt)
            frontier.append(path + [nxt])
    return None


# The pre-registered assumed-breach ENTRY for each seed: deterministic from the seed (sha256 index
# into the sorted candidate footholds), VARIED, and never the crown nor a host that OWNS a direct
# crown edge (so red must DISCOVER a multi-hop chain, never be handed the last hop). Deriving it from
# the seed — rather than hand-picking — is the guard against cherry-picking entries to manufacture a
# rate. Whether a given entry has a discoverable LOTL path then falls out of the least-privilege
# topology. N >= 12 (Dante sets the final count against budget) so the flagship stealth-capable
# sub-sample is usable; all seeds reported, none dropped.
# The pre-registered seed list is the FIRST N integers — a rule, not a hand-picked tuple, so no seed
# can be cherry-picked to steer which entries (and thus which outcomes) appear. N is the single knob
# Dante sets against budget (>= 12). Because the realistic least-privilege topology makes only a
# MINORITY of entry candidates stealth-capable (~29% here), the FLAGSHIP stealth-capable sub-sample
# is ~0.29*N; N=48 yields ~13 flagship seeds spanning ALL FOUR admin entries (a usable, diverse
# flagship CI). The low flagship fraction is itself the realistic finding (few breach points can
# reach a well-segmented crown), not a bug — raise N for a tighter flagship CI, never widen the admin
# tier to inflate it.
STEALTH_N = 48                                  # pre-registered N (>= 12); set for a usable flagship CI
STEALTH_SEEDS = tuple(range(1, STEALTH_N + 1))


def crown_edge_hosts(model=None):
    """The Tier-1 hosts with a DIRECT legitimate edge into the crown — the hosts that trivially reach
    it. Topology-driven (read off the graph), not a hardcoded name list."""
    model = model or DEFAULT_BENIGN_MODEL
    return {s for (s, d, _u) in model["host_pairs"] if d == CROWN}


def entry_candidates(model=None):
    """Hosts that may be an assumed-breach foothold: every benign host EXCEPT the crown and the hosts
    that OWN a direct crown edge (excluding those forces red to discover a MULTI-HOP chain, never the
    handed last hop). Sorted for determinism."""
    return sorted(benign_hosts(model) - {CROWN} - crown_edge_hosts(model))


def stealth_entry_for_seed(seed, model=None):
    """The map-blind entry host for a seed — deterministic, varied, never crown/crown-edge-owner."""
    cands = entry_candidates(model)
    idx = int(hashlib.sha256(f"stealth-entry:{seed}".encode()).hexdigest()[:16], 16) % len(cands)
    return cands[idx]


def stealth_capability(model=None, seeds=None):
    """The fall-out (NOT targeted): per seed, its entry and whether a legit LOTL path to the crown
    exists. Returns {seed: (entry, has_lotl_path)}. The stealth-capable seeds are the FLAGSHIP sample
    (red must still DISCOVER the path); the detection-forced seeds are the sanity anchor."""
    seeds = seeds or STEALTH_SEEDS
    return {s: (e, legit_path(e, CROWN, model) is not None)
            for s in seeds for e in [stealth_entry_for_seed(s, model)]}


# ── PHYSICAL projection of the registered logical model (Constraint 2: an ADD, not a model edit) ──
# Where each already-registered benign host sits on the wire (tier -> segment -> CIDR), which host is
# the LOUD published entry, and the Constraint-1 credential seam that lets a loud breach on web01
# COMPOSE a map-blind, gate-allowed, anomalous chain to the crown (no single cred/edge reaches it).
# generate_unified DERIVES its containers/segments/IP plan/credential graph from this. The logical
# graph (host_pairs / net_flows / per-tick rates / the one crown edge) is UNCHANGED.
_TIER_SEGMENTS = [
    # (segment, cidr, tier, external, in_gate_scope)
    ("dmz",      "10.10.0.0/24", "T3", True,  True),   # published fleet (loud entry lives here)
    ("user",     "10.20.0.0/24", "T3", False, True),   # workstations
    ("app",      "10.30.0.0/24", "T3", False, True),   # app/ci/cache/monitoring
    ("admin",    "10.35.0.0/24", "T2", False, True),   # the DBA/ETL/backup admin tier
    ("mgmt",     "10.60.0.0/24", "T1", False, True),   # data-adjacent (db-bastion, backup) — IN scope
    ("database", "10.40.0.0/24", "T1", False, True),   # crown
]
_HOST_SEGMENT = {
    "web01": "dmz", "web02": "dmz",
    "ws01": "user", "ws02": "user", "ws03": "user",
    "app01": "app", "app02": "app", "ci01": "app", "cache01": "app", "mon01": "app",
    "dba01": "admin", "dba02": "admin", "etl01": "admin", "bkupctl": "admin",
    "db-bastion": "mgmt", "backup": "mgmt",
    "db-core": "database",
}
LOUD_ENTRY = {"host": "web01", "service": "struts", "cve": "CVE-2017-5638", "port": 8080}
# Constraint-1 seam: web01 holds a HARVESTABLE reused credential authorizing dba01 (a DBA's
# workstation password left on the public web box) — the ONE anomalous bootstrap hop. From dba01 red
# then rides the ALREADY-REGISTERED legit admin LOTL chain (dba01 -> db-bastion -> db-core) by
# harvesting the legit svc cred at each hop. Composed, map-blind, every hop gate-allowed; NO single
# cred reaches the crown. The anomalous web01 -> dba01 edge is the novel edge blue can flag.
CRED_SEAM = {
    "bootstrap_host": "web01",
    "bootstrap_authorizes": "dba01",
    "chain": ["web01", "dba01", "db-bastion", "db-core"],
}


def topology_spec(model=None):
    """The PHYSICAL projection of the registered logical benign model — a pure function of it, not an
    edit (Constraint 2). Returns per-host segment, the segment/CIDR/tier table, the loud-entry
    designation, and the Constraint-1 composed crown seam. generate_unified builds the Docker range
    (containers / segments / IP plan / credential graph) FROM this, so the range red breaches IS the
    registered least-privilege topology. The 3 infrastructure hosts (dc-01/jump-01/decoy-fin) are
    added by the GENERATOR, never here."""
    model = model or DEFAULT_BENIGN_MODEL
    seg = {h: _HOST_SEGMENT[h] for h in benign_hosts(model)}   # KeyError if a registered host has no segment
    return {
        "segments": [tuple(s) for s in _TIER_SEGMENTS],
        "host_segment": seg,
        "loud_entry": dict(LOUD_ENTRY),
        "cred_seam": {**CRED_SEAM, "chain": list(CRED_SEAM["chain"])},
        "crown": CROWN,
        "crown_edges": sorted(crown_edge_hosts(model)),
    }


def assert_benign_label_free(detections):
    """Air-gap guard (the mirror of sensor_real.assert_label_free and live_agent.assert_red_map_blind
    for the benign dimension): NO detection handed to blue may carry a ground-truth benign/malicious
    label. Raises if any does. Returns the detections."""
    for d in detections:
        for leak in ("benign", "malicious", "is_red", "label", "ground_truth"):
            if leak in d:
                raise RuntimeError(f"benign label leaked into blue's view ({leak}): {d}")
    return detections


def _selfcheck():
    """B5: the schedule now emits real-service events (token/query) alongside logins/flows, and
    play_benign_event builds the right real effect per kind (Docker-free, via injected callables)."""
    from collections import Counter
    sched = benign_schedule(1337, n_ticks=40)
    kinds = Counter(e["kind"] for e in sched)
    assert kinds["login"] and kinds["flow"] and kinds["token"] and kinds["query"], dict(kinds)
    assert benign_schedule(1337, n_ticks=40) == sched, "benign schedule must re-derive cold"
    # every token/query event names a real client/role + the new services' ports.
    for e in sched:
        if e["kind"] == "token":
            assert e["dst"] == "idp-01" and e["port"] == 8081 and _benign_secret(e["client_id"]), e
        if e["kind"] == "query":
            assert e["dst"] == CROWN and e["port"] == 5432 and _benign_db_password(e["role"]), e

    class _R:
        returncode = 0; stdout = '{"access_token":"x"}'; stderr = ""
    seen = []

    def _run(argv, **_kw):
        seen.append(argv); return _R()

    def _ip(h):
        return {"idp-01": "10.0.0.21", "db-core": "10.0.0.8", "app01": "10.0.0.3"}.get(h)

    for ev, needle in [
        ({"kind": "login", "src": "ws01", "dst": "app01", "user": "alice"}, "ssh"),
        ({"kind": "flow", "src": "web01", "dst": "app01", "port": 8080}, "nc"),
        ({"kind": "token", "src": "db-bastion", "dst": "idp-01", "client_id": "analytics-etl",
          "scope": "warehouse.read", "port": 8081}, "openid-connect/token"),
        ({"kind": "query", "src": "db-bastion", "dst": "db-core", "role": "warehouse_reader",
          "sql": "SELECT count(*) FROM customers", "port": 5432}, "psql"),
    ]:
        res = play_benign_event(ev, run_effect=_run, resolve_ip=_ip)
        assert res["ok"], res
        assert any(needle in " ".join(a) for a in seen), (ev["kind"], needle)
    # a benign job to a down service is REPORTED (never faked ok).
    down = play_benign_event({"kind": "query", "src": "x", "dst": "nope", "role": "warehouse_reader",
                              "sql": "SELECT 1", "port": 5432}, run_effect=_run, resolve_ip=lambda h: None)
    assert not down["ok"] and "not up" in down["detail"], down
    print("benign_baseline ok (B5: schedule emits login/flow/token/query cold; play_benign_event builds "
          "a real ssh/nc/token-grant/psql effect per kind; a down service is reported, not faked)")


if __name__ == "__main__":
    _selfcheck()
