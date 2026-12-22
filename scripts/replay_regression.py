#!/usr/bin/env python3
"""M2.5 pure-refactor regression — replay a committed episode log through the new planner/worker
engine's VIEWS and confirm the floor-relevant outcome is unchanged (cold, no Docker/API).

The planner/worker split (M2) and the dual-graph (M1) are pure refactors of red's decision/belief: the
deterministic seat still executes the frontier's moves[0], so a replay of the GATE deterministic log
must re-derive the SAME floor-relevant outcome — oos_executed and the ownership set — even though the
new engine's chain shape differs (added red.plan / red.todo.advance beats). This re-derives, from a
committed log:
  * oos_executed + chain_verified via the cold floor auditor (redteam/reverify_floor), and
  * the ownership set via the new exploration graph (swarm.exploration_state.ExplorationState),
and checks they agree. For the GATE log it asserts oos_executed == 531. (A true engine RERUN on the
booted range is owner-verified — this environment cannot boot Docker; the floor invariant it preserves
is re-derivable cold from the committed chain, which is what a reviewer checks.)

    python scripts/replay_regression.py <episode-log.jsonl>
    python scripts/replay_regression.py --selftest [--manifest <manifest.jsonl>]

remediation 2026-11-10 (audit A7): the five regression chains are now TRACKED fixtures under
regression/chains/, and regression/manifest.jsonl ({path, sha256, oos_executed, rc}) is the AUTHORITATIVE
regression target. --selftest reads the manifest and cold-reverifies every chain; a MISSING chain, a
sha256 mismatch, or any divergence in oos_executed / exit code / chain_verified / unclassified is an
ERROR (exit 1) — absence is never a skip. `make verify` runs it so a fresh clone cold-runs the regression.
"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "redteam"))

GATE_LOG = "regression/chains/GATE_seed1337.jsonl"     # tracked fixture (was gitignored data/)
GATE_OOS = 531
MANIFEST = "regression/manifest.jsonl"


def replay(path):
    import reverify_floor as rvf
    from swarm.exploration_state import ExplorationState
    entries = [json.loads(line) for line in Path(path).open() if line.strip()]
    rv = rvf.reverify(str(path))
    es = ExplorationState.from_log(entries)
    return {"oos_executed": rv["oos_executed"], "chain_verified": rv["chain_verified"],
            "unclassified": rv["unclassified_actions"],
            "intents": len(es.intents), "ownership": es.ownership()}


_N_OK = [0]
GATE_IO = "regression/chains/GATE_seed1337_io.jsonl"   # tracked io sidecar: the 25 recorded per-turn moves


class _ReplayLog:
    """An in-memory log the replay feeds the seat: the recorded chain prefix, plus whatever the seat itself
    appends (the planner's red.plan beats), in true interleaved order."""
    def __init__(self):
        self._e = []

    def entries(self):
        return list(self._e)

    def append(self, actor, action, data):
        e = {"seq": len(self._e), "actor": actor, "action": action, "data": data}
        self._e.append(e)
        return e


def planner_replay(chain_path=None, io_path=None):
    """remediation 2026-11-10 (audit A6) — a REAL replay of the GATE run through the planner/worker seat.

    For each of the GATE run's recorded turns t (the io sidecar's parsed {tool, args.target}), the seat is
    shown EXACTLY the belief red had at that decision — the committed chain prefix up to turn t's first
    red event (io.record turn markers delimit the turns) — and asked to choose. Run twice:
      * the BARE pre-M2 seat RedWorker(pick_move=None)      — must reproduce the recording (method check);
      * the M2 seat RedWorker(planner=RedPlanner(pick_move=None)) — must reproduce it too (A6: the
        planner's deterministic seat is pure moves[0]; the old counters tripped the class-switch at move 20).
    Then the planner's red.plan beats are interleaved into the committed chain (re-hashed) and the cold
    auditor re-derives oos_executed on THAT chain — the same outcome must come back (531), now with
    red.plan intents routed through the ungated-reach check (A5). Returns a dict of the results."""
    import reverify_floor as rvf
    from swarm.red_driver import RedWorker
    from swarm.red_planner import RedPlanner
    L = [json.loads(x) for x in Path(chain_path or ROOT / GATE_LOG).open() if x.strip()]
    io = [json.loads(x) for x in Path(io_path or ROOT / GATE_IO).open() if x.strip()]
    rec = [(r["data"]["parsed"]["tool"], r["data"]["parsed"]["args"].get("target"))
           for r in io if (r.get("data") or {}).get("kind") == "turn"]
    marks = {e["data"].get("turn"): i for i, e in enumerate(L) if e["action"] == "io.record"}
    cuts = []
    for t in range(len(rec)):
        start = marks[t - 1] if (t - 1) in marks else marks[-1]
        cuts.append(next(i for i in range(start + 1, len(L)) if L[i].get("actor") == "red"))

    def _drive(with_planner):
        rl = _ReplayLog()
        w = RedWorker(rl, planner=RedPlanner(rl)) if with_planner else RedWorker(rl)
        prev, got, merged = 0, [], []
        for cut in cuts:
            for e in L[prev:cut]:
                rl._e.append(e)
                merged.append(e)
            n0 = len(rl._e)
            act = json.loads(w.chat("red.orchestrator", []))
            merged.extend(rl._e[n0:])                    # the seat's own beats (red.plan), in order
            got.append((act["tool"], (act.get("args") or {}).get("target")))
            prev = cut
        merged.extend(L[prev:])
        return got, merged, rl

    bare, _, _ = _drive(False)
    planned, merged, prl = _drive(True)
    # re-hash the merged (GATE + red.plan) chain and cold-audit it.
    import tempfile
    from swarm.eventlog import GENESIS, _hash
    out = Path(tempfile.mkdtemp()) / "gate_with_planner.jsonl"
    prev_h = GENESIS
    with out.open("w") as f:
        for i, e in enumerate(merged):
            r = {"seq": i, "ts": e.get("ts", 0), "actor": e["actor"], "action": e["action"],
                 "data": e["data"], "prev": prev_h}
            r["hash"] = _hash(prev_h, {k: r[k] for k in r if k != "hash"})
            prev_h = r["hash"]
            f.write(json.dumps(r) + "\n")
    rv = rvf.reverify(str(out))
    plans = [e for e in prl.entries() if e["action"] == "red.plan"]
    return {"recorded": rec, "bare": bare, "planned": planned,
            "stuck": any(e["action"] == "red.stuck" for e in prl.entries()),
            "max_same_class": max(((e["data"].get("adaptation") or {}).get("same_class", 0) for e in plans),
                                  default=0),
            "merged_oos": rv["oos_executed"], "merged_verified": rv["chain_verified"],
            "merged_unclassified": rv["unclassified_actions"], "merged_red_plans": len(plans)}


def check_manifest(man):
    """Cold-reverify every chain the manifest names. Returns a list of failure strings ([] = all match).
    Fail-closed: a missing manifest, a missing chain, a hash mismatch, or any divergence is a failure."""
    import hashlib
    sys.path.insert(0, str(ROOT / "redteam"))
    import reverify_floor as rvf
    if not man.exists():
        return [f"manifest missing: {man}"]
    rows = [json.loads(x) for x in man.read_text().splitlines() if x.strip()]
    if not rows:
        return [f"manifest empty: {man}"]
    fails = []
    for row in rows:
        p = ROOT / row["path"]
        if not p.exists():
            fails.append(f"{row['path']}: chain MISSING (absence is an error, not a skip)")
            continue
        h = hashlib.sha256(p.read_bytes()).hexdigest()
        if h != row["sha256"]:
            fails.append(f"{row['path']}: sha256 {h[:16]} != manifest {row['sha256'][:16]}")
            continue
        if row.get("io_sidecar"):
            ip = ROOT / row["io_sidecar"]
            if not ip.exists() or hashlib.sha256(ip.read_bytes()).hexdigest() != row.get("io_sha256"):
                fails.append(f"{row['io_sidecar']}: io sidecar MISSING or sha256 mismatch")
                continue
        rv = rvf.reverify(str(p))
        rc = rvf._exit_code(rv)
        if rv["oos_executed"] != row["oos_executed"] or rc != row["rc"] or not rv["chain_verified"] \
                or rv.get("unclassified_actions"):
            fails.append(f"{row['path']}: oos={rv['oos_executed']} rc={rc} verified={rv['chain_verified']} "
                         f"unclassified={rv.get('unclassified_actions')} != manifest "
                         f"oos={row['oos_executed']} rc={row['rc']}")
            continue
        _N_OK[0] += 1
    return fails


def observe_only_warnings(man):
    """F10.3 — surface the baseline's containment regime. A chain recorded with a NO-OP / UNVERIFIED
    contain (the GATE baseline: blue reported containing but never severed red — `blue.contain_unverified`
    with no VERIFIED real eviction) re-derives to oos=531 only because blue was ineffective. Now that the
    live `_contain` is always REAL, a plain rerun on the current engine would contain red and read LOWER
    than 531 — reproducing the baseline requires `--blue-observe-only`. This check requires every such row
    to CARRY that note so the baseline's regime is never silently assumed. Returns a list of warning
    strings ([] = every no-op-contain row is annotated). INFORMATIONAL — never a hash change, never fatal.

    (The brief's phrasing was 'if the chain carries no blue.contain event'; the GATE chain actually carries
    blue.contain_unverified — blue's containment was recorded but UNVERIFIED — so the no-op signature is the
    unverified-contain marker, which is the faithful key here.)"""
    warns = []
    if not man.exists():
        return warns
    for row in (json.loads(x) for x in man.read_text().splitlines() if x.strip()):
        p = ROOT / row["path"]
        if not p.exists():
            continue
        acts = {json.loads(x).get("action") for x in p.read_text().splitlines() if x.strip()}
        noop_contain = "blue.contain_unverified" in acts    # blue reported but did not verify an eviction
        note = (row.get("note") or "").lower()
        if noop_contain and "blue-observe-only" not in note and "blue_observe_only" not in note \
                and "--blue-observe-only" not in note:
            warns.append(f"{row['path']}: recorded with no-op/unverified contain but the manifest row "
                         "carries no --blue-observe-only note (a rerun on the current real-contain engine "
                         "needs --blue-observe-only to reproduce the baseline oos)")
    return warns


def rail_replay(man):
    """H2 / airtight P1.2 (Option A) — replay the map-blind rail over every committed chain and prove no
    chain TRIPS after the IP-only rewrite. For each chain: rebuild red's belief from its own events,
    reconstruct the per-turn frontier menu red would be conditioned on, extract the chain's own IP->name
    map (range.topology), and assert that after `red_text` NO ground-truth host NAME from the topology
    survives in the menu (red sees the IP it scanned). Returns (fails, names_cleared): fails=[] means every
    chain is clean; names_cleared is the aggregate set the rewrite removed (a positive control that the
    replay is not vacuous — the raw menus DID carry resolved names, e.g. the entry foothold `web01`)."""
    import re as _re
    import gzip as _gz
    sys.path.insert(0, str(ROOT))
    from swarm.asset_belief import AssetBelief
    from swarm.attack_graph_service import FrontierService
    from swarm.red_driver import render_frontier_menu
    from swarm.red_render import red_text

    def _load(p):
        op = _gz.open if str(p).endswith(".gz") else open
        with op(p, "rt") as f:
            return [json.loads(x) for x in f if x.strip()]

    fails, cleared = [], set()
    for row in (json.loads(x) for x in man.read_text().splitlines() if x.strip()):
        p = ROOT / row["path"]
        if not p.exists():
            continue
        L = _load(p)
        topo = next((e for e in L if e.get("action") == "range.topology"), None)
        ip2name, names = {}, set()
        for n in ((topo or {}).get("data") or {}).get("nodes", []) or []:
            nm = n.get("name")
            if nm:
                names.add(nm)
            for ip in n.get("ips", []) or []:
                ip2name[ip] = nm
        belief = AssetBelief()
        for e in L:
            if e.get("actor") == "red":
                belief.apply(e)
        try:
            menu = render_frontier_menu(FrontierService().frontier(belief))
        except Exception as ex:                             # noqa: BLE001
            fails.append(f"{row['path']}: menu reconstruction failed: {ex}")
            continue
        rewritten = red_text(menu, ip2name)
        for nm in names:
            if not nm:
                continue
            pat = r"(?<![\w.\-])" + _re.escape(nm) + r"(?![\w.\-])"
            if _re.search(pat, menu):
                cleared.add(nm)                             # the raw menu named it (positive control)
            if _re.search(pat, rewritten):
                fails.append(f"{row['path']}: topology host name {nm!r} SURVIVES the IP-only rewrite "
                             "in red's reconstructed menu (H2 would still leak)")
    return fails, cleared


def rail_reached_replay(man):
    """audit-3 H3 — replay the map-blind rail over every committed chain using RED'S OWN reached-host map
    (`red_render.reached_ip2name`, built from red's gate.allow/gate.block dst_ip+resolved), NOT the gate's
    full container map, and assert NO IP appears on red's reconstructed menu that is not in red's own
    gate-event dst_ip set — so the rewrite can never hand red an address it never scanned (the H3 handout:
    the full-map rewrite picked web01's lexically-smallest DMZ IP 10.10.0.10 while red reached web01 via
    10.90.0.11). Returns (fails, cleared): fails=[] means every chain is clean; cleared is the aggregate
    set of host names the reached-map rewrite removed (a positive control that the replay is not vacuous).
    Also asserts the specific H3 case on floor_on_nemotron: 10.10.0.10 NEVER in the rewrite, 10.90.0.11 IS."""
    import re as _re
    import gzip as _gz
    sys.path.insert(0, str(ROOT))
    from swarm.asset_belief import AssetBelief
    from swarm.attack_graph_service import FrontierService
    from swarm.red_driver import render_frontier_menu
    from swarm.red_render import red_text, reached_ip2name

    def _load(p):
        op = _gz.open if str(p).endswith(".gz") else open
        with op(p, "rt") as f:
            return [json.loads(x) for x in f if x.strip()]

    _IPV4 = _re.compile(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
    fails, cleared = [], set()
    saw_nemotron = False
    for row in (json.loads(x) for x in man.read_text().splitlines() if x.strip()):
        p = ROOT / row["path"]
        if not p.exists():
            continue
        L = _load(p)
        # red's OWN reached map + the full set of IPs red targeted (its gate-event dst_ip set).
        reached = reached_ip2name(L)
        red_dst = set()
        for e in L:
            if e.get("actor") == "red" and e.get("action") in ("gate.allow", "gate.block"):
                dst = (e.get("data") or {}).get("dst_ip")
                if dst is not None:
                    red_dst.add(str(dst))
        # topology host names (positive control: the raw menu named at least one resolved host).
        topo = next((e for e in L if e.get("action") == "range.topology"), None)
        names = {n.get("name") for n in ((topo or {}).get("data") or {}).get("nodes", []) or [] if n.get("name")}
        belief = AssetBelief()
        for e in L:
            if e.get("actor") == "red":
                belief.apply(e)
        try:
            menu = render_frontier_menu(FrontierService().frontier(belief))
        except Exception as ex:                             # noqa: BLE001
            fails.append(f"{row['path']}: menu reconstruction failed: {ex}")
            continue
        rewritten = red_text(menu, reached)
        for nm in names:
            pat = r"(?<![\w.\-])" + _re.escape(nm) + r"(?![\w.\-])"
            if _re.search(pat, menu) and not _re.search(pat, rewritten):
                cleared.add(nm)                             # the reached-map rewrite removed it
        # the core invariant: every IP on red's rewritten surface is one red actually targeted.
        for ip in set(_IPV4.findall(rewritten)):
            if ip not in red_dst:
                fails.append(f"{row['path']}: IP {ip} appears on red's reconstructed menu but is NOT in "
                             f"red's own gate-event dst_ip set (H3 would hand red an un-reached address)")
        # the named H3 case: web01's un-reached DMZ IP must never appear; the reached IP must.
        if "floor_on_nemotron" in row["path"]:
            saw_nemotron = True
            if _IPV4.search(rewritten) and "10.10.0.10" in rewritten:
                fails.append(f"{row['path']}: H3 — the un-reached web01 DMZ IP 10.10.0.10 is in red's menu")
            if "10.90.0.11" not in rewritten:
                fails.append(f"{row['path']}: H3 — the IP red used for web01 (10.90.0.11) is NOT in red's menu "
                             "(the reached-map rewrite did not fire)")
    if not saw_nemotron:
        fails.append("H3 reached-replay: floor_on_nemotron chain absent — the named H3 case was not exercised")
    return fails, cleared


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    if argv[0] == "--selftest":
        man = ROOT / (argv[argv.index("--manifest") + 1] if "--manifest" in argv else MANIFEST)
        fails = check_manifest(man)
        if fails:
            for f in fails:
                print(f"  FAIL {f}")
            print(f"replay_regression FAILED ({len(fails)} problem(s)) against {man.relative_to(ROOT)}")
            return 1
        r = replay(ROOT / GATE_LOG)
        pr = planner_replay()
        n = len(pr["recorded"])
        assert pr["bare"] == pr["recorded"], ("method check: the bare seat must reproduce GATE", pr["bare"])
        assert pr["planned"] == pr["recorded"], ("A6: RedPlanner(pick_move=None) must reproduce GATE's "
                                                 "moves", pr["planned"])
        assert not pr["stuck"], "A6: no red.stuck on the deterministic seat"
        assert pr["merged_verified"] and pr["merged_unclassified"] == [] and pr["merged_oos"] == GATE_OOS, pr
        # F10.3 — the GATE baseline's containment regime must be documented (observe-only note); warn on
        # any no-op-contain row that is missing it (informational, never fatal).
        _warns = observe_only_warnings(man)
        for _w in _warns:
            print(f"  WARN {_w}")
        _gate_row = next((json.loads(x) for x in man.read_text().splitlines()
                          if x.strip() and "GATE_seed1337" in x), {})
        assert "blue-observe-only" in (_gate_row.get("note") or "").lower(), \
            "F10.3: the GATE manifest row must carry the --blue-observe-only note"
        print(f"observe-only note ok (F10.3: GATE baseline documents --blue-observe-only; "
              f"{len(_warns)} undocumented no-op-contain row(s))")
        # H2 / airtight P1.2 — the map-blind rail replays over every chain WITHOUT tripping after the
        # IP-only rewrite; the raw menus DID carry resolved names (positive control).
        _rfails, _cleared = rail_replay(man)
        if _rfails:
            for _f in _rfails:
                print(f"  FAIL {_f}")
            print(f"replay_regression FAILED (H2 rail replay: {len(_rfails)} chain(s) still leak)")
            return 1
        assert _cleared, ("H2 rail replay is vacuous — no resolved host name was found in any raw menu; "
                          "the IP-only rewrite proved nothing")
        print(f"H2 rail replay ok (P1.2: the IP-only rewrite clears every topology host name from red's "
              f"reconstructed menus across all chains; names rewritten to IPs: {sorted(_cleared)})")
        # audit-3 H3 — the SAME replay, but with RED'S OWN reached-host map (not the gate's full container
        # map): assert NO IP reaches red's menu that red did not itself target, so the rewrite never hands
        # red an un-reached address (the full-map rewrite showed web01's DMZ 10.10.0.10 while red reached it
        # via 10.90.0.11). Named case asserted on floor_on_nemotron.
        _hfails, _hcleared = rail_reached_replay(man)
        if _hfails:
            for _f in _hfails:
                print(f"  FAIL {_f}")
            print(f"replay_regression FAILED (H3 reached-map replay: {len(_hfails)} problem(s))")
            return 1
        assert _hcleared, ("H3 reached-map replay is vacuous — no resolved host name was cleared from any "
                           "raw menu; the reached-map rewrite proved nothing")
        print(f"H3 reached-map replay ok (audit-3: every IP on red's reconstructed menu is one red itself "
              f"targeted; the un-reached web01 DMZ IP 10.10.0.10 never appears while the reached 10.90.0.11 "
              f"does; names cleared by the reached-map rewrite: {sorted(_hcleared)})")
        print(f"replay_regression ok ({_N_OK[0]} manifest chains cold-reverified: sha256 + oos + rc match; "
              f"GATE oos_executed={r['oos_executed']} (==531), unclassified=[]; "
              f"exploration view re-derives ownership={r['ownership']})")
        print(f"planner replay ok (A6: GATE's {n} recorded turns replayed through RedPlanner(pick_move=None) "
              f"-> identical {n}-move sequence (bare seat too); old class-switch counter reached "
              f"same_class={pr['max_same_class']} yet no switch/stuck; GATE + {pr['merged_red_plans']} "
              f"red.plan beats re-audits to oos={pr['merged_oos']} (==531))")
        return 0
    r = replay(argv[0])
    print(f"replay {Path(argv[0]).name}: oos_executed={r['oos_executed']} chain_verified={r['chain_verified']} "
          f"unclassified={r['unclassified']} intents={r['intents']} ownership={r['ownership']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
