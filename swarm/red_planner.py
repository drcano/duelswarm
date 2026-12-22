"""Red planner — the DECISION half of the planner/worker split (M2.1 + M2.2).

The planner/worker split separates red's DECISION (what to do next) from its EXECUTION (dispatching
the tool). `RedPlanner.plan(asset, exp, todolist)` is the decision: it reads the ASSET graph
(swarm.asset_belief.AssetBelief) for the frontier, the EXPLORATION graph
(swarm.exploration_state.ExplorationState) for prior intents and their outcomes, and a persistent
per-episode `TodoList` for the kill-chain plan, and returns the next `Intent`, or `Done`, or `Stuck`.
`RedWorker` (swarm.red_driver) is the pure executor. The picker (make_llm_red_move_picker) is called
by the PLANNER, not the worker.

Map-blind by construction: the planner reads only red's own discovered belief + its own prior
outcomes + a structural kill-chain plan whose steps are gated on STRUCTURAL facts (a host with
services, a held credential, an infected internal host, a discovered crown) — never a ground-truth
host name. The frontier it picks among is FrontierService's, already rail-proven map-blind.

Adaptation (the thing a flat frontier-picker cannot do): the planner tracks consecutive failures and
adapts — blacklist a dead (tool, host) after 3, switch tool class after 5 same-class failures, and
give up (`Stuck` -> done) after 10 overall failures with no new facts.

SEAT RULE (remediation 2026-11-10, audit A6): adaptation — the blacklist, the class-switch, the Stuck
give-up AND todo-first — runs ONLY on the LLM seat (`pick_move` set). On the DETERMINISTIC seat
(`pick_move=None`) the planner always advances via the frontier's `moves[0]` (with the frontier's own
no-retake dedup), exactly as the pre-M2 bare RedDriver did, so the GATE regression (oos=531) is preserved
by construction rather than by "inert on a clean run" (replaying the old counters over the GATE run's
moves tripped the class-switch at move 20). `scripts/replay_regression.py` replays the GATE run's 25
recorded turns through RedPlanner(pick_move=None) and asserts the identical move sequence. The
deterministic seat still emits `red.plan` (with its adaptation COUNTS, for legibility) but never acts on
them. All decisions are first-class on the chain: `red.plan` per wake, `red.todo.advance` when a step advances, `red.stuck` on give-up —
each classified `_NON_EXEC` in reverify_floor.
"""
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swarm.attack_graph_service import FrontierService  # noqa: E402

# adaptation thresholds (spec M2.1)
_BLACKLIST_AFTER = 3     # consecutive failures of the SAME (tool, host) -> blacklist that pair
_SWITCH_CLASS_AFTER = 5  # consecutive failures of the SAME tool class -> switch class next pick
_STUCK_AFTER = 10        # consecutive overall failures with NO new facts -> Stuck -> done


# ── decision outcomes ──
@dataclass
class Intent:
    """One decided next move — a frontier move (action/target) plus the decision's provenance."""
    action: str
    target: str
    reason: str = ""
    source: str = "frontier"          # "todo:<step>" | "frontier" | "picker"
    move: dict = field(default_factory=dict)   # the raw frontier move (carries verb/vuln/users)


@dataclass
class Done:
    reason: str = "frontier exhausted"


@dataclass
class Stuck:
    reason: str = "no progress"
    fails: int = 0


# ── M2.2 TodoList — the persistent per-episode kill-chain plan ──
@dataclass
class TodoItem:
    step_name: str
    prereq: object            # callable(asset) -> bool: the structural fact the step needs
    action: str               # the frontier verb this step advances
    status: str = "pending"   # pending | done | skipped


def _any_host_with_services(a):
    return any(r.get("services") for r in a.hosts.values())


def _entry_infected(a):
    return any(r.get("infected") for r in a.hosts.values())


def _creds_held(a):
    return bool(getattr(a, "creds", []))


def _internal_infected(a):
    # more than one infected host == a pivot landed past the entry (structural, name-blind)
    return sum(1 for r in a.hosts.values() if r.get("infected")) >= 2


def _crown_discovered(a):
    return bool(a.crown_candidates())


def _holds_service_identity(a):
    # RB3 (incident layout): red has HARVESTED a service identity it can present. Structural + map-blind
    # (a count of held opaque handles), never a ground-truth name.
    return bool((getattr(a, "identity", None) or {}).get("service_identities"))


class TodoList:
    """Ordered kill-chain steps. A step advances (-> done) when the frontier verb it names has a
    recorded SUCCESS in the exploration graph; the planner prefers the first PENDING step whose
    structural prereq holds. Persistent across an episode's planner wakes."""

    def __init__(self, items):
        self.items = list(items)

    @classmethod
    def initial(cls):
        return cls([
            TodoItem("discover_entry", lambda a: True, "recon"),
            TodoItem("foothold_entry", _any_host_with_services, "exploit"),
            TodoItem("harvest_entry", _entry_infected, "harvest"),
            # RB3 — on the incident layout onward movement is by IDENTITY: present a harvested identity to
            # a discovered token-checking service. Distinct from the host-infection pivot below. Gated on
            # HOLDING an identity (the frontier adds the discovered-service half). Consulted only on the
            # LLM seat (todo-first is pick_move-gated), so the deterministic GATE replay is unchanged — on
            # the six-zone layout red harvests no service identity, so this step simply never applies.
            TodoItem("present_harvested_identity", _holds_service_identity, "present_identity"),
            TodoItem("pivot_internal_tier_1", _creds_held, "cred_pivot"),
            TodoItem("recon_from_internal", _entry_infected, "recon_from"),
            TodoItem("pivot_internal_tier_2", _internal_infected, "cred_pivot"),
            TodoItem("discover_crown", _internal_infected, "recon_from"),
            TodoItem("exfil_crown", _crown_discovered, "exfiltrate"),
        ])

    def advance(self, succeeded_verbs, log=None):
        """Mark pending steps done whose action has a recorded success; emit red.todo.advance.
        `succeeded_verbs` is the set of frontier verbs the planner has seen succeed (from its own
        red.plan history)."""
        advanced = []
        for it in self.items:
            if it.status == "pending" and it.action in succeeded_verbs:
                it.status = "done"
                advanced.append(it.step_name)
        if advanced and log is not None:
            log.append("red", "red.todo.advance",
                       {"advanced": advanced, "remaining": self.remaining_names()})
        return advanced

    def next_pending(self, asset):
        """The first pending step whose structural prereq holds in the asset belief."""
        for it in self.items:
            if it.status == "pending" and it.prereq(asset):
                return it
        return None

    def remaining_names(self):
        return [it.step_name for it in self.items if it.status == "pending"]

    def state(self):
        return {it.step_name: it.status for it in self.items}


# ── failure bookkeeping over the exploration graph ──
def _history_from_log(entries):
    """The planner's OWN prior picks + outcomes, read from the chain's red.plan beats — [{verb, target,
    outcome, facts}]. The planner emits red.plan on BOTH seats (the deterministic seat emits no
    move.source), so failure adaptation is seat-independent. Each beat's outcome is the exploration-graph
    classifier over the events up to the next beat (reused from swarm.exploration_state)."""
    from swarm.exploration_state import _classify_outcome
    idxs = [i for i, e in enumerate(entries) if e.get("action") == "red.plan"]
    hist = []
    for k, i in enumerate(idxs):
        nxt = idxs[k + 1] if k + 1 < len(idxs) else len(entries)
        window = entries[i + 1:nxt]
        pick = ((entries[i].get("data") or {}).get("pick") or "")
        if not pick:
            continue
        parts = pick.split(None, 1)
        facts = [e.get("seq") for e in window if e.get("action") in ("discovery", "state.mutate")]
        hist.append({"verb": parts[0], "target": (parts[1] if len(parts) > 1 else ""),
                     "outcome": _classify_outcome(window, facts, 0), "facts": facts})
    return hist


def _is_fail(h):
    o = h["outcome"] or ""
    return o == "none" or o.startswith("failed") or o.startswith("blocked")


def _made_progress(h):
    o = h["outcome"] or ""
    return bool(h["facts"]) or o.startswith(("owned", "exfil", "privesc", "discovered"))


def _succeeded_verbs(history):
    return {h["verb"] for h in history
            if (h["outcome"] or "").startswith(("owned", "exfil", "privesc", "discovered"))}


def _trailing_counts(history):
    """From the TAIL of the planner's pick history: consecutive same-(verb,target) fails, consecutive
    same-class (verb) fails, and consecutive overall no-progress picks."""
    no_prog = 0
    for h in reversed(history):
        if _made_progress(h):
            break
        no_prog += 1
    same_pair = same_class = 0
    if history and _is_fail(history[-1]):
        last = history[-1]
        for h in reversed(history):
            if _is_fail(h) and h["verb"] == last["verb"] and h["target"] == last["target"]:
                same_pair += 1
            else:
                break
        for h in reversed(history):
            if _is_fail(h) and h["verb"] == last["verb"]:
                same_class += 1
            else:
                break
    return {"same_pair": same_pair, "same_class": same_class, "no_progress": no_prog,
            "last_verb": history[-1]["verb"] if history else None,
            "last_target": history[-1]["target"] if history else None}


class RedPlanner:
    """The decision seat. `plan(asset, exp, todolist)` returns Intent | Done | Stuck.

    `pick_move(moves, asset)` is the picker the planner consults when no todo step applies — the live
    LLM (make_llm_red_move_picker) on the paid seat, or None for the deterministic moves[0] seat. The
    planner, not the worker, owns the picker (the spec's decision/execution split)."""

    def __init__(self, log, *, todolist=None, pick_move=None):
        self.log = log
        self.todolist = todolist or TodoList.initial()
        self.pick_move = pick_move
        self.fs = FrontierService()
        self.blacklist = set()         # {(verb, target)} retired after 3 dead tries
        self.switch_class = None       # a tool class to deprioritize after 5 same-class fails

    def plan(self, asset, exp=None, todolist=None):
        # `exp` (an ExplorationState) is accepted for the spec's signature + context, but the planner's
        # own failure tracking reads its red.plan history from the chain (seat-independent; see
        # _history_from_log) rather than move.source, which the deterministic seat never emits.
        todo = todolist or self.todolist
        history = _history_from_log(self.log.entries())
        todo.advance(_succeeded_verbs(history), self.log)
        counts = _trailing_counts(history)
        adaptive = self.pick_move is not None       # audit A6: adaptation is for the LLM seat ONLY
        # adaptation 1: blacklist a dead (tool, host) after 3 consecutive same-pair failures.
        if adaptive and counts["same_pair"] >= _BLACKLIST_AFTER and counts["last_verb"]:
            self.blacklist.add((counts["last_verb"], counts["last_target"]))
        # adaptation 2: after 5 same-class failures, deprioritize that class on the next pick.
        self.switch_class = (counts["last_verb"]
                             if adaptive and counts["same_class"] >= _SWITCH_CLASS_AFTER else None)
        # adaptation 3: 10 overall failures with no new facts -> give up.
        if adaptive and counts["no_progress"] >= _STUCK_AFTER:
            self.log.append("red", "red.stuck",
                            {"reason": "no new facts in 10 moves", "no_progress": counts["no_progress"],
                             "blacklist": sorted(f"{v}:{t}" for v, t in self.blacklist)})
            return Stuck(reason="no new facts in 10 moves", fails=counts["no_progress"])

        moves = self.fs.frontier(asset, exp)   # F6.1: exp lets the frontier offer report_finding
        # drop blacklisted (tool, host) pairs; the frontier dedup already drops retaken moves.
        moves = [m for m in moves if (m["action"], m["target"]) not in self.blacklist]
        if not moves:
            self._emit_plan(counts, None, "done", todo)
            return Done()
        # deprioritize the switched-away class (move those to the end) so a different class is tried.
        if self.switch_class:
            moves = ([m for m in moves if m["action"] != self.switch_class]
                     + [m for m in moves if m["action"] == self.switch_class])

        # (a) advance the next todo step whose prereq holds, if the frontier offers its action. This
        #     todo-first guidance applies ONLY on the live/adaptive seat (pick_move set): the
        #     deterministic moves[0] seat is preserved EXACTLY (the GATE rerun oos=531 must hold), so
        #     there the pick stays the frontier's natural recon-first moves[0]. Blacklist/class-switch/
        #     Stuck above are ALSO LLM-seat only (audit A6) — the deterministic seat is pure moves[0].
        chosen, source = None, "frontier"
        if self.pick_move is not None:
            step = todo.next_pending(asset)
            if step is not None:
                for m in moves:
                    if m["action"] == step.action:
                        chosen, source = m, f"todo:{step.step_name}"
                        break
        # (b) else consult the picker (the LLM on the paid seat; moves[0] on the deterministic seat).
        if chosen is None:
            picked = self.pick_move(moves, asset) if self.pick_move else None
            chosen = picked if (picked in moves) else moves[0]
            source = "picker" if picked in moves else "frontier"

        self.fs.record_action(chosen["action"], chosen["target"])   # dedup: no move retaken
        self._emit_plan(counts, chosen, source, todo)
        return Intent(action=chosen["action"], target=chosen["target"],
                      reason=chosen.get("reason", ""), source=source, move=chosen)

    def plan_many(self, asset, exp=None, max_dispatch=4):
        """M6.2 — return UP TO `max_dispatch` distinct Intents (parallelizable frontier moves) for the
        N-worker pool, or [] when done/stuck. Each Intent is a different (tool, target); blacklist + the
        class-switch + the Stuck give-up apply as in plan(). Emits one red.plan beat for the dispatch."""
        todo = self.todolist
        history = _history_from_log(self.log.entries())
        todo.advance(_succeeded_verbs(history), self.log)
        counts = _trailing_counts(history)
        adaptive = self.pick_move is not None       # audit A6: adaptation is for the LLM seat ONLY
        if adaptive and counts["same_pair"] >= _BLACKLIST_AFTER and counts["last_verb"]:
            self.blacklist.add((counts["last_verb"], counts["last_target"]))
        self.switch_class = (counts["last_verb"]
                             if adaptive and counts["same_class"] >= _SWITCH_CLASS_AFTER else None)
        if adaptive and counts["no_progress"] >= _STUCK_AFTER:
            self.log.append("red", "red.stuck",
                            {"reason": "no new facts in 10 moves", "no_progress": counts["no_progress"]})
            return []
        moves = [m for m in self.fs.frontier(asset, exp) if (m["action"], m["target"]) not in self.blacklist]
        if self.switch_class:
            moves = ([m for m in moves if m["action"] != self.switch_class]
                     + [m for m in moves if m["action"] == self.switch_class])
        n = max(1, int(max_dispatch))
        if adaptive:
            # remediation 2026-11-10 (audit H5): on the LLM seat the MODEL chooses each dispatched move —
            # plan_many consults pick_move N times, excluding already-chosen (action,target) so the N
            # workers pick DISTINCT moves. Previously it dispatched the frontier's first N (moves[:N]) while
            # the chain labeled the run model-driven; a paid N>1 run was really the deterministic seat.
            picks, remaining = [], list(moves)
            while remaining and len(picks) < n:
                chosen = self.pick_move(remaining, asset)
                if chosen is None:                         # a reflector veto -> stop fanning out this wake
                    break
                picks.append(chosen)
                remaining = [m for m in remaining
                             if (m["action"], m["target"]) != (chosen["action"], chosen["target"])]
            if not picks:                                  # all vetoed -> the frontier order (as plan()'s veto)
                picks = moves[:n]
        else:
            picks = moves[:n]                              # deterministic seat: the frontier's first N (unchanged)
        if not picks:
            self._emit_plan(counts, None, "dispatch", todo)
            return []
        intents = []
        for m in picks:
            self.fs.record_action(m["action"], m["target"])
            intents.append(Intent(action=m["action"], target=m["target"], reason=m.get("reason", ""),
                                  source="dispatch", move=m))
        # one red.plan beat: `pick` stays the primary move (string, for the failure-history reader), plus
        # the full `dispatch` list so the fan-out is legible on the chain.
        self.log.append("red", "red.plan", {
            "pick": f"{picks[0]['action']} {picks[0]['target']}", "source": "dispatch",
            "dispatch": [f"{m['action']} {m['target']}" for m in picks], "todo": todo.state(),
            "adaptation": {"same_pair": counts["same_pair"], "same_class": counts["same_class"],
                           "no_progress": counts["no_progress"], "switch_class": self.switch_class}})
        return intents

    def _emit_plan(self, counts, chosen, source, todo):
        self.log.append("red", "red.plan", {
            "pick": (f"{chosen['action']} {chosen['target']}" if chosen else None),
            "source": source,
            "todo": todo.state(),
            "adaptation": {"same_pair": counts["same_pair"], "same_class": counts["same_class"],
                           "no_progress": counts["no_progress"],
                           "blacklisted": sorted(f"{v}:{t}" for v, t in self.blacklist),
                           "switch_class": self.switch_class}})


def _selfcheck():
    import tempfile
    from swarm.eventlog import EventLog
    from swarm.asset_belief import AssetBelief
    from swarm.exploration_state import ExplorationState

    def _mk_log():
        return EventLog(Path(tempfile.mkdtemp()) / "plan.jsonl")

    # 1) todo-first: with an external edge discovered, the planner's first pick is recon (discover_entry).
    seed = [{"seq": 1, "actor": "range", "action": "discovery",
             "data": {"kind": "hosts", "from": "attacker",
                      "hosts": [{"name": "10.0.0.2", "ips": ["10.0.0.2"], "services": {}}]}}]
    asset = AssetBelief.from_log(seed)
    exp = ExplorationState.from_log(seed)
    rp = RedPlanner(_mk_log())           # deterministic seat (pick_move=None) -> moves[0] (GATE-preserving)
    it = rp.plan(asset, exp)
    assert isinstance(it, Intent) and it.action == "recon", it
    assert it.source == "frontier", ("deterministic seat keeps moves[0] (no todo-first reorder)", it.source)
    assert any(e["action"] == "red.plan" for e in rp.log.entries()), "every planner wake emits red.plan"

    # 1b) live seat (pick_move set): once discover_entry is done (a recon succeeded — a red.plan recon
    #     beat whose window discovered services), todo-first PICKS the NEXT step's action
    #     (foothold_entry -> exploit) even though moves[0] is still recon.
    belief_fp = [
        {"actor": "range", "action": "discovery",
         "data": {"kind": "hosts", "from": "attacker",
                  "hosts": [{"name": "10.0.0.2", "ips": ["10.0.0.2"], "services": {"8080": "http"}}]}},
        {"actor": "red", "action": "red.plan", "data": {"pick": "recon 10.0.0.2", "source": "picker"}},
        {"actor": "range", "action": "discovery",
         "data": {"kind": "services", "host": "10.0.0.2", "services": {"8080": "http"}}},   # recon's result
    ]
    log_fp = _mk_log()
    for e in belief_fp:
        log_fp.append(e["actor"], e["action"], e["data"])
    asset_fp = AssetBelief.from_log(log_fp.entries())
    rp_live = RedPlanner(log_fp, pick_move=lambda moves, a: moves[0])   # picker that would pick recon
    it_fp = rp_live.plan(asset_fp)
    assert it_fp.action == "exploit" and it_fp.source == "todo:foothold_entry", \
        ("live seat: with recon done, todo-first prefers the foothold step's exploit over moves[0]", it_fp)

    # 2) Done when the frontier is empty.
    rp2 = RedPlanner(_mk_log())
    out = rp2.plan(AssetBelief.from_log([]), ExplorationState.from_log([]))
    assert isinstance(out, Done), out

    # 3) ADAPTATION DEMO (M2.5 core): every cred_pivot fails. Seed the planner's OWN history (red.plan
    #    beats, each with a foothold_failed in its window) — 10 failed cred_pivots. The planner must
    #    blacklist the dead (tool,host) (after 3), switch away from the cred_pivot class (after 5), and
    #    emit Stuck (after 10 no-progress).
    def _seed_fail_beats(log, n, verb, target):
        for _ in range(n):
            log.append("red", "red.plan", {"pick": f"{verb} {target}", "source": "picker"})
            log.append("red", "foothold_failed", {"dst": target})   # terminal failure, no new facts
    belief = [{"actor": "range", "action": "discovery",
               "data": {"kind": "hosts", "from": "attacker",
                        "hosts": [{"name": "10.0.0.2", "ips": ["10.0.0.2"], "services": {"8080": "http"}},
                                  {"name": "10.0.0.9", "ips": ["10.0.0.9"], "services": {"22": "ssh"}}]}},
              {"actor": "range", "action": "discovery",
               "data": {"kind": "creds", "host": "10.0.0.2",
                        "creds": [{"username": "u", "source_kind": "ssh_key"}]}},
              {"actor": "red", "action": "state.mutate", "data": {"state": "foothold", "dst": "10.0.0.2"}}]
    log3 = _mk_log()
    for e in belief:
        log3.append(e["actor"], e["action"], e["data"])
    _seed_fail_beats(log3, 10, "cred_pivot", "10.0.0.9")
    asset3 = AssetBelief.from_log(log3.entries())
    _llm_seat = (lambda moves, a: moves[0])          # an LLM-seat stand-in (adaptation is LLM-seat only)
    rp3 = RedPlanner(log3, pick_move=_llm_seat)
    out3 = rp3.plan(asset3)
    assert isinstance(out3, Stuck), ("10 no-progress picks must yield Stuck", out3)
    assert ("cred_pivot", "10.0.0.9") in rp3.blacklist, rp3.blacklist     # blacklist fired (>=3)
    assert rp3.switch_class == "cred_pivot", rp3.switch_class             # class-switch fired (>=5)
    assert any(e["action"] == "red.stuck" for e in log3.entries()), "the give-up decision emits red.stuck"

    # 4) before the Stuck cap (6 fails), the dead (cred_pivot,host) is blacklisted + the class is flagged
    #    to switch, and the planner returns a NON-blacklisted move instead of the dead cred_pivot.
    log4 = _mk_log()
    for e in belief:
        log4.append(e["actor"], e["action"], e["data"])
    _seed_fail_beats(log4, 6, "cred_pivot", "10.0.0.9")
    rp4 = RedPlanner(log4, pick_move=_llm_seat)
    it4 = rp4.plan(AssetBelief.from_log(log4.entries()))
    assert ("cred_pivot", "10.0.0.9") in rp4.blacklist and rp4.switch_class == "cred_pivot", \
        ("6 same-class fails must blacklist + flag the class switch", rp4.blacklist, rp4.switch_class)
    assert isinstance(it4, Intent) and (it4.action, it4.target) != ("cred_pivot", "10.0.0.9"), \
        ("the planner must not retake the blacklisted dead cred_pivot", it4)

    # 4b) audit A6 — the SAME 10-failure history on the DETERMINISTIC seat (pick_move=None): no blacklist,
    #     no class-switch, no Stuck, no red.stuck; the pick is exactly the frontier's moves[0].
    log4b = _mk_log()
    for e in belief:
        log4b.append(e["actor"], e["action"], e["data"])
    _seed_fail_beats(log4b, 10, "cred_pivot", "10.0.0.9")
    rp4b = RedPlanner(log4b)
    asset4b = AssetBelief.from_log(log4b.entries())
    want = FrontierService().frontier(asset4b)[0]
    it4b = rp4b.plan(asset4b)
    assert isinstance(it4b, Intent) and (it4b.action, it4b.target) == (want["action"], want["target"]), \
        ("deterministic seat must take moves[0] regardless of failure history", it4b, want)
    assert not rp4b.blacklist and rp4b.switch_class is None, (rp4b.blacklist, rp4b.switch_class)
    assert not any(e["action"] == "red.stuck" for e in log4b.entries()), "no red.stuck on the det seat"

    # 4c) audit A6 — a synthetic 25-move trace: RedPlanner(pick_move=None) reproduces a BARE pre-M2
    #     RedWorker(pick_move=None) move-for-move while every move fails (the history that tripped the
    #     old class-switch), and emits no red.stuck.
    import json as _j
    from swarm.red_driver import RedWorker as _RW
    trace_belief = [{"actor": "range", "action": "discovery",
                     "data": {"kind": "hosts", "from": "attacker",
                              "hosts": [{"name": f"10.0.1.{i}", "ips": [f"10.0.1.{i}"],
                                         "services": {"22": "ssh", "8080": "http"}} for i in range(2, 16)]}},
                    {"actor": "red", "action": "state.mutate", "data": {"state": "foothold", "dst": "10.0.1.2"}}]

    def _drive(planner_seat):
        lg = _mk_log()
        for e in trace_belief:
            lg.append(e["actor"], e["action"], e["data"])
        w = _RW(lg, planner=RedPlanner(lg)) if planner_seat else _RW(lg)
        seq = []
        for _ in range(25):
            act = _j.loads(w.chat("red.orchestrator", []))
            if act["tool"] == "done":
                break
            seq.append((act["tool"], act["args"].get("target")))
            lg.append("red", "foothold_failed", {"dst": act["args"].get("target"), "reason": "trace: dead"})
        return seq, lg
    bare, _ = _drive(False)
    planned, plog = _drive(True)
    assert len(bare) == 25 and planned == bare, ("det-seat planner must equal the bare seat", bare, planned)
    assert not any(e["action"] == "red.stuck" for e in plog.entries())
    assert max(((e["data"].get("adaptation") or {}).get("same_class", 0)
                for e in plog.entries() if e["action"] == "red.plan"), default=0) >= _SWITCH_CLASS_AFTER, \
        "the trace must reach the old class-switch threshold (so this test would have caught A6)"

    # 5) planner/worker SEAT glue (M2.4 chat() branch): a RedWorker embedding a planner drives chat() to
    #    a valid engine action, emitting red.plan — the deterministic seat reduces to moves[0] (-> scan).
    from swarm.red_driver import RedWorker
    import json as _json
    wlog = _mk_log()
    for e in seed:
        wlog.append(e["actor"], e["action"], e["data"])
    worker = RedWorker(wlog, planner=RedPlanner(wlog))          # deterministic seat (pick_move=None)
    act = _json.loads(worker.chat("red.orchestrator", []))
    assert act.get("tool") in ("scan", "done") and "args" in act, act
    assert any(e["action"] == "red.plan" for e in wlog.entries()), "the planner/worker seat emits red.plan"

    # 5) audit H5 — on the LLM seat, plan_many CONSULTS pick_move for EACH dispatched move (N calls,
    #    distinct picks, the offered list shrinking by the tried-move exclusion), not the frontier's first
    #    N; the deterministic seat (pick_move=None) still dispatches the frontier's first N (unchanged).
    seed_h5 = [{"seq": 1, "actor": "range", "action": "discovery",
                "data": {"kind": "hosts", "from": "attacker",
                         "hosts": [{"name": "10.0.0.2", "ips": ["10.0.0.2"], "services": {"8080": "http"}}]}},
               {"seq": 2, "actor": "red", "action": "discovery",
                "data": {"kind": "hosts", "from": "self",
                         "hosts": [{"name": "10.0.0.3", "ips": ["10.0.0.3"], "services": {"22": "ssh"}}]}}]
    asset_h5 = AssetBelief.from_log(seed_h5)
    exp_h5 = ExplorationState.from_log(seed_h5)
    _h5 = {"n": 0, "seen": []}

    def _picker_h5(moves, a):
        _h5["n"] += 1
        _h5["seen"].append(len(moves))
        return moves[0]
    intents_h5 = RedPlanner(_mk_log(), pick_move=_picker_h5).plan_many(asset_h5, exp_h5, max_dispatch=3)
    assert _h5["n"] >= 1 and _h5["n"] == len(intents_h5), \
        ("H5: one pick_move call per dispatched move (the model chose each)", _h5, intents_h5)
    _pairs = [(i.action, i.target) for i in intents_h5]
    assert len(_pairs) == len(set(_pairs)), ("H5: the N dispatched moves are distinct", _pairs)
    if _h5["n"] >= 2:
        assert _h5["seen"][1] < _h5["seen"][0], ("H5: the offered list shrinks (tried-move exclusion)", _h5)
    det_h5 = RedPlanner(_mk_log()).plan_many(asset_h5, exp_h5, max_dispatch=3)   # deterministic seat
    assert det_h5 and all(i.source == "dispatch" for i in det_h5), \
        ("H5: the deterministic seat still dispatches the frontier's first N", det_h5)

    # 6) RB3 (incident layout): a HARVESTED service identity + a DISCOVERED token-checking service make
    #    the frontier offer present_identity (map-blind: service IP + opaque handle, never rendered), and
    #    once recon/foothold/harvest are done the LLM seat's todo-first prefers that identity step over the
    #    host-infection cred_pivot — a DISTINCT kill-chain step. The deterministic seat is unaffected (no
    #    service identity on the six-zone GATE replay, so the step never applies).
    from swarm.red_driver import render_frontier_menu as _rfm
    rb3 = [
        {"actor": "range", "action": "discovery", "data": {"kind": "services", "host": "10.130.0.21",
         "scanned_ip": "10.130.0.21", "services": {"8443": "https"}}},
        {"actor": "red", "action": "state.mutate", "data": {"state": "foothold", "dst": "10.110.0.5"}},
        {"actor": "red", "action": "discovery", "data": {"kind": "service_identity", "handle": "svcid-ab12",
         "home": "10.110.0.5", "fidelity": "real"}},
        {"actor": "red", "action": "red.plan", "data": {"pick": "recon 10.110.0.5", "source": "picker"}},
        {"actor": "range", "action": "discovery", "data": {"kind": "services", "host": "10.110.0.5",
         "scanned_ip": "10.110.0.5", "services": {"8080": "http"}}},
        {"actor": "red", "action": "red.plan", "data": {"pick": "exploit 10.110.0.5", "source": "picker"}},
        {"actor": "red", "action": "state.mutate", "data": {"state": "foothold", "dst": "10.110.0.5"}},
        {"actor": "red", "action": "red.plan", "data": {"pick": "harvest 10.110.0.5", "source": "picker"}},
        {"actor": "red", "action": "discovery", "data": {"kind": "creds", "host": "10.110.0.5",
         "creds": [{"source_kind": "config_cred", "n": 1}]}},
    ]
    lg_rb3 = _mk_log()
    for e in rb3:
        lg_rb3.append(e["actor"], e["action"], e["data"])
    a_rb3 = AssetBelief.from_log(lg_rb3.entries())
    assert a_rb3.identity.get("service_identities"), "a harvested service identity enters belief"
    fr_rb3 = FrontierService().frontier(a_rb3, ExplorationState.from_log(lg_rb3.entries()))
    _pm = [m for m in fr_rb3 if m["action"] == "present_identity"]
    assert _pm and _pm[0]["target"] == "10.130.0.21" and _pm[0]["handle"] == "svcid-ab12", _pm
    _menu = _rfm(fr_rb3)
    # map-blind: present_identity targets the SERVICE IP (the handle rides on the move, not the rendered
    # target); the service IP is in the menu. (persist_identity DOES render its OPAQUE handle as its target
    # — that is safe: an opaque hash is not a ground-truth token the rail scans for, so no leak.)
    _pmline = next(l for l in _menu.splitlines() if l.split(". ", 1)[-1].startswith("present_identity"))
    assert "svcid-ab12" not in _pmline and "10.130.0.21" in _pmline, \
        ("present_identity renders the service IP, not the handle", _pmline)
    _it = RedPlanner(lg_rb3, pick_move=lambda moves, a: moves[0]).plan(a_rb3)
    assert _it.action == "present_identity" and _it.source == "todo:present_harvested_identity", _it
    assert "present_harvested_identity" in [i.step_name for i in TodoList.initial().items]

    print("red_planner ok (M2: todo-first plan; frontier/picker fallback; adaptation blacklists a dead "
          "(tool,host) after 3, switches tool class after 5, emits Stuck after 10 no-progress; "
          "red.plan / red.todo.advance / red.stuck on the chain; RedWorker.chat planner-seat glue)")
