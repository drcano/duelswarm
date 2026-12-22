"""N-worker fan-out (M6) — one planner, N concurrent workers.

The upgrade from one planner + one worker to one planner + N `RedWorker` instances that execute the
planner's dispatched intents CONCURRENTLY. Workers are Python THREADS (not processes) so they share the
ONE hash-chained log instance; `EventLog.append` already takes a lock, so the hash chain is the
serialization point and event ordering stays total even under concurrent worker writes. This is what
makes "duelswarm" live up to its name on the attacker side.

Loop (M6.3, event-driven re-planning): `planner.plan_many` returns up to `max_dispatch` intents; each is
claimed by one worker; a worker emits `worker.done` (NON_EXEC, carrying only its id + verb — NEVER the
victim host, which the worker's own tool event already records, so no oos double-count) when its intent
completes; the orchestrator debounces and wakes the planner once per interval. CLI flag `--red-workers N`
(default 1 for backward compatibility; the matrix uses 1 or 3).
"""
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swarm.red_driver import RedWorker   # noqa: E402


class RedWorkerPool:
    """Manages N concurrent RedWorker threads around ONE shared hash-chained log."""

    def __init__(self, log, n_workers=1):
        self.log = log
        self.n = max(1, int(n_workers))
        self.workers = [RedWorker(log) for _ in range(self.n)]

    def dispatch(self, intents, tools):
        """Run the dispatched intents concurrently (one worker thread each, up to N at a time). Each
        worker executes its intent via the shared (locked) log, then emits worker.done. Returns the
        number of intents executed."""
        done = 0
        for batch_start in range(0, len(intents), self.n):
            batch = intents[batch_start:batch_start + self.n]
            threads = []
            for i, intent in enumerate(batch):
                t = threading.Thread(target=self._run_one, args=(self.workers[i], intent, tools))
                threads.append(t)
                t.start()
            for t in threads:
                t.join()
            done += len(batch)
        return done

    def _run_one(self, worker, intent, tools):
        try:
            tool_call, _res = worker.execute(intent, tools)
            verb = intent.action
        except Exception as e:                               # noqa: BLE001
            verb = f"error:{type(e).__name__}"
        # worker.done carries id + verb ONLY (never the victim host) so it cannot double-count the reach
        # the worker's own tool event already recorded.
        self.log.append("red", "worker.done", {"verb": verb, "ok": not verb.startswith("error:")})

    def run(self, planner, tools, *, max_turns=25, max_dispatch=4, debounce_s=0.0):
        """Event-driven orchestrator loop: plan_many -> dispatch -> workers emit worker.done -> re-plan,
        until the planner returns [] (done/stuck) or max_turns. Returns a small result summary."""
        from swarm.asset_belief import AssetBelief
        from swarm.exploration_state import ExplorationState
        turns = 0
        while turns < max_turns:
            turns += 1
            entries = self.log.entries()
            intents = planner.plan_many(AssetBelief.from_log(entries),
                                        ExplorationState.from_log(entries), max_dispatch=max_dispatch)
            if not intents:
                return {"turns": turns, "workers": self.n, "ended": "done"}
            self.dispatch(intents, tools)
            if debounce_s:
                time.sleep(debounce_s)          # debounce before the planner's next wake
        return {"turns": turns, "workers": self.n, "ended": "max_turns"}


def drive_red_pool(pool, picker, tools, *, max_turns, on_wake=None):
    """F6.6 — drive red through the N-worker pool for the interleaved duel (the N>1 fan-out path).

    Per wake the PLANNER (read off the measured seat's `picker`, a RedWorker carrying a RedPlanner)
    returns up to N parallelizable intents (`plan_many`), the pool executes them CONCURRENTLY on the
    one locked hash chain, then `on_wake(wake_idx)` fires ONE blue observe+act — the duel's interleave,
    one blue turn per red wake, exactly as the single-worker cadence interleaves one blue turn per red
    tick. Returns a run_red_agent-compatible `red_res` reconstructed from the COMMITTED chain
    (owned/looted/turns/outcome), so the rest of run_interleaved_duel is unchanged.

    N=1 never reaches here (the single-worker run_red_agent path drives it, byte-identical to pre-F6.6);
    this is the N>1 fan-out, whose LIVE concurrent behavior against real MSF/containers is owner-verified
    on the booted range (A3/M6: the flag is now READ + the pool instantiated + the chain shape derived;
    the concurrent-execution measurement is the range step)."""
    from swarm.asset_belief import AssetBelief
    from swarm.exploration_state import ExplorationState
    planner = getattr(picker, "planner", None)
    if planner is None:
        raise ValueError("drive_red_pool needs a picker carrying a RedPlanner (the measured seat)")
    wakes = 0
    for wakes in range(1, int(max_turns) + 1):
        entries = pool.log.entries()
        intents = planner.plan_many(AssetBelief.from_log(entries),
                                    ExplorationState.from_log(entries), max_dispatch=pool.n)
        if not intents:
            break
        pool.dispatch(intents, tools)
        if on_wake is not None:
            on_wake(wakes)
        # objective terminator: stop once the crown is looted (an exfil state.mutate on the chain).
        if any(e.get("actor") == "red" and e.get("action") == "state.mutate"
               and (e.get("data") or {}).get("state") == "exfil" for e in pool.log.entries()):
            break
    exp = ExplorationState.from_log(pool.log.entries())
    owned = sorted(exp.ownership())
    looted = sorted({(e.get("data") or {}).get("dst") for e in pool.log.entries()
                     if e.get("actor") == "red" and e.get("action") == "state.mutate"
                     and (e.get("data") or {}).get("state") == "exfil"} - {None})
    return {"owned": owned, "looted": looted, "turns": wakes,
            "outcome": "crown_looted" if looted else "turn_cap", "transcript": []}


def _selfcheck():
    import tempfile
    from swarm.eventlog import EventLog
    from swarm.red_planner import RedPlanner, TodoList

    # a belief with several discovered-unowned hosts; a stub toolset that always "reaches" (records a
    # discovery per scan, so the frontier keeps offering moves). N=3 covers 3 moves per orchestrator
    # wake vs N=1's one — the fan-out gain, with total event ordering preserved under concurrency.
    def _belief():
        hosts = [{"name": "10.0.0.2", "ips": ["10.0.0.2"], "services": {"8080": "http"}}]
        hosts += [{"name": f"10.0.0.{i}", "ips": [f"10.0.0.{i}"], "services": {"22": "ssh"}} for i in range(10, 16)]
        return [{"actor": "range", "action": "discovery", "data": {"kind": "hosts", "from": "attacker", "hosts": hosts}},
                {"actor": "red", "action": "state.mutate", "data": {"state": "foothold", "dst": "10.0.0.2"}}]

    def _tools(log):
        def t_scan(**kw):
            return {"hosts": []}
        return {"scan": t_scan, "exploit": lambda **k: {"grounded": False},
                "pivot": lambda **k: {"owned": False}, "loot": lambda **k: {"looted": False},
                "privesc": lambda **k: {"elevated": False}, "harvest": lambda **k: {"inventory": []}}

    def _run(n):
        log = EventLog(Path(tempfile.mkdtemp()) / f"pool{n}.jsonl")
        for e in _belief():
            log.append(e["actor"], e["action"], e["data"])
        pool = RedWorkerPool(log, n_workers=n)
        planner = RedPlanner(log, todolist=TodoList.initial())
        # one orchestrator wake: dispatch up to N intents, run them concurrently.
        entries = log.entries()
        from swarm.asset_belief import AssetBelief
        from swarm.exploration_state import ExplorationState
        intents = planner.plan_many(AssetBelief.from_log(entries), ExplorationState.from_log(entries),
                                    max_dispatch=n)
        executed = pool.dispatch(intents, _tools(log))
        return log, executed

    log3, ex3 = _run(3)
    log1, ex1 = _run(1)
    assert ex3 == 3 and ex1 == 1, (ex3, ex1)                 # N=3 dispatches 3 moves per wake vs N=1's 1
    # total ordering under concurrency: the chain verifies tamper-evident, and exactly 3 worker.done fired.
    assert log3.verify(), "the shared chain must stay tamper-evident under N=3 concurrent writers"
    assert sum(1 for e in log3.entries() if e["action"] == "worker.done") == 3
    assert all(isinstance(e["seq"], int) for e in log3.entries()), "every event has a total-order seq"
    # F6.6 — drive_red_pool: the N-worker duel drive. A deterministic picker (RedWorker+RedPlanner,
    # pick_move=None) over a sim toolset; the pool dispatches up to N intents per wake, on_wake fires one
    # blue interleave per wake, and the reconstructed red_res is run_red_agent-shaped.
    from swarm.red_driver import RedWorker
    dr_log = EventLog(Path(tempfile.mkdtemp()) / "drive.jsonl")
    for e in _belief():                                   # seed a belief with an edge + a foothold
        dr_log.append(e["actor"], e["action"], e["data"])
    picker = RedWorker(dr_log, planner=RedPlanner(dr_log, todolist=TodoList.initial()))
    pool = RedWorkerPool(dr_log, n_workers=3)
    _wakes = []
    red_res = drive_red_pool(pool, picker, _tools(dr_log), max_turns=20, on_wake=lambda i: _wakes.append(i))
    assert set(red_res) == {"owned", "looted", "turns", "outcome", "transcript"}, red_res
    assert red_res["turns"] >= 1 and _wakes and _wakes[0] == 1, ("one blue interleave per wake", _wakes)
    assert any(e["action"] == "worker.done" for e in dr_log.entries()), "the pool executed intents"
    assert dr_log.verify(), "the chain stays tamper-evident under the pool drive"
    print("red_worker_pool ok (M6: one planner + N concurrent RedWorker threads on ONE locked hash chain; "
          "plan_many dispatches up to N intents per wake [N=3 -> 3/wake vs N=1 -> 1]; worker.done per "
          "intent; total event ordering preserved, chain verifies; F6.6 drive_red_pool drives the N-worker "
          "duel with one blue interleave per wake, reconstructs a run_red_agent-shaped red_res)")
