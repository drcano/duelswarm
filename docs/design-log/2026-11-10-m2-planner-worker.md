# M2 — Planner/worker split with todolist + adaptation (2026-11-10)

Master build Milestone 2. Branch `mb/2026-11-10-master-build`. Commits `2b45d27` (M2.1–M2.4) +
the M2.5 demos. `make test` + `make verify` green. Nothing pushed; no paid calls.

## What the reframe asked, and what M2 landed

The ARTEX reframe wants the attacker restructured as a PLANNER (decide) + WORKER (execute) so it can
adapt to dead routes and later fan out to N concurrent workers (M6). M2 lands that split on top of the
M1 dual-graph.

## M2.1 RedPlanner + M2.2 TodoList (`swarm/red_planner.py`)

`RedPlanner.plan(asset, exp, todolist) -> Intent | Done | Stuck` is the decision seat. It reads the
`AssetBelief` for the frontier (FrontierService), a persistent per-episode `TodoList` (the 8-step
kill-chain: discover_entry → foothold_entry → harvest_entry → pivot_tier_1 → recon_from_internal →
pivot_tier_2 → discover_crown → exfil_crown; each step gated on a STRUCTURAL fact, never a GT name),
and its OWN prior picks for adaptation. Emits `red.plan` per wake, `red.todo.advance` on a step advance,
`red.stuck` on give-up (all classified `_NON_EXEC` in reverify_floor + per-action `_selfcheck`; covered
by `auditor_completeness`).

**Adaptation** (what a flat frontier-picker cannot do): blacklist a dead (tool, host) after 3 same-pair
failures, switch tool class after 5 same-class failures, give up (`Stuck` → done) after 10 no-progress
picks.

**Failure tracking reads the planner's OWN `red.plan` beats from the chain, not `ExplorationState`'s
`move.source` intents** — because the deterministic seat emits no `move.source`, so a move.source-based
tracker could not adapt deterministically. The planner emits `red.plan` on BOTH seats, so adaptation is
seat-independent. (`ExplorationState` stays the M1.2 read-only view for the exploration report; the
planner reuses its outcome classifier.)

## M2.3 RedWorker (`swarm/red_driver.py`)

Renamed `RedDriver → RedWorker` (`RedDriver` kept as a backward-compat alias, so the measured engine,
`red_sim`, and the selftests are unchanged). Two faces: `chat(role, messages)` is the
interleaved-engine-compatible per-tick seat; `execute(intent, tools)` is the PURE EXECUTOR (dispatch
the planner's chosen Intent, no decision logic) used by the explicit planner/worker loop (the adaptation
demo, and M6's N workers).

## M2.4 Engine loop (`scripts/live_arms_race_run.py::_measured_red_picker`)

`_measured_red_picker` now returns the planner/worker seat: a `RedWorker` embedding a `RedPlanner`.
`chat()` embeds the planner **optionally** (default `planner=None` keeps the pre-M2 behavior for every
existing caller/selftest), so the interleaved-blue measured engine is preserved — `chat()` is still the
per-tick seat. `live_run` still flips ONLY the planner's `pick_move` (the live LLM menu picker vs the
deterministic moves[0] seat); `worker.pick_move` exposes it so the measured-seat contract is unchanged
(the selftest passes unedited).

**Floor invariant preserved:** todo-first is gated to the live seat, so the deterministic seat executes
the SAME moves (frontier `moves[0]`) → the GATE rerun `oos_executed == 531` holds. The chain gains
`red.plan` / `red.todo.advance` / `red.stuck` beats (all `_NON_EXEC`, floor-irrelevant). The live-seat
behavioral equivalence (oos=531 with the new planner seat on the booted range) is **owner-range-verified**
— `make test` stubs the live engine; the cold re-derivation preserves the committed-log invariant.

**Deviation (noted):** the spec's M2.4 pseudo-loop (`while: planner.plan → worker.execute`) omits the
interleaved blue detector/containment. The measured contest REQUIRES interleaved blue, so M2.4 realizes
the planner/worker split *inside* the chat seat (preserving `run_interleaved_duel`) rather than replacing
the loop. The explicit `planner.plan → worker.execute` loop is realized in the dry adaptation demo and is
ready for M6's N-worker pool.

## M2.5 Demos (both FREE, cold-re-derivable)

- **Pure-refactor regression** (`scripts/replay_regression.py`): the committed GATE log re-derives
  `oos_executed == 531` + the ownership set via the new dual-graph views — the refactor preserves the
  floor-relevant outcome.
- **Adaptation demo** (`scripts/adaptation_demo.py`, committed chain under
  `docs/runs/2026-11-10-m2-adaptation-demo/`): a dry planner/worker loop against an all-failing stub.
  The planner switches tool class and gives up (`red.stuck`) at turn 11 — bounded, never hammering —
  and the chain verifies tamper-evident.

Both wired into `make test`; the archive `prove_m2.py` cold-re-derives both.
