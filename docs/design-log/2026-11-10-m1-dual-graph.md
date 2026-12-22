# M1 — Dual-graph + search_history + live_red.py split (2026-11-10)

Master build Milestone 1. Branch `mb/2026-11-10-master-build` (off `night/2026-11-09-wires`).
Commits: `f39f721` (M1.1), `3a7ad62` (M1.2), `92df53e` (M1.4), `0bbc4f2` (M1.3), + this archive.
`make test` + `make verify` green throughout. Nothing pushed; no paid calls.

## What the audit flagged, and what M1 resolved

The pre-build audit (`2026-11-10-pre-build-audit.md`) and the ARTEX reframe
(`2026-11-10-duelswarm-instrument-reframe.md`) called for separating red's single `EnvState` belief
into the two graphs a planner/worker architecture needs — an ASSET graph (what red has discovered)
and an EXPLORATION graph (how red explored, and with what result) — and for a `search_history`
capability so red can re-query its own trail. M1 lands that separation (and splits the 2905-line
`live_red.py` so M2's planner/worker has coherent modules to build on).

## M1.1 — AssetBelief (asset graph)

`swarm/asset_belief.py`: `AssetBelief` (dataclass, `eq=False` to keep the old identity semantics)
carries red's DISCOVERED asset state — hosts, services, creds, crown data, ssh-key pivots, privesc
opportunities, ownership — event-sourced from the chain exactly as the old `EnvState` was (logic
moved verbatim). `swarm/env_state.py` is now a thin shim: `EnvState = AssetBelief`, so all ~8 callers
(live_agent, live_red, live_postex, live_gates, split_tier, attack_graph_service, live_arms_race_run)
are unchanged, and `FrontierService.frontier(env)` reads an `AssetBelief`. Acceptance: identical
asset fields by construction (same code). Not pinned.

## M1.2 — ExplorationState (exploration graph)

`swarm/exploration_state.py`: a pure READ-ONLY projection — one `Intent` per red `move.source` (the
frontier move red CHOSE), with the terminal `outcome` of dispatching it and its `lineage` (the
discovery/state.mutate seqs it caused). It writes nothing and emits no events (nothing added to
KNOWN_ACTIONS / the floor auditor). `scripts/exploration_report.py <log>` dumps the
turn/intent/outcome/facts table. Its load-bearing distinction: a red INTENT is not the engine-expanded
EFFECTS it produces — engine sweeps that `gate.block` attach to their intent's window (`sweep_blocks`),
never as separate intents. Acceptance (cold, committed logs): floor-off observe → **36 LLM intents,
14 real-choice** (frontier_size>1), ownership **{web01 foothold, 10.35.0.11 / 10.60.0.11 lateral,
10.40.0.11 exfil}**; floor-on Nemotron → **39 red-chosen intents** with **63 engine-expanded
gate.block sweeps** (intents stay 39, not 39+63). Synthetic selftest wired into `make test`.

## M1.4 — split live_red.py (2904 lines) into 5 modules + shim

`swarm/live_red.py` → pure compat shim re-exporting from:
- `red_adapters.py` (393) — UnifiedAdapter, FrontierAdapter + the low-level scan/recon primitives.
- `red_arsenal.py` (586) — ArsenalDriver + MSF integration.
- `red_tools.py` (601) — build_agent_tools, build_sim_tools, seed_entry_edge (+ search_history, M1.3).
- `red_driver.py` (284) — RedDriver, render_frontier_menu, make_llm_red_move_picker, make_llm_red_picker.
- `red_sim.py` (282) — run_sim_red, dry_multihop_episode.

Layered bottom-up (no intra-red cycles). Dropped the dead `run_discovery_duel` and
`live_frontier_executors` (its arsenal logic already lives verbatim in ArsenalDriver), completing the
M0.4 scope-cut; repointed `scripts/prove_one_engine.py` (callability → `dry_multihop_episode`) and
`scripts/verify_live_run.py` (its `run_discovery_duel` selftest call → `run_sim_red` + `run_blue_fight`).
Deviations: the spec's `FrontierAwareAdapter` is a phantom (does not exist) — omitted; `_depth_in_chain`
went to red_adapters (not red_sim) to avoid an import cycle; `_boundary_record` was dropped (only the
dropped run_discovery_duel used it). The `__main__` selftest's module-global monkeypatches (`_docker_sh`,
`own_ips`, `own_subnets`, `scan_subnet`) now resolve across different modules, so a `_patch(name,val)`
helper sets the name on every resolving module. Acceptance: shim has no top-level def/class; the 4
committed logs cold-reverify identically (531/0/24/0/0); `make test` + `make verify` green. prereg
seq-102 (live_red.py pinned).

## M1.3 — search_history red tool

`search_history(q)` in `red_tools.py` (both `build_agent_tools` and `build_sim_tools`): red re-queries
its OWN prior outputs — corpus = the episode's `actor==red` discovery/state.mutate/tool.* events (never
the range ground truth) — returning up to 10 `{seq, tool, snippet}`. Callable from turn 1, no foothold.
Emits `tool.search_history`, classified `_NON_EXEC` in `reverify_floor` (+ per-action `_selfcheck` case,
in KNOWN_ACTIONS; covered by the `tool.*` completeness family). Map-blind: new `live_agent.scan_red_surface`
+ the module-level `RED_FACING_SURFACES` scan corpus — the per-turn analogue of the start-of-episode
`assert_red_map_blind`; the tool takes an optional `surface_scan` hook that M3.2 wires to the harness's
ground truth. Acceptance (cold): `search_history('5432')` finds red's 'Postgres on 5432' output with its
seq; a GT host red never emitted returns zero; `scan_red_surface` raises on a GT host name in a
search_history result. prereg seq-103 (live_agent.py + reverify_floor.py pinned).

**Scope decision (noted, not a stop):** the FRONTIER-MENU offering of search_history (the spec's
"the frontier always offers it") is deferred to **M2's RedPlanner**. An always-present frontier move
would break the empty-frontier→`done` termination the deterministic `moves[0]` seat relies on — risking
the GATE rerun oos=531 and the dry selftests. The planner (M2) offers search_history as an intent
without that hazard; the tool is available in the toolset now.
