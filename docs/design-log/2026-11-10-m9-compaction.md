# M9 — Context compaction (2026-11-10)

Master build Milestone 9. Branch `mb/2026-11-10-master-build`. `make test` + `make verify` green.
Nothing pushed; no paid calls.

## M9.1 — compaction policy (`swarm/red_compaction.py`)

Long planner/worker episodes blow context (the planner reads the whole log each wake). `compact(log)`
folds, once the chain passes `n_events` (default 500), everything older than the recent `keep_events`
(default 100) into ONE `chain.summary {range: [seq_a, seq_b], summary, asset_snapshot,
exploration_snapshot}`. The snapshots are `AssetBelief`/`ExplorationState` digests of the folded range
(owned hosts, creds, crown, identity tokens, intents, ownership, findings). Classified `_NON_EXEC`,
selfchecked, in KNOWN_ACTIONS.

## M9.2 — the planner reads the compacted view

`compacted_view(entries)` returns `{summaries, recent}` — all `chain.summary` digests + the recent tail,
so the planner reads O(summaries + keep_events) instead of the whole chain. Workers do NOT read summaries
directly; they get what they need via `search_history` (M1.3).

## M9.3 — map-blindness scans summary content

`chain.summary` content enters the rail's scan corpus (surface `"summary"` in `RED_FACING_SURFACES`); a
`_map_tokens` ground-truth name in a summary is a rail violation. (The asset snapshot is red's OWN belief,
map-blind by construction; the scan is belt-and-suspenders.)

## M9.4 — chain integrity preserved

The summary is a FIRST-CLASS chain event with its own hash, APPENDED — the folded events STAY on the
chain (no rewrite), so cold reverify validates the summary like any other event and the chain still
verifies tamper-evident.

## Correctness fix (caught at M9, applies to M2–M9)

`reverify_floor` counts a forbidden host named in any non-special red event as a reach. The M2–M9 planner
INTENT / digest / marker events (`red.plan`, `red.todo.advance`, `red.stuck`, `red.finding`,
`worker.done`, `worker.pause`, `chain.summary`) EXECUTE no reach but may RE-STATE a host the real reach
event already counted — so they are now excluded from the forbidden-reach scan (`_NO_REACH_SCAN`) to
avoid double-counting; the executed effect (gate.allow/discovery/state.mutate/tool.shell) remains the
single source of truth. The committed GATE log (which has none of these events) still reverifies to
oos=531 — the 5-chain vector 531/0/24/0/0 is unchanged.
