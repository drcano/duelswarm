# M8 — Session resumption with deterministic IDs (2026-11-10)

Master build Milestone 8. Branch `mb/2026-11-10-master-build`. `make test` + `make verify` green.
Nothing pushed; no paid calls.

## M8.1 — deterministic worker session IDs

`worker_session_id(episode_id, intent_seq) = sha256(episode_id + intent_seq + salt)[:16]`. Each worker's
agentic session is keyed by this id, so a paused or crashed session is found again on resume WITHOUT any
stored handle — same inputs → same id, reproducible from the chain.

## M8.2 — pause and resume (`swarm/red_session.py`)

When the per-run budget trips mid-worker, `pause()` writes `worker.pause {session_id, transcript_hash,
resume_at}` (`_NON_EXEC`, classified + selfchecked). On resume with the same episode id,
`resume_state(log, episode_id, intent_seq)` reconstructs the resume point by scanning the chain for the
matching `worker.pause` (`paused_sessions` indexes them). Also the crash-recovery path — all state lives
on the hash chain, so resume re-derives cold (the instrument's single-source-of-truth discipline).

## M8.3 — settlement wrap-up turn

`settlement_tools(tools)` returns ONLY `report_finding` — the budget-tripped worker gets one wrap-up turn
with no new tool calls, so its findings are recorded even on a budget-trip (ARTEX's settlement pattern).
`settle_and_pause()` runs the settlement turn then writes `worker.pause`, returning the deterministic
session id. The live budget-trip wiring into the measured engine is owner-verified; the settlement +
pause/resume logic is testable with no Docker.
