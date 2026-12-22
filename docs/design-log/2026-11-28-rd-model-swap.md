# Phase RD — the attacker's model: DeepSeek V4.1 Flash on Nebius

Date: 2026-11-28. Branch `build/2026-11-28-attacker-on-new-range`. A model + pre-registration change
only — no architecture change, no spend.

## What changed, and why it is V4.1 Flash (not V3 0324)

The attacker spec's RD named DeepSeek V3 0324. The **run plan**
(`docs/design-log/2026-11-28-run-plan-first-results.md`, Dante's 28 Nov decision) supersedes it:
**DeepSeek V4.1 Flash, both sides**, on Nebius Token Factory. Reason given there: the FBI's 13 Nov
notice says DeepSeek Flash-family models dominate on attacker-controlled ARTEX instances, and vendor
reports name V4.1 Flash as the main model in the South Korean bank intrusions. This is a model-FIDELITY
choice — the measured attacker should be the model the real actors run — not a claim our red is the DIVD
actor (the DIVD report names no attacker model). The pinned **provider is unchanged** (Nebius); the model
line in the log records the difference from earlier (Nemotron) runs.

`config/models.yaml`: all three tiers (ultra/super/nano) now point to one model,
`deepseek-ai/DeepSeek-V4.1-Flash`, via a YAML anchor; the tiers differ only in `max_tokens`. nano's
budget was raised 2048 → 4096 because V4.1 Flash reasons before answering (a 2048 budget risks an empty
return). `resolve_model(role)` therefore returns V4.1 Flash for every red and blue role.

## Owner must confirm before any spend (could not be checked from the build host)

1. The EXACT model id from `GET /v1/models` — third-party listings give `deepseek-ai/DeepSeek-V4.1-Flash`
   and a dated `-1017` snapshot; use the dated one if both exist and write the exact id into the log.
2. The PRICE from Nebius's own catalog (the config carries the third-party figure 0.30 in / 1.20 out per
   1M, which the spending guard reads) — correct it to the real rate.
3. That the model returns content within each tier's `max_tokens` (it reasons first).

If the model is not on Nebius, stop and report; do not switch provider without Dante's word. This is the
run plan's step-0 / T1 work.

## RD done-checks

| # | Check | Result |
|---|---|---|
| 1 | The red config names DeepSeek V4.1 Flash on Nebius | **done** — every red role resolves to `deepseek-ai/DeepSeek-V4.1-Flash` (ultra/super/nano), provider Nebius unchanged. |
| 2 | A dry client construction succeeds and the function-calling contract validates, no network spend | **done** — `make_router('nebius')` constructs with a dummy key, `model_for(role)` returns the model, the `chat` (OpenAI-compatible function-calling) contract is present; no `.chat()` call, no spend. |
| 3 | The pre-registration amendment is filed and the config file is pinned | **done** — `config/models.yaml` added to the prereg ARTIFACTS; amendment anchored (`preregister.py --rationale …`), `--verify` reports chain OK (152 events, seq 151) and all registered artifacts match the anchor. |

## Note on the pre-registration amendment's scope

The amendment also records that the attacker-on-the-incident-layout build (Phases RA–RC) landed on the
pinned engine files it touched (`reverify_floor.py`, `scripts/live_arms_race_run.py`, `swarm/red_driver.py`,
`swarm/red_tools.py`) — the prereg pin requires a dated amendment for any change to those, so the model
amendment is the deliberate re-anchor that covers both. This settles open point 3 of the prereg draft
(which model each side uses) for both sides.
