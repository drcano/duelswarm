# Phase RC — the messy fingerprint, verified (not newly built)

Date: 2026-11-28. Branch `build/2026-11-28-attacker-on-new-range`. This phase is verification: the
DIVD forensic fingerprint (high scripted volume + retry-after-silent-failure, bursty timing) is
already produced by the existing planner/worker loop and the earned-channel harvest. No artifact-naming
theater, no fake noise was added. Only honest confirmation, shown at source.

## RC1 — retry-after-silent-failure is legible on the chain (confirmed; no defect)

The planner reads its own `red.plan` history and classifies each attempt's outcome from the window of
events after it (`red_planner._history_from_log` + `_trailing_counts`). A silent failure — an attempt
that produced no new facts — is recorded (e.g. `foothold_failed`, `lateral_failed`, and now the identity
tools' own visible refusals, below), and the next `red.plan` beat carries the climbing adaptation counts
(`same_pair`, `same_class`, `no_progress`). A reader follows attempt → silence → retry directly:

```
pick='recon_from 10.0.0.2'        same_pair=1 same_class=1 no_progress=3
pick='exploit 10.0.0.9'           same_pair=1 same_class=1 no_progress=4
pick='search_history last_turn'   same_pair=1 same_class=1 no_progress=5
pick='shell id'                   same_pair=1 same_class=1 no_progress=6
pick='persist_local 10.0.0.2'     same_pair=1 same_class=1 no_progress=7
```

The whole sequence re-derives from the hash chain (each attempt a `red.plan`, each silent failure its own
recorded event). **No swallowed-failure defect** (the audit's error-propagation finding, where a swallowed
error read as red giving up): the new identity tools all record a VISIBLE outcome on refusal —
`identity.present {outcome: refused}`, `identity.forge {outcome: refused}`,
`red.persist_identity {outcome: refused}` — so a refused identity move has a visible cause, never silence
mistaken for surrender. The service's 0.40 s refusal delay means a refused red visibly slows (real
telemetry, ~2.5 refusals/s per connection) — that is faithful, not hidden.

## RC2 — the scripted-execution volume is real (confirmed)

One earned-channel harvest runs **14 small scripted commands** (4 host-enumeration + 10 credential
searches, incl. the RB2 `oauth_env` and RB4 `db_conf` sweeps), each a real exec through the earned
channel, **12 landing on the log** as `discovery` events. The per-turn planner/picker loop adds many more
over an episode. This is honest volume (real enumeration and harvest commands), not inflated — exactly the
high-volume scripted-tooling signature the DIVD report describes (990 payloads, 3,259 output files), at
the instrument's scale. Each command is on the chain, so blue's velocity/volume reading has real
telemetry to key on.

## RC3 — honest limits (behavioral target, not an identity claim)

The DIVD report attributes the activity only **"likely"** to ARTEX and leaves attribution to law
enforcement; it does **not** name the model that drove the attacker (GLM-5.3 appears only as a tool the
*defenders* used); and it does **not** resolve autonomous-versus-human-directed, nor describe sub-agent
structure. The fingerprint is a **behavioral target for both sides** — what an agentic attacker looks
like — not a claim that our red is the same actor or runs the same model. Minor internal inconsistency in
the report (stated dwell ~26 h vs ~28 h by its own timestamps) is flagged if cited.

## RC done-checks

| # | Check | Result |
|---|---|---|
| 1 | A stub episode's log shows a first attempt fail silently and a variant retry, legible + re-derivable | **shown above** (the climbing-counts trace; each attempt + failure on the chain). |
| 2 | The count of scripted commands red ran in one episode, from the log | **14 per harvest** (12 logged); more over a full episode. |
| 3 | No new event type without KNOWN_ACTIONS + _selfcheck + reverify_floor classification | **held** — RC added NO new event type (verification only). |
