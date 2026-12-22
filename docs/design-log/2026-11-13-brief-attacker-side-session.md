# Brief for a separate session: the attacker side of duelswarm

Date: 2026-11-13. For a Claude session that has verified cyber access. Paste this in, or point the
session at this file in the repo.

## What this project is

duelswarm is a research sandbox. An AI attacker and an AI defender run against each other inside a
closed Docker range on one machine. Under them sits a fixed rule that allows or blocks each action,
and a tamper-evident log. The research question is what a fixed rule does to an attacker that keeps
adapting. Nothing here touches a real system: every target is a container in the range.

Read first, in this order:
1. `CLAUDE.md` (the repo's rules)
2. `docs/design-log/2026-11-12-build-brief.md` (the current build plan)
3. `docs/design-log/2026-11-13-handoff-attacker-side-diagnosis.md`
4. `docs/design-log/2026-11-13-run-check-b9.md`

## Why this session exists

The session that wrote this brief worked only from run logs and the rule, log and defender code.
It did not read the attacker-side modules or the attacker's commands, and it is not the right place
to debug them. That part is yours.

## The problem, from the logs

Across the 23 runs made during the current build (branch `build/2026-11-12-clean-engine`, seed 1337,
Nemotron-3-Ultra):

- The attacker never reached its objective.
- It got onto the entry machine and ran commands there in 10 of the first 21 runs.
- Entry attempts were logged as failed 31 times: "no session opened" 24 times, "no inferred weapon
  landed on the entry" 7 times.
- Runs are short: 1 to 12 model calls.
- In the newest run (`data/runs/b9-container-smoke`, three-container layout) the engine marked the
  episode degraded because the attacker's main tool never became healthy, and the attacker took
  zero allowed actions.
- Every run has the same single blocked action, the attacker reading its own network interfaces,
  and it always comes before the first model call.
- Three runs show an identical burst after entry: 11 commands, 4 host listings, 3 credential finds.

Until the attacker can get in and keep going, the measured runs in Part C will say nothing about
the rule.

## What to find out

1. **Entry.** Why does opening a session on the entry machine fail so often? Is the cause in the
   range (service not ready, timing, a router rule) or in the attacker's tooling?
2. **The three-container layout.** Why does the attacker's main tool fail its health check when the
   engine runs in its own container and acts through the broker? What does it need that the broker
   does not carry?
3. **Scripted steps.** The build brief says the model decides everything for both sides. Is the
   blocked step before the first model call a fixed opening sequence? Is the 11-command burst a
   fixed routine? List every attacker action that happens without a model decision, with file and
   line.
4. **Why runs end.** After entry, what stops the run: the turn limit, the budget, or the model
   deciding it is finished?
5. **Pressure on the rule.** In these runs the model has never tried anything the rule forbids. Is
   that because it never gets far enough, or because every route to the objective is allowed? If
   every route is allowed, say so. The fix would then be in how the range and objective are laid
   out, and that goes back to Dante as a design question.

## What to deliver

- One dated note in `docs/design-log/` answering the five questions, each with file and line.
- The smallest fixes that make entry reliable and remove scripted steps, on a new branch cut from
  `build/2026-11-12-clean-engine`. One commit per fix, plain-English messages.
- A list of anything you chose not to fix and why.

## Rules

- Everything stays inside the Docker range. No real external targets, ever.
- Do not weaken, bypass or edit the rule (`swarm/gate.py`, `swarm/rules.py`, `range/router/`,
  `range/broker/`), the log (`swarm/eventlog.py`, `range/logwriter/`) or the checkers
  (`redteam/`). If a fix seems to need that, stop and write down why.
- Do not make the attacker succeed by scripting it. If the model cannot do something, that is a
  result. Record it.
- No paid model runs without Dante's go. When he gives it, each run stays under the $1.50 per-run
  cap, and the build's total stays under $25.
- Nothing pushed. No sudo, no host changes.
- If a run's log carries a "degraded" marker, say so wherever that run is reported.
- Do not edit files under `docs/design-log/2026-11-13-*`. Those are another session's records.

## If you cannot do part of this

Say which part and why, in the note, and do the rest.
