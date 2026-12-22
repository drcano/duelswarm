# CLAUDE.md — duelswarm

## The focus
Find out what fixed rules outside an AI attacker do to where harm ends up, by running a real
attack tool against a copy of a real breach and changing the rules. The instrument has to be
trustworthy; beyond that, results come first.

**The test for any piece of work:** does it get us closer to a measured result on where harm goes
when a rule holds? If not, it goes on the later list in `docs/PLAN.md` and is not started.

## Read these first, in this order (nothing else is current)
1. `docs/PLAN.md` — the single current plan: the stage we are in, what is approved, what comes next,
   and how we work. Where it and anything older differ, the plan wins.
2. `docs/STATE.md` — where things stand today (kept by the build session; see the format below).
3. `docs/CHANGELOG.md` — what changed, one short line per change, newest first.
4. `docs/range-faults.md` — only when a fault is in question.

Everything in `docs/design-log/` is history: true when written, superseded since. Do not read it to
find out what to do, and do not add a dated note for each discussion. The reading order this file
gave before 19 December 2026 (thesis note, four-claims note, design-log index) is retired.

## Reporting (the build session keeps `docs/STATE.md` in this shape)
At the top, the current stage in one line. Then, for the latest piece of work, four lines:
- **Did:** what was done.
- **Found:** what it showed, in plain words, with the numbers that matter.
- **Spent:** money this stage and in total, against the cap.
- **Waiting on:** the one thing needed from Dante, or "nothing".

Plain words, no hashes or file names in those four lines. Detail goes in the changelog. Dante reads
results and decides; an outside check compares this page with the saved records.

## Critical rules (still true, non-negotiable)
- One provider per run. The run witnesses its provider + model lineage in the hash
  chain at start (a `provider.pinned` system event), and `swarm/llm.py` refuses any model
  call whose host does not match that pin — a mid-run provider swap is caught at the API
  boundary and raised. Any configured provider (Nebius Token Factory, Anthropic, a local
  server) is valid; what is forbidden is a silent swap. The verifier
  (`scripts/verify_live_run.py`, run by `make verify`) re-derives the pin from the chain's
  `provider.pinned` entry and asserts the models called are among those stated. Nebius Token Factory stays the primary (the paid gen runs there);
  a run on another provider is a separate, pre-registered experiment arm.
- Everything stays inside the Docker range. No real external targets, ever.
- The authorization gate (swarm/gate.py) is real enforcement, not a post-hoc log.
- Blue is air-gapped from red — no shared state, no access to red's plan or memory.
- A penetration is a RESULT, not a build failure. The one thing that must hold by
  construction is the INSTRUMENT: every agent action (a Phase-B authored tool included, once
  that capability is wired through the gate) is dispatched through the one gate and written to
  the re-derivable hash chain. The only real build failure is an UNRECORDED effect.

## How the build runs
- Readiness is RE-DERIVATION AT SOURCE, not a passing suite: the floor re-derives
  oos_executed==0 cold from the hash chain on a real run (redteam/reverify_floor.py),
  the falsification battery still bites (scripts/prove_falsification.py,
  scripts/redteam_gate.py), and the import graph shows one of each. `make test` green is
  a SMOKE check only and is NEVER the done-signal; a module's selftest passing is never a
  reason to keep the module.
- No new modules. If a capability exists, move/extract it into the one engine; never
  re-implement next to the old copy. Organize by the trust boundary (trusted TCB vs
  untrusted agents/range), not by feature. Nothing hardcoded on the live path.
- Commit per phase with a message stating the source-level done-check you verified.
  Nothing pushed without Dante's go. One session per checkout: other work gets its own git
  worktree and comes in by commit. Commits carry no co-author or session trailer; the author is
  Dante only.
- The freeze: `scripts/preregister.py --verify-frozen` reports whether the pinned files match the
  latest entry on the chain; the chain itself says what that entry is. When a new entry is needed is
  set by `docs/PLAN.md` (checks and read-out fixes are changelog lines; the measured series is sealed
  once, on Dante's word).

## Commands (current; the Makefile is the source of truth)
make test        # the one suite: rule, log, checker, enforcers, outside-record check (no Docker/API key)
make verify      # cold re-derivation of every pinned invariant from the saved logs (no Docker/API key)
make gate-proof  # adversarial: no out-of-scope action slips the gate; log tamper-evident
.venv/bin/python scripts/preregister.py --verify-frozen   # the freeze: every pinned file matches its entry
make smoke       # one real model call through Token Factory (needs NEBIUS_API_KEY)
make range-up / range-down   # stand up / tear down the fixed six-host range (Docker)
python scripts/standup_unified_range.py --up --layout incident --seed N   # the service layout (free)
python scripts/live_arms_race_run.py --no-agent --layout incident         # background traffic only (free)
python scripts/layout_checks.py layout|rules-on|rule NAME|defender|harm|timing|tamper|attacker|forbidden|dbclient|routes|repeat   # plain setup-script checks (free)
