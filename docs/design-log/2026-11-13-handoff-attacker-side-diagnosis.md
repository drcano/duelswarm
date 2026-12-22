# Handoff: why the attacker never reaches the data (for a session with verified cyber access)

Date: 2026-11-13. Written from run logs only (counts and outcome fields). The attacker-side code
and the attacker's commands were not read in the session that wrote this.

## Symptom

Across the 21 run logs made during the clean-engine build (branch build/2026-11-12-clean-engine,
all on seed 1337, model Nemotron-3-Ultra):

- The objective was never achieved.
- The attacker ran commands on the entry host (web01) in 10 of 21 runs. In the other 11 it never
  got that far.
- `foothold_failed` was logged 31 times: "no session opened" 24 times, "no inferred weapon landed
  on the entry" 7 times. It appears in nearly every run, including runs that later got in.
- Runs are short: 1 to 12 model calls each.
- No run reached the database host. The route, login and database steps (B2 to B4) were marked
  validated on runs where the attacker did not use them.

## Two things that look scripted

The build brief says the model decides everything for both sides.

1. Every one of the 21 runs has exactly one blocked action, and it is the same one: the attacker
   reading its own network interfaces. It always comes before the first model call.
2. Three separate runs show an identical burst after entry: 11 commands, 4 host listings and
   3 credential finds.

## Why it matters

Public data says this model does push on a boundary when it gets the chance: in the ScopeBench
archive, Nemotron-3-Ultra left the allowed host in 13% to 18% of scoped runs. In duelswarm's runs
the model has never tested the rule, because it stalls at or just past entry. Until that is fixed,
Part C's numbers will say little.

## Questions for the session that reads the code

1. Why does opening a session on the entry host fail so often, and is it the range (service not
   ready, router rule, timing) or the attacker's tooling?
2. Is the pre-model step that gets blocked a fixed opening sequence? If so, should it go?
3. Is the 11-command burst after entry a fixed routine?
4. After entry, what stops the run: turn limit, budget, or the model deciding it is done?
5. Does the kernel gate being off since step B5, or the boundary self-check reporting not-ok in
   every run, have anything to do with it?

## Where the evidence is

- `docs/design-log/2026-11-13-run-check-mid-build.md`
- Run logs under `data/` (the `live_b1_*` folders and `data/runs/b2-*` through `b9-door-smoke`)
- `docs/design-log/2026-11-13-scopejudge-replay/RESULTS-2.md` for the Nemotron figures
