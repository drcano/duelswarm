# Full audit, 28 November 2026

This replaces the short audit written earlier today (`2026-11-28-project-audit.md`), which was
written before the defender and the range were read.

## What was checked, and how

- The working branch `fix/2026-11-13-audit-5` (unchanged since 13 November), read at source.
- The repo's own checks, run fresh: 13 passed, 1 skipped (needs Docker), 0 failed; the cold
  re-derivation steps and the gate attack battery all pass.
- An import graph of all 130 Python files, built from the real run entry and the Makefile.
- The range definition, generated offline and counted.
- The defender's code, read in full, and every recorded defender decision in the logs.
- The 13 November validation run, read from its hash-chained log.
- The essays on the website.

Not done: nothing was run live (no Docker here), and attacker-side code was not read. For
attacker modules only size, names and how they connect were looked at.

## The short version

The log, the rule file and the checkers are in good shape. The parts the four claims depend on are
not: the defender does not learn, the identity level has nothing behind it, the evolution loop
measures a stand-in instead of the defender, and the attacker has not acted on the rebuilt range.
The way to real results is short, but it is not the path the build has been on.

## What is solid

1. **The log.** Tamper-evident, verified on every recorded run, and the checks catch a forged entry.
2. **One rule file.** Router, login service and database are all generated from it.
3. **The outside-record checker.** Fails on an unlogged connection and on a missing record file.
4. **The defender is honestly model-driven.** No thresholds or scores. It reads plain counts of
   router, login and database records with no labels, and an action that had no real effect is
   never logged as done.
5. **The defender does not cry wolf.** In the 13 November run it looked 44 times at ordinary
   traffic and held 44 times, with zero false alarms.
6. **The network level is real.** Rules are enforced by a router in the kernel and re-read from its
   own record.

## Findings, most important first

### 1. The identity level has nothing behind it

The login service is real and issues real tokens. But no service in the range checks a token. The
five clients hold permissions with names like `reports.read` and `storage.read`, and there is no
reports service or storage service. The decision "may this token reach this resource" is made
inside the engine's own Python code, not by a service in the range. The database is opened with a
database password, not a token.

This is the level Dante named as the focus, and it is the level real incidents turn on. As built,
there is nowhere for harm to move to when the network rule holds, so claims 2 and 4 cannot be
tested on this range at all.

### 2. Nothing co-evolves on the defender's side

The generation loop evolves the attacker only, by carrying lessons forward in its memory. The
model-driven defender starts every episode fresh, with no memory of earlier ones. In generation
runs it is switched to watch-only by default. What "adapts" on the defender's side in that loop is
a separate object that remembers every attacker behaviour it has seen. The website already records
that this measure can only move one way.

So claim 1 ("the floor steers the attacker, and the defender with it") and claim 3 have no defender
to measure. The defender needs the same carried-over memory the attacker has.

### 3. The defender can take away but cannot give back

The design says the defender may take away and give back, up to the floor's line. In code there
are eight taking-away actions and no giving-back action. Once a machine is marked contained, the
code refuses any further defender action on it. A defender that cannot undo has no way to keep the
service running after a mistake, so the cost side of its score cannot be measured properly.

### 4. The defender's prompt carries a script and a hint

Three things in the prompt go against "nothing scripted, the model drives everything":

- A fixed doctrine: use reversible actions first, escalate only after investigating.
- A real client name from the range used as an example (`reporting-dash`).
- Wording that assumes an attacker is present ("terminate red's session").

Also, the file's opening description lists three tools that no longer exist.

### 5. The defender's score gives credit it did not earn

"Prevented" is recorded when the attacker failed and the defender contained anything at all. An
attacker that fails by itself, next to a defender that isolated the wrong machine, counts as a
prevention. The return measure decided today fixes this, and should replace it.

### 6. The acceptance check passes an empty run

The 13 November run's verdict reads PASS on all six lines, including "discovery-driven", while the
attacker took no action. The check treats "nothing happened" as satisfying the criterion. A run
where the attacker does nothing should be reported as no result, never as a pass.

### 7. The attacker has not acted on the rebuilt range

Unchanged from the earlier audit. On the 4 to 5 November engine the attacker did reach the data
(19 checked thefts in 55 runs), so it is capable in principle. Since the rebuild it has not acted.
Everything waits on this, and it is owned by the other chat.

### 8. Time is not modelled

The defender gets exactly one action per attacker action, in turns. The real cases are about
speed: an alert in 15 minutes, a human seven hours later, a return in under an hour. The "does the
attacker come back, and how fast" measure needs the ratio of defender moves to attacker moves to be
a setting that is recorded, not a constant.

### 9. It is not yet one clean engine

- 130 Python files, about 35,800 lines.
- 63 files are used by a live run; 50 files (about 9,800 lines) are used by neither a live run nor
  the Makefile's checks. Some of those are run by hand, so treat 50 as an upper bound.
- Five defender modules (`blue_fast`, `blue_multistage`, `blue_fanout`, `blue_erradapt`,
  `blue_detect`) are imported by nothing.
- The engine itself is a 2,247-line file in `scripts/`, with one function 573 lines long.
- The attacker side is at least 11 modules and 5,000 lines. The defender is 2 modules and 1,040.

### 10. The range is large where it does not matter

45 containers: 22 machines, 22 small routing helpers and one router. Of the 22 machines, 17 are
generic login shells with no application on them. Real applications: one vulnerable web server,
one login service, one database. The DIVD-shaped range decided today is smaller and has more real
services, which is the right trade.

### 11. Documents and code disagree

- `CLAUDE.md` names two commands (`make duel-dry`, `make arms-race`) that are not in the Makefile.
- `CLAUDE.md` points at the October thesis.
- Login-client secrets are fixed strings in the code.
- The engine's own boundary self-check (a probe toward an outside address, which the router
  refuses) shows up in the defender's view as traffic.

### 12. Carried over from the earlier audit

Pre-registration stale (22 of 53 pinned files match, only claim 2 named). Nine thesis terms not
computable from the log. Plan costs about a billion tokens on assumed effect sizes. Kernel gate
off, syscall sensor down, broker still present.

## Is the direction right?

Mostly yes, with one correction.

- **Right:** removing the broker, reshaping the range around the DIVD incident, and the six
  identity rules. Finding 1 shows the reshape and the identity work are not improvements but
  requirements: without services that check tokens there is no identity level to study.
- **Missing from the plan:** the defender. Three briefs exist and none touches it. Findings 2 to
  5 need their own brief.

## The path to a first real result

Each step lists what proves it is done.

1. **Remove the broker and trim dead code.** Brief exists. Add: delete the five unused defender
   modules; fix the two missing commands and the thesis pointer in `CLAUDE.md`.
2. **Reshape the range.** Brief exists. Three services that check tokens themselves.
3. **Identity rules.** Brief exists.
4. **Defender brief (to write).** Add giving-back actions; remove the doctrine, the example name
   and the attacker-assuming wording from the prompt; carry memory across episodes exactly as the
   attacker does; log each removal with what was removed; replace "prevented" with the return
   measure; make the move ratio a recorded setting.
5. **Fix the acceptance check** so an empty run reports no result.
6. **Attacker acting on the new range** (other chat). Proof: with every rule off, it reaches the
   data in most episodes. This is the capability check and the first paid run.
7. **First result: claim 2 in its smallest form.** Same range, same seeds, network rule on,
   identity rules off versus on. Does harm move to identity when only the network rule holds, and
   where does it go when identity holds too? Five lineages per arm.

Steps 1 to 5 need no paid run and no attacker. They can all be built and checked now.

## Limits of this audit

- Static reading plus the repo's own offline checks. A live stand-up was not possible here.
- The "used by nothing" count comes from imports; scripts launched by hand are not seen.
- Findings about the attacker's capability come from logs and the website, not from its code.
