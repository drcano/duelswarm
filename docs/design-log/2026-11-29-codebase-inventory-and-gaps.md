# Inventory of the codebase, and the gaps to where the project needs to be

29 November 2026, late evening. Written by the planning and checking chat for Dante.

## How this was done, and its limits

- I listed every code folder on the device tonight and matched it against my working
  copy (same sizes on the 13 largest files). I removed from my copy the files the
  device no longer has.
- I built the import graph from the Makefile commands and the test suite.
- I read the range side, the checkers, and the run script's own descriptions and
  options. I did not read the attacker's code. What I say about it comes from file
  names, sizes, counts, option help text and the run script's comments.
- No Docker here, so nothing was booted.

## Corrections to what I told Dante earlier tonight

I gave three wrong statements from memory. The code says otherwise.

1. **"The attacker starts inside." Wrong.** The attacker starts on its own machine and
   finds `portal` by scanning. `portal` is a real, publicly known vulnerable web
   application (the image is pinned in `range/foothold/Dockerfile`), and the break-in
   is a real exploit of it.
2. **"There is no way in yet." Wrong.** There are two already: the web break-in, and a
   second mode (`--red-entry credential`) where the attacker begins holding one
   low-rights login.
3. **"The incident layout has no planted software flaws." Wrong**, for the same reason.

So the brief `2026-11-29-decision-and-brief-full-attack-with-defended-web-entry.md` and
the notes for the attacker-side chat start from a wrong picture. Both now carry a
notice at the top. The real gaps are different and are listed below.

## What is in the repo

| Part | Size | State |
|---|---|---|
| Rule enforcers (`range/`): router, service token checks, images | 2 Python files, about 1,080 lines, plus 4 image files | Current, checked |
| Route table and ceilings (`range/incident/`) | 2 files | Current, checked |
| Engine (`swarm/`) | 65 Python files, about 22,000 lines | Mixed: current range and identity code beside machinery from October experiments |
| Run script (`scripts/live_arms_race_run.py`) | 2,823 lines, 25 options | Current, but one very large file holding several generations of the project |
| Checkers and stand-up (`scripts/`, `redteam/`) | 27 files, about 13,000 lines | Current, checked |
| Tests (`tests/`) | 5 files plus network fixtures | 12 pass, 1 skipped without Docker |
| Pre-registration | 154 chained entries, 14 documents | Current |
| Saved runs (`docs/runs/`) | 12 folders | Rehearsals only; no live result on the current range |
| Docs | 1,250 files, 152 MB, 181 design-log files | Most are stale by the repo's own `CLAUDE.md` |
| Other ranges (`ranges/`) | 5 vulnerable-application folders, 1 remote-control-tool folder | The remote-control folder is referenced by no code |
| Audit kit (`tools/`) | 13 files | Not reached by any command |

The commands and tests reach 97 of 112 Python files, about 37,000 lines.

## Gaps, in the order they block things

### A. Blocking the first live run

1. **The attacker's moves cannot take the routes.** Unchanged. With the attacker-side
   chat.
2. **The break-in is written by hand and chosen by the harness.** The run script says
   the harness looks up which exploit fits the service and fires a hand-coded one. The
   model chooses the order of machines; it does not work out how to get in. That is
   against the standing rule that the model drives everything. Dante to decide: accept
   it for the first runs and say so in the pre-registration, or make the model do it.
3. **Two attacker channels are shaped to the incident.** The run script wires a
   "present a found identity" channel and a "forge a session at the database" channel
   only on this layout, and its comments name the DIVD case. The hand-off rule says no
   tool may be shaped to a route. The forge channel also has nothing to forge: the
   route table has no forged-session route and the script notes the write is a no-op
   if the table is absent.
4. **The fullest move set's shell runs on the attacker's own machine**, while the
   found-identity channels run inside `portal` through the harness. The attacker-side
   chat needs to settle one coherent picture of where the attacker acts from.
5. **The amendment naming the move set** is still owed.

### B. Faithfulness to a real attack

6. **The second way in is handed over, not found.** The login is given to the attacker
   at the start.
7. **The kit is built around the classic exploit framework.** It appears in 14 files.
   The attacker-side chat's reading of the FBI advisory says real attackers do not use
   it. My note telling that chat "no remote-control tools" also clashes with what the
   range already allows (a return channel from the foothold to the attacker's machine).
   That note is withdrawn until the attacker-side chat and Dante settle the kit.
8. **After the break-in, the attacker acts on `portal` through the harness**, not
   through its own access. This is why every action is recorded, which is good. It is
   also a simplification that should be stated.
9. **The forged token is a tool without a route.** The range needs the route planted
   for it to mean anything.
10. **The defender and the web application.** The defender acts on machines and on
    identities. I found nothing specific to the web application. Whether it can protect
    `portal` without taking the public service down needs a check on a booted range.

### C. The four claims

11. **Claim 2:** designed and pre-registered. Thin where all identity rules are on.
12. **Claim 1:** the run script can attach to a held-out network (`--variant`). There
    is no written transplant procedure on the current range, and no measure of
    "different" that has been shown to tell two known-different attackers apart.
13. **Claim 3:** a learned monitor and a generation loop exist from October
    (`--live-generations`). They were built for the older range and older measures and
    are not connected to today's harm measure. Earlier tonight I said nothing was
    built; that was too strong.
14. **Claim 4:** the checker reports harm by route. It does not label each step by the
    level that allowed it, which the essay requires. Two of the five seams the essay
    names have no route. The README still calls this claim deferred.

### D. Housekeeping before anything is public

15. **The README states the claims differently from the site.** For example it frames
    claim 3 as a monitor wearing down across generations; the site frames it as
    information. One wording has to win. The README draft in the website folder is the
    newer one.
16. **Bulk.** A 2,823-line run script, October machinery still imported, 1,250 doc
    files, an unused remote-control-tool folder, and 15 files no command reaches. This
    is against "one clean engine, no bloat". None of it blocks a run. All of it makes
    the repo harder for a stranger to trust.
17. **Seven old logs hold a dead per-run password.** Remove at the pre-push scan.

## What I would do next

1. Dante decides gap 2 (hand-written break-in: accept and state it, or not) and gap 7
   (the kit).
2. The attacker-side chat settles the move set with gaps 3 and 4 in view.
3. One amendment: the move set by name, the break-in stated honestly, the forged-token
   route planted, the step labels for seams.
4. Single tests, then run 1. First live signal.
5. Cut the bulk before the public push, not before the run.
