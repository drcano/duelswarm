# Project audit, 28 November 2026

Scope: the whole project, from the repo as it stands (working branch `fix/2026-11-13-audit-5`,
unchanged since 13 November) and the design log. Attacker-side code was not read; only its size
and structure were counted.

## Verdict

The question is right, the measuring instrument is about two-thirds proven, and the experiment has
not started. The main risk is no longer the science. It is that the project keeps planning and
rebuilding instead of running.

## What is strong

- **The question.** A full forensic report of a real agent intrusion (DIVD) reads like the four
  claims: the network rule held, harm moved to identity, and it crossed where two levels met.
- **The method.** Four claims, each with a result that would kill it. A tamper-evident log: all
  456 distinct logs verify.
- **One rule file feeding every enforcer,** so the rules cannot drift apart.
- **The habit of writing down results that go against the project.**

## What is weak, in order of importance

1. **No evidence yet for any claim.** No attacker action has passed through the rebuilt range.
   The last validation run was degraded and the attacker did nothing.
2. **Motion without progress.** 15 days with no commit. 163 design-log files, 52 run folders,
   143 MB of documents, 24 branches, five audits. Since 13 November this chat added about 15
   documents and the code did not change. The planning side, this chat included, is ahead of
   the building side by a wide margin.
3. **Not yet one clean engine.** The engine is 71 files and about 20,500 lines. The `scripts`
   folder is another 33 files and about 10,300 lines, half the engine again.
4. **No proof the attacker is capable.** If the attacker cannot do harm with every rule switched
   off, then "the floor held" means nothing. This check must come before any claim.
5. **The plan costs too much.** 80 to 130 lineages at about 10 million tokens each is roughly
   one billion tokens. The power numbers behind it rest on assumed effect sizes, not measured ones.
6. **Pre-registration is stale.** Of 53 pinned files, 22 still match. Only claim 2 is named.
   As it stands it would not protect a result.
7. **Nine terms in the thesis cannot be computed from the log** (lineage, generation, which
   level allowed a step, and others).
8. **Two sources of truth.** `CLAUDE.md` still points at the October thesis; the current thesis
   lives in a design-log file. Claude Code reads the old one.
9. **Limits to state openly.** One model provider, one attacker model, one or two range shapes.
   After the broker goes, the engine itself holds Docker access. The kernel gate is off and the
   syscall sensor is down.
10. **The stall has one cause.** The attacker side lives in a separate chat that has not been
    restarted. Everything else waits on it.

## What to do

- **Freeze the design.** No new theory notes until a real run exists. The three briefs already
  written are enough for weeks of building.
- **Set one milestone: a first real result.** One lineage on the new range with rules off, one
  with rules on. Rules off answers "can the attacker do harm at all". That is the first paid run.
- **Cut the plan to claims 2 and 4 first.** At five lineages the simulation gives 0.90 and 0.99.
  Claims 1 and 3 wait until the real spread is measured.
- **Fix the thesis pointer in `CLAUDE.md` today.** One line.
- **Restart pre-registration from a clean entry** once the range is rebuilt, naming all four claims.
- **Move or delete `scripts/` down to what the Makefile uses,** as part of the broker removal.
