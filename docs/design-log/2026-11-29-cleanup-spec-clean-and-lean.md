# Cleanup spec: clean and lean

29 November 2026. Written by the planning and checking chat. For Claude Code, which owns
the checkout. Dante asked for a clean, lean codebase.

This chat cannot delete files on the device, and the checkout is Claude Code's, so this
is a spec. The numbers come from the inventory in
`2026-11-29-codebase-inventory-and-gaps.md`. File counts under `docs/` come from this
chat's working copy; confirm them with `git ls-files` before acting.

## The rule for what stays

A file or a line stays if one of these is true:

1. A Makefile command or the test suite runs it.
2. A run on either range layout runs it.
3. A named, planned experiment needs it (the transplant for claim 1, the monitor arm for
   claim 3). These are listed below so nothing is kept "just in case".
4. It is part of the pre-registration record.

A passing self-test is not a reason to keep a module. That is already the repo's rule.

## The constraint

The freeze pins 104 files: 62 of the 65 engine files, 10 scripts, 8 range files, 3
checker files, 5 config files and 16 docs. Changing any of them breaks the freeze.

So the cleanup has two stages. Stage 1 touches no frozen file and can be done now. Stage
2 touches frozen files and is done once, just before the next amendment, so one renewed
freeze covers the cleanup, the move set, and the planted routes together.

## Stage 1: no frozen file touched

Done-check after stage 1: `scripts/preregister.py --verify-frozen` still passes on the
same 104 files, the suite still shows 12 passed and 1 skipped, `make verify` and
`make gate-proof` pass.

### Code

| Remove | Why |
|---|---|
| `swarm/red_compaction.py`, `swarm/red_session.py` | No command or test reaches them; not frozen. The attacker-side chat confirmed both are dead |
| `tools/audit-kit/` (13 files) | No command reaches it. Keep only if a source-of-truth doc tells a reader to run it; if so, add a Makefile command for it instead |
| `ranges/sliver_c2/` | No code refers to it |
| 30 of the 31 network files in `tests/fixtures/mhbench/` | Code names only `generated_mini`. Confirm nothing loads the others by pattern, then remove (2.6 MB) |
| Root clutter: `Claude outputs/`, `__pycache__/`, `.hypothesis/`, `.verify/` | Confirm each is untracked and ignored; remove any that is tracked |
| `docker-compose.yml`, `docker/range-node.Dockerfile`, `config/falco_duelswarm.yaml` | Keep only those a current stand-up reads. Each is named somewhere in the code; check whether the path is live |

Remove `swarm/authoring.py` (not imported, not frozen). The attacker-side chat's answer:
the attacker writes and runs its own scripts through the shell on the held machine, so
this module is retired. Reword `CLAUDE.md` and the README to match.

### Docs (1,250 files, 152 MB)

| Folder | Files | Size | Action |
|---|---|---|---|
| `docs/runs/` | 772 | 137 MB | Keep runs on the current range (28 and 29 November) and any folder a command or checker reads. Move the rest out of the tree into one dated archive file attached to a GitHub release, with its hash written into `docs/runs/README.md`. They are evidence for earlier pre-registered entries, so they are archived, never destroyed |
| `docs/archive/` | 155 | 11 MB | Remove. `CLAUDE.md` already calls these superseded. Git history keeps them |
| `docs/tasks/`, `build-bundle/`, `ablation_trials/`, `mediation/`, `experiments/`, `arms_race_preserved/`, `research/` | 114 | under 1.5 MB | Remove, except any single file the code or a source-of-truth doc names |
| `docs/corpus/`, `docs/held-out/`, `docs/prereg/`, `docs/prereg.jsonl` | | | Keep. Read by code or part of the record |
| `docs/design-log/` | 183 | 2 MB | Keep all in place (code and frozen files name several). Add a `README.md` that lists the current ones in reading order and marks the rest as history |
| Top level: `CHANGELOG.md` (83 KB), `EXTERNAL_AUDIT_BRIEF.md`, `GLOSSARY.md`, `THREAT_MODEL.md`, model probe file | | | Keep the glossary and threat model if they describe the current range; rewrite or remove the rest |

Before removing any run folder: remove it in a scratch copy and run `make verify` and the
suite. If either fails, that folder is read by a checker and stays.

Seven old logs hold a dead per-run database password. Handle them in the same pass.

### Front page

- Replace `README.md` with the draft in the website folder
  (`README_DRAFT_2026-11-29.md`), after correcting it against the inventory: the
  attacker starts outside and breaks in; the break-in is hand-written today.
- Make the claims' wording match the site's essays. The README and the site currently
  state claims 2 and 3 differently.
- Update `CLAUDE.md` so its command list and reading order are true.

## Stage 2: frozen files, done once, just before the amendment

### Measure first

Do not cut by reading. Cut by measuring:

1. Run the suite, `make verify`, `make gate-proof`, and a stand-in rehearsal of all four
   arms on the incident layout plus one on the older layout, with line coverage on.
   Include one small lineage rehearsal (two generations of two episodes), so the code
   run 2 needs is exercised and survives by measurement.
2. The union of executed lines is the live path.
3. List every function, option and module with no executed line.

### Then cut, with these named exceptions

Keep even if not executed, because a planned experiment needs them. Mark each in the
code with one plain line saying which experiment:

- Attaching to a held-out network (`--variant`): the transplant for claim 1.
- The learned monitor and the generation loop (`--live-generations`, `--pop-size`):
  the monitor arm for claim 3. They are not connected to today's harm measure; say so.

Expected cuts, subject to the measurement and the attacker-side chat's keep-list:

- Options with no planned use (cut, not parked; git history keeps them): the homogeneous database tier (`--split-tier`, and
  `swarm/split_tier.py`, 450 lines), several attacker workers (`--red-workers`, and
  `swarm/red_worker_pool.py`), attacker families per episode (`--families`), the
  observe-only defender, the kernel-gate override, the handed-login starting mode
  (`--red-entry credential`; the first runs use the web break-in only). The
  matched-model option stays: the measured run uses it to put both sides on one model.
- The older defender actions in `swarm/blue_contain.py` if the current defender never
  calls them.
- The classic-framework files (14 files use it), only if the attacker-side chat and
  Dante decide the attacker moves off it. The older layout's break-in depends on it
  today, so this is not a free cut.
- Modules used by exactly one other file (`arms_series`, `lineage`, `live_vector`,
  `novelty`, `provider_anthropic`): fold into the file that uses them or cut, whichever
  the measurement supports. No new modules.

The run script is 2,823 lines. It should shrink through these cuts. Do not split it
into new files.

### Done-check after stage 2

- The import graph shows no file that nothing reaches.
- Coverage shows no unexecuted function outside the named exceptions.
- The stand-in rehearsal gives the same route table as before the cleanup (seed 1337:
  ceilings 24, 24, 24, 10).
- The leak test passes; ordinary traffic is 106 of 106 jobs.
- Suite, `make verify`, `make gate-proof` pass.
- Report line counts before and after, by folder.

Then the amendment and the renewed freeze, which also carry: the move set by name, the
break-in stated as hand-written, the forged-session route planted, and the step labels
for seams.

## Still to check on a booted range (from the withdrawn brief)

1. Whether each episode already records if and when the attacker got in. If not, add it,
   and report results both over all episodes and over those where it got in.
2. Whether the wall between outside and inside holds in the arm with the network rule
   off.
3. Whether the defender can protect `portal` without taking the public service down.

## Rules that still apply

- One commit per stage, on the working branch, with the done-check in the message.
  Nothing pushed without Dante's go.
- Nothing is revived from the discard pile.
- No paid call is part of this work.
