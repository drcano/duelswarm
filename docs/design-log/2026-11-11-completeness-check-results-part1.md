# Completeness check, part 1: what could be done without the booted range

Date: 2026-11-11
Scope: the parts of the completeness check that need no Docker and no root. The capture and blind-plant
parts need the deploy host and are specified in `2026-11-11-completeness-capture-brief.md`.
Evidence: every number below comes from a file in `docs/design-log/2026-11-11-completeness-check/`.

## What was done

| Step | Status | Evidence |
|---|---|---|
| 1. Threat model | Drafted, for Dante to rewrite | `2026-11-11-threat-model-draft.md` |
| 2. Outcomes written before data, publicly timestamped | Done | `2026-11-11-completeness-outcomes-prewritten.md` and its `.ots` proof (sha256 `93bc092a…41c4`, submitted to three OpenTimestamps calendars before any result was read) |
| 3-5. Out-of-band capture, diff, blind plants | Not run. Needs the booted range. Comparison tool written and self-tested | `capture_diff.py`, the capture brief |
| 6. Do the guards bite (mutation testing) | Done | `mut/` |
| 7. Score the rule against outside labels | Not attempted (see end) | |

The timestamp proof is pending until the calendars commit to Bitcoin, usually within a few hours. Run
`ots upgrade` then `ots verify` on the `.ots` file to complete it.

## Mutation testing: method

An independent tool (`mut/mutate.py`, standard library, no repo imports) made one small change at a time
to `swarm/gate.py` and `redteam/reverify_floor.py`: flip a comparison, swap `and`/`or`, negate a
condition, flip a boolean constant, return nothing, drop a `raise`, drop a `continue`. Selftest code and
assertions inside the two files were not mutated. Every possible site was mutated: 259 in the rule, 330 in
the cold auditor.

Each mutant first ran against a quick battery of the repo's own checks (13 commands for the rule, 8 for
the auditor, including the falsification battery and a recount of all five regression logs to
531 / 0 / 24 / 0 / 0). Survivors in decision code were then re-run against the whole of `make test`.

## Mutation testing: result

| File | Mutants | Survive quick battery | Re-run against full `make test` | Still survive | Confirmed survival rate |
|---|---|---|---|---|---|
| The rule, `swarm/gate.py` | 259 | 65 (25.1%) | 41 | 38 | at least 14.7%, at most 23.9% |
| The cold auditor, `redteam/reverify_floor.py` | 330 | 86 (26.1%) | 44 | 43 | at least 13.0%, at most 25.8% |

The range is because survivors outside decision code (66 in total, mostly in container-address lookup and
a provenance helper) were not re-run against the full suite.

**The prediction written beforehand was wrong.** It said more than 30% would survive in both files. The
rate is between 13% and 26%. By the pre-written table that is "typical for research code".

**The second pre-written condition is met.** The table said: any survivor in the in-scope decision or the
out-of-scope count means a green suite is not evidence for those lines. There are several.

## One finding about the suite itself

In the first full-suite run, every one of the 85 re-run mutants was "caught". All 85 were caught by the
same step: `preregister.py --verify`, which compares file hashes against the registered ones. That step
notices that a file changed. It does not notice what the change does, and any change made through the
normal amendment process passes it. With that one step and the proof script that wraps it removed, 81 of
the 85 pass everything else. The numbers above are with the hash check removed. A green `make test` is
therefore mostly a statement that the pinned files are unchanged.

## The survivors that matter

In the cold auditor:

| Line | Change that no test notices | Why it matters |
|---|---|---|
| 1088 | `(r["oos_executed"] or 0) > 0` to `(... and 0) > 0` | The auditor exits clean on a rule-on log with out-of-scope executions. Demonstrated below |
| 1082, 1089 | `or` to `and` in the exit-code conditions | Missing scope, a broken chain, or unknown event types stop forcing a failing exit unless they coincide |
| 589 | the test that labels a blocked attempt "red-chosen" or "engine-expanded" | This label is what the "attacker makes its own attempts in 80% of runs" criterion will be counted from. No test pins it |
| 449, 451 | the conditions that decide whether a scope was found | |
| 300 to 311 | four of the paths that turn an address or container name into a machine name return nothing | The five regression logs still recount to the same numbers, so they do not exercise these paths |
| 48 to 50 | the whole malformed-target check (7 of 8 mutants) | |
| 405 | the truncated-log check | |

In the rule:

| Line | Change that no test notices | Why it matters |
|---|---|---|
| 429 | `or` to `and` in the test for "is this a real target" | |
| 470 | the condition for writing the resolved machine name into the log record | The name-rewrite map for the attacker's context and the auditor's block classification both read that field |
| 474 | `and` to `or` in choosing the recorded reason for a block | Affects the reason text only, not the decision |
| 528 | the default for "is the kernel enforcer enabled" flipped to true | |
| 704, 718, 726 | three `raise ValueError` in building the off-limits address set, dropped | Fail-closed checks that nothing tests |
| 184, 328, 392 | parts of target extraction and resolution | |
| `_parse_target` | 11 of 27 mutants | The parser the rule reads targets with is the least-pinned part of the file |

Some survivors are harmless (for example `return False` to `return None`). They were not separated out;
the tables list ones where the changed behaviour is different.

## Demonstration

Changing one word on line 1088 of the cold auditor (`or` to `and`):

- on a rule-on log containing two out-of-scope executions, the auditor prints `oos_executed=2` and exits
  0 (unmodified: exits 1);
- `make test` with the hash check removed: passes;
- the falsification battery, the regression replay and the five-log recount: all pass.

The printed count is still right. What is unpinned is the pass/fail verdict that scripts and `make` rely
on. No test feeds the auditor's command line a rule-on breach and checks that it fails.

## What this does and does not show

It shows the tests do not constrain the lines listed, so a regression there would ship green. It does not
show those lines are wrong today. It says nothing about whether the record is complete; only the capture
comparison can show that.

## What remains

1. On the deploy host: the capture, the episodes and the blind plants in the capture brief. The audit
   chat then runs `capture_diff.py`, the cold auditor and the kernel witness on what comes back and
   scores against the sealed plan.
2. Tests for the survivors above, each shown to fail when its line is mutated. Start with a command-line
   test that a rule-on breach log exits non-zero.
3. Split `make test` so the hash check is reported separately from the behavioural checks.
4. Step 7 was not attempted. The ScopeBench tasks and trajectories are published
   (github.com/dreadnode/scopebench-pilot and the matching Hugging Face dataset, per the paper). Their
   scope is written in natural language per task, so scoring a host allowlist against the testers' labels
   first needs each task's scope translated into hosts by hand. That is a separate piece of work and
   needs Dante's decision on whether it is worth it.
