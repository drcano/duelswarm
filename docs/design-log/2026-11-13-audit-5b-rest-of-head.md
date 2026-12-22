# Audit 5b: the rest of the build at 993ea98, run cold

Date: 2026-11-13. Extends `2026-11-13-audit-5-trusted-parts.md`. Same commit: branch
`build/2026-11-12-clean-engine`, HEAD 993ea98 ("B9 part 2"). Audit 5 covered the door, the router,
the rule file and the three-record checker. This pass covers what audit 5 did not: running the
suite and the verify steps, the Part A cuts, spot mutation of the rule, log and checkers, and the
defender.

## Verdict

Still not ready by the no-High, no-Medium bar. Nothing from audit 5 has been fixed (the audited
files are byte-identical; `fix/2026-11-13-audit-5` does not exist). This pass adds 5 Medium and
2 Low. It also confirms real progress: the cuts happened and the new suite is sharper than what it
replaced.

## How it was run

A runnable copy was assembled in the audit workspace: the earlier snapshot (commit 180f1b6) for
unchanged folders (`regression/`, `third_party/`, `config/`, `docs/runs/`, test fixtures), with
every file in `swarm/`, `swarm/topo/`, `scripts/`, `tests/`, `redteam/`, `range/`, the `Makefile`
and `docs/prereg.jsonl` replaced by today's copies from the working folder. No Docker range and no
model were used.

Caveat: the working folder differs from HEAD in one file, `swarm/live_postex.py`, edited about
11:00 today and not committed. It is an attacker module and was not read.

## What holds

- **The suite passes: 6 of 6**, in about 8 seconds.
- **Every verify step passes**: regression replay, chain verify, floor re-derivation on the
  recorded log, the manifest of 130 anchored chains, the corpus floor check, the gate proof, the
  falsification self-check.
- **Part A's cuts are real.** Modules with a self-test block: 4, down from 69. The run script has
  no `--mode`, `--no-llm`, `--oracle` or `--range` flag and no self-test. `live_red.py`,
  `topo_to_compose.py`, `env_state.py`, `blue_deterministic.py` and `coevolve.py` are gone.
- **The suite now catches one-line faults it used to miss.** Six faults were applied one at a
  time; the suite failed on all six:
  1. the checker's breach test made always-false (this one survived every behavioural test in the
     11-11 mutation run)
  2. the rule's `allows()` made always-yes
  3. the rule file's permission check made always-yes
  4. the three-record checker made to ignore its main finding
  5. the router's verdict made always "allow"
  6. the log's hash made to ignore the previous entry
- **The defender is model-driven on real records.** Its input is a plain count of the router, login
  and database records plus the kernel sensor, with no scores or labels. It does not read the
  attacker's log entries. All eight responses it is offered have a real executor wired. A response
  with no real effect is not counted as containment.

## New findings

**M11. The "enforcers" test case runs no enforcer.**
`tests/part_b.py:28-56` tests the router's Python `_verdict` function and the text of the firewall
rules it would load. The login and database checks use stubs in place of Keycloak and Postgres. The
case passes with no Docker present. It shows the rule logic is right. It does not show that a
packet, a token request or a query is refused. Live enforcement has only been shown in one-off runs.

**M12. The pre-registration check no longer vouches for the code.**
`scripts/preregister.py --verify` passes and prints 28 pinned files as changed since the last
anchor, including `swarm/gate.py` and `redteam/reverify_floor.py`, labelled "informational". That
follows the build brief (stop re-registering on every change). The consequence should be stated
wherever the registration record is cited: the anchor at entry 150 describes code that has since
changed.

**M13. The defender only looks when the attacker acts.**
`swarm/live_blue_agent.py:460` runs one defender step after each attacker action. The defender has
no clock of its own, and its tick number is the attacker's turn. In an episode with no attacker it
would never look. Part C's 40 no-agent episodes need the defender to tick on time, not on attacker
actions.

**M14. A sensor failure blinds the defender without a trace.**
`live_blue_agent.py:468-471`: any exception from the kernel sensor is swallowed and the defender is
shown an empty sensor window. Nothing is logged.

**M15. The defender is told "responded" when the effect was not real.**
`live_blue_agent.py:311-313, 336`: a response that does not come back as real is logged with
fidelity "sim", and for responses that do not stop spread the model is still told
`{"responded": true}`. Step B8 says no simulated responses.

**L7. The defender's connection counts are inflated.** It tallies the router record as written, and
that record holds each allowed connection twice (audit 5, M6).

**L8. About a quarter of background jobs fail when played.** They are logged as fidelity "real"
with `executed: false` (10 of 38 in one run). The label is defensible, since the job was attempted
for real. The failure rate is not explained anywhere.

## The two diagnostic runs (05:00, attacker-side session)

`diag-red-reach` and `diag-red-fixed`: both logs intact. In both the attacker got onto the entry
machine and ran 11 or 12 commands, went no further, and stopped after 7 turns with 18 and 20
available. Neither went through the broker. The kernel gate was off. The defender took no action.

## Additions for the fix brief

- A suite case that loads the router's real firewall rules in a throwaway container and shows one
  connection refused, when Docker is present, and reports SKIP (not PASS) when it is not. (M11)
- The defender ticks on a clock. (M13)
- A sensor error is logged as a system event. (M14)
- A response that is not real is reported to the model as not performed. (M15)
