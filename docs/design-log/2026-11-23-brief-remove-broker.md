# Brief for Claude Code: remove the broker and log-writer

Date: 2026-11-23. Decision by Dante: the broker and log-writer containers (build step B9, called "the one door" in commits) are removed. No bloat. This replaces the brief at the bottom of `2026-11-23-cold-check-audit-5-fixes.md`, which is now void.

## Why

- They are test-rig scaffolding, not a floor. None of the four claims depend on them.
- They cost two audits and a fix cycle while the attacker sat idle.
- In their layout the kernel gate cannot run. Removing them brings the kernel gate back, which is a real floor.

## Rules

- Branch from `fix/2026-11-13-audit-5`. Tag before starting. Never push.
- Do not touch attacker modules. Leave the uncommitted change in `swarm/live_postex.py` alone.
- No paid run in this brief.
- One suite. No new modules.

## Remove

1. `range/broker/`, `range/logwriter/`, `range/door/`, `range/engine/` and anything that only they use.
2. `swarm/broker_proto.py`.
3. In `swarm/gate.py`: the broker path in `run_effect` and the rule-context and agent-label stamping added for it. The gate goes back to checking the rule in-process and running the effect directly.
4. In `swarm/eventlog.py`: the log-writer proxy. The log is written in-process again.
5. In `scripts/live_arms_race_run.py`: the refusal to start without the broker sockets, the `--no-door` flag, the `door.off` event, and the rule-file and record reads that go through the broker. Read the rule file and the three records directly.
6. Suite cases that test only the removed parts: broker rule, run requires door, log-writer tags, log-writer re-run, engine least mount.
7. Mentions in `CLAUDE.md`, `Makefile`, `THREAT_MODEL.md` and the changelog. In the changelog, add one plain entry saying B9 was built, audited, and removed, and why. Do not delete the history.

## Keep (these were fixed on this branch and are not part of the broker)

- The three-record checker failing on an unrecorded action, on a missing record file, and matching a data read to the same role.
- The router recording what it actually saw forwarded, by direction, one line per connection start, with the rule's verdict as a second field. Firewall rules loaded before forwarding is switched on.
- The defender ticking on its own clock, recording sensor errors, and reporting a response as "not performed" when it was not real.
- Ordinary-activity jobs labelled "scheduled" when they did not run.
- The log recording a hook error instead of swallowing it.
- The boundary self-check marking the episode degraded when it cannot run.
- A re-run must not append to an existing log. Keep this behaviour in the in-process log: if the file already has entries, open a new numbered file.

## Restore

- The kernel gate on by default for measured runs. Remove `--no-kernel-gate` from any default. If it cannot be enabled, the run must say so in the log, as now.

## State plainly in THREAT_MODEL.md

One paragraph, plain English: the program that runs the AIs also holds Docker access to the range. The in-process rule check, the router, the kernel gate, the login service and the database rules are the floors. The rig's Docker channel is trusted and is not mediated by a separate process. Any statement that "every path to an effect is mediated" carries this exception. Model-written tools must not be switched on until this is revisited.

## Done-checks (report the output of each)

1. `python -m tests` passes with the remaining cases.
2. All `make verify` steps pass.
3. `grep -ri "broker\|logwriter\|door" swarm scripts range tests Makefile CLAUDE.md` returns only the changelog history and the threat-model paragraph.
4. Re-plant these three one-line faults and show each fails the suite: the checker passing on an unlogged effect; the checker passing on a missing record file; the router calling every connection start "forwarded".
5. A free boot of the range (no model calls) shows the kernel gate enabled in the log.
