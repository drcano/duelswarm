# Brief for Claude Code: fix the audit-5 findings before Part C

Date: 2026-11-13. Run this unsupervised. It replaces "go on to Part C" in
`docs/design-log/2026-11-12-build-brief.md`. Part C starts only after this brief's last step.

## Aim

Make the one door real. Today the broker checks nothing in a live run, runs any program it is
sent, and the three-record checker passes when a record shows an action the log does not. Part C's
planted-violation test depends on the broker and the checker catching things, so these come first.

Read before starting:
1. `docs/design-log/2026-11-13-audit-5-trusted-parts.md` (the findings, with file and line)
2. `docs/design-log/2026-11-13-run-check-b9.md`
3. `docs/design-log/2026-11-13-run-check-mid-build.md`

## Rules

- Branch `fix/2026-11-13-audit-5` from `build/2026-11-12-clean-engine`. Tag the starting commit
  `before-audit-5-fixes`. Never push.
- Do not touch the attacker modules (`swarm/live_agent.py`, `swarm/red_*.py`, `swarm/live_*.py`
  other than the files named below, `swarm/msf.py`, `swarm/exploit.py`, `swarm/arsenal.py`,
  `swarm/authoring.py`). Another session is working on those. If a fix seems to need a change
  there, write it in the changelog under "Needs the attacker-side session" and move on.
- Do not edit any file under `docs/design-log/` dated 2026-11-13. Those are another session's
  records.
- No new modules. No new scripts. Tests go in the one suite (`tests/cases.py`), one case per step
  at most.
- Each step has a done-check. Write the check first, see it fail, make the fix, see it pass.
- No paid model calls except the one validation run in step 11, under a $5 cap for that run. Do not
  shorten the run with `--turns` to save money. Short runs are why earlier runs showed so little.
- No sudo, no host changes. Pinned images only.
- One commit per step, plain-English message that states the done-check you saw pass.
- Record each step in `docs/CHANGELOG.md`. If a run's log carries a "degraded" marker, the
  changelog entry for that run says so in its first line.
- If stuck three times on one step, log why and go to the next.

## Steps

### 1. The gate sends the rule context, and the broker requires it (audit H1, H3)

- In `swarm/gate.py`, `dispatch` sets `_ACTIVE.rule` for every agent action that makes a
  connection: source address, destination address, port, protocol. Clear it in the same `finally`
  that clears `_ACTIVE.ctx`.
- The engine marks each request as an agent action or a trusted setup action. In
  `range/broker/broker.py`, an agent action with no rule context, or with any of source,
  destination or port missing, is refused.
- Done-check: a suite case starts the broker as a local process and shows (a) a forbidden
  connection with full context is refused, (b) the same request with the source left out is
  refused, (c) an agent action with no context is refused, (d) an allowed connection runs.

### 2. The broker fails closed when it cannot read the rule (audit H3)

- `_rule_doc` returning nothing means refuse, for agent actions. Log the reason to stderr.
- Done-check: same suite case, with the rule file path pointed at a missing file. The request is
  refused.

### 3. The broker runs only what it is meant to run (audit H2)

- Give the broker a short allow-list: the Docker subcommands the engine actually uses (list them
  from the call sites: expect `exec`, `cp`, `inspect`, `ps`, `logs`, and the compose commands used
  for range lifecycle), and for `exec` and `cp` only containers whose name starts with `range-`.
  Everything else is refused with a reason.
- Done-check: suite case. `["id", "-un"]` is refused. `docker exec` against a container not named
  `range-*` is refused. A permitted form is passed to a stub and runs.

### 4. The broker keeps its own record (audit M4)

- The broker appends one JSON line per request to a file only it can write: time, agent or setup,
  the command's first three words, the rule context, and allowed, refused or error. Mount it like
  the router's record.
- The engine adds `"via": "broker"` to the data of each `gate.allow` it logs when the door is set.
- Done-check: suite case. After three requests the broker record has three lines with the right
  outcomes.

### 5. A measured run refuses to start without the door (audit M3)

- `scripts/live_arms_race_run.py`: unless a flag named `--no-door` is passed, exit with a clear
  message when `DUELSWARM_BROKER_SOCK` or `DUELSWARM_LOGWRITER_SOCK` is unset. With `--no-door`,
  log a `door.off` system event first so the run can never be read as a door run.
- Done-check: suite case runs the script with both variables unset and no flag, and sees the
  non-zero exit and the message. No model call is made.

### 6. The log-writer tags where each entry came from (audit M5)

- The log-writer adds a field it sets itself, `"writer": "logwriter"`, and a `"client"` field with
  the peer's user id from the socket. It does not trust the client for either.
- Done-check: suite case appends an entry with actor `system` and confirms the entry carries the
  log-writer's own fields.

### 7. A re-run starts a new log file (audit M9)

- When an episode starts and its chain file already has entries, the engine uses a new file name
  with a run counter. It never appends a second start to an existing chain.
- Done-check: suite case starts two logs with the same name through the log-writer and finds two
  files, each with one header.

### 8. The router records what was forwarded (audit H5, M6)

- In `range/router/router.py`, record the outcome from what the router sees, not from the rule
  file: a connection start seen entering and then leaving is `forwarded`, one seen entering only
  is `dropped`. Keep the rule-file verdict as a second field, `rule_says`. Write one line per
  connection start, not two.
- Load the firewall rules before turning on forwarding.
- Done-check: `tests/part_b.py` router check, extended. Feed the parser a recorded pair of lines
  for a forwarded start and a single line for a dropped one. The record has one line each with the
  right outcome. If the live router check runs (Docker present), an allowed connection is recorded
  once.

### 9. The three-record checker fails on an unrecorded action (audit H4, H5, M7)

In `scripts/outside_record_check.py`:
- Finding A uses the router's `forwarded` outcome: a forwarded connection the rule forbids is a
  breach.
- Finding B fails the check. Expected setup traffic is listed by name in one table at the top of
  the file (boot witness, readiness probes, route sidecars), each with a one-line reason. Anything
  not in the table and not covered by a log decision fails.
- A record file that was asked for and cannot be opened fails the check.
- A database read is matched to a read claim for the same role within the time window, not to
  "any read claim".
- Make the header comment match the code.
- Done-check: the checker's own selftest gains three cases: an unlogged forwarded connection fails;
  a missing record file fails; a forwarded connection the rule forbids fails even when the rule
  file would have said deny. The existing clean case still passes.

### 10. The engine sees only what it needs (audit M1, M2, M10, L3, L4)

- `range/door/compose.yml`: mount the code folders the engine imports (`swarm/`, `scripts/`,
  `config/`, `third_party/`, and the pre-registration files it reads) instead of the whole repo.
  `data/` and `.env` are not mounted into the engine. The broker and log-writer get only what they
  import.
- `swarm/rules.py`: move the two `swarm.topo` imports inside the functions that generate the
  sections, so `load`, `allows_connection`, `may_request` and `may_read` import nothing else. The
  broker then loads no range or attacker code.
- `range/engine/Dockerfile`: remove `--no-kernel-gate` from the start command. If the kernel gate
  cannot work in this layout, do not hide it: leave the flag out, let the run fail, and write up
  why under "Blocked".
- Delete the stale `data/unified_range/router/rules.json` if nothing reads it.
- `CLAUDE.md` and `Makefile`: remove `make duel-dry` and `make arms-race` from the command list.
  `make clean` must not delete run logs. `make range-up` no longer installs the dropped host
  firewall.
- Done-check: suite case imports `swarm.rules` in a fresh interpreter with `swarm.topo` blocked
  and calls `allows_connection`. A second check greps the compose file: the engine service has no
  mount that includes `data` or `.env`.

### 11. Small fixes, then one validation run

- `swarm/benign_baseline.py` and the run script: a background job that did not run is logged with
  `"fidelity": "scheduled"`, not `"real"`, and without the note saying it was run.
- The boundary self-check runs through the broker in the door layout. If it cannot, it logs
  `unavailable` and the run is marked degraded.
- `swarm/broker_proto.py`: a read timeout on the server side and a size limit on a message.
- `swarm/eventlog.py`: an error in the append hook is logged as a `log.hook_error` system event
  instead of being swallowed.
- Then, one paid run in the three-container layout (seed 1337, the full default turn budget of 44, not a
  shortened one; cap $5 for this run). Report from
  its log: was it degraded, how many agent actions went through the broker, how many the broker
  refused, what the three-record checker returned. If the attacker's tooling is still down in this
  layout, say so and stop. That fix belongs to the other session.

### 11b. Four additions from audit 5b

Read `docs/design-log/2026-11-13-audit-5b-rest-of-head.md` first.

- Suite: when Docker is present, one case loads the router's real firewall rules in a throwaway
  container and shows one connection refused and one allowed. When Docker is absent it reports
  SKIP, not PASS.
- The defender ticks on a clock of its own (a fixed interval in the episode loop), so it also
  looks when the attacker does nothing. Its tick number is no longer the attacker's turn.
- `swarm/live_blue_agent.py`: an exception from the kernel sensor is logged as a
  `sensor.error` system event before the empty window is used.
- A defender response that does not come back as real is reported to the model as not performed,
  and is never logged with fidelity "sim".
- Done-check: one suite case each for the sensor error and the not-performed response, using stubs.

### 12. Close out

- `make test` and `make verify` pass. State the counts.
- Changelog: one section, "Audit-5 fixes", listing each finding id (H1 to H5, M1 to M10, L1 to L6)
  as fixed, partly fixed, or not fixed with the reason.
- Do not start Part C. Stop and report.

## What not to do

- Do not make a check pass by loosening it.
- Do not add a self-test to a module. The one suite is the place.
- Do not describe a run as validated if its log says degraded.
