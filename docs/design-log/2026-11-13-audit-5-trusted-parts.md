# Audit 5: the trusted parts added by the clean-engine build

Date: 2026-11-13. Code as on branch `build/2026-11-12-clean-engine` at commit 993ea984
("B9 (part 2)"), read from the working folder.

## Verdict

Not ready by the project's own bar (no High, no Medium). 5 High, 10 Medium, 6 Low.

The one-door design is sound and the wiring works. The problem is that the door does not yet check
anything on the live path, and the checker that is meant to catch an unrecorded action passes when
one occurs.

## Scope

Read in full: `range/broker/broker.py`, `range/logwriter/logwriter.py`, `swarm/broker_proto.py`,
`range/router/router.py`, `swarm/rules.py`, `swarm/eventlog.py`, `range/door/compose.yml`, the three
door Dockerfiles, `tests/__main__.py`, the `Makefile`. Read in part: `swarm/gate.py` (the broker
path and the target checks), `scripts/outside_record_check.py` (purpose and core logic),
`tests/cases.py` and `tests/part_b.py` (structure only).

Run: the real broker and log-writer were started locally and sent harmless requests
(`echo`, `id -un`). The broker's rule module could not be imported in the audit workspace, so the
two pure functions it uses were lifted verbatim from `swarm/rules.py`.

Not reviewed: the attacker modules, the run script, the defender agent, the login and database
generators beyond a skim, changes to `redteam/reverify_floor.py`. `make test` and `make verify`
were not run, because the audit workspace has no full checkout of this commit.

## High

**H1. The broker's rule check never runs in a real episode.**
The broker checks the rule only when a request carries a rule context. The engine fills that
context from `_ACTIVE.rule` (`swarm/gate.py:181`), and nothing in `gate.py` ever sets
`_ACTIVE.rule`. Every live request therefore arrives with no context and is not checked
(`range/broker/broker.py:52-53`). The refusal described in the changelog happens only when a test
supplies the context by hand.

**H2. The broker runs any program for any caller.**
`_handle` passes the caller's `argv` straight to `subprocess.run` (`broker.py:74-80`). There is no
list of permitted commands or permitted containers. The broker container holds the host's Docker
socket (`range/door/compose.yml:27`), so whatever can reach the broker socket can do anything
Docker can do on the host. Confirmed: a request for `id -un` returned `root`.

**H3. The broker fails open.**
A request whose rule context lacks any one of source, destination or port is not checked
(`broker.py:59`). A missing or unreadable rule file means no check at all (`broker.py:42-46`,
`55-56`). Confirmed for both: a forbidden connection was refused with full context, and ran when
the source was omitted and when the rule file was moved away.

**H4. The three-record checker passes when a record shows an action the log does not.**
Its header says it exits 0 only if findings A and B are both empty
(`scripts/outside_record_check.py:23-24`). The code sets the result from A alone
(`res["ok"] = bool(alive and not A)`, around line 313), and a comment says B "is not, by itself, a
failure". B is "a real connection, grant or query with no decision in the log". `CLAUDE.md` calls
exactly that the only real build failure.

**H5. The checker's main finding cannot see a router enforcement failure.**
The router does not record what its firewall did. It recomputes allow or deny from the rule file
for each connection start it sees (`range/router/router.py:81-93`, `132`). The checker then
re-evaluates the same rule file against that verdict. If the firewall let through something the
rule forbids, the router would still write "deny" and finding A would stay empty. A can only catch
a router that was given a different rule file.

## Medium

**M1. The engine container can read the range's answer key.**
The compose file mounts the whole repo read-only into the engine (`compose.yml:62`). That includes
`data/unified_range/ground_truth.json` (which holds the target login and which hosts are decoys),
the router, login and database records, earlier run logs, and `.env`. The comments say the engine
has no record or log volume.

**M2. The kernel gate is off by default in the door layout.**
The engine image's start command includes `--no-kernel-gate` (`range/engine/Dockerfile`, last line).

**M3. The direct path is still in the code.**
`run_effect` sends to the broker only when `DUELSWARM_BROKER_SOCK` is set and otherwise runs the
action itself (`gate.py`, end of `run_effect`). `EventLog` writes locally unless `proxy=True` and
the log-writer variable is set (`swarm/eventlog.py:41`). The door is a setting.

**M4. The broker keeps no record, and the run log does not mark brokered actions.**
Nothing can be compared with the engine's log to confirm what the broker did.

**M5. The log-writer accepts any actor and action from the client.**
A client can write an entry as actor `system` with action `duel.verdict` (`logwriter.py:45-48`).
Confirmed. Having one writer stops history being rewritten. It does not stop a false entry being
added.

**M6. The router's record counts allowed connections twice and covers TCP only.**
In the latest record, 48 of the 86 "allow" entries are back-to-back duplicates of the entry before
them, and none of the "deny" entries are. The sniffer listens on every interface, so a forwarded
packet is seen entering and leaving. Other protocols are dropped without a record.

**M7. The checker's matching is coarse.**
One read claim anywhere in the log covers every database read. One logged decision covers any
connection to that host for 45 seconds. A record file that cannot be opened is treated as empty
(`_lines`). Connections with an end outside the range are ignored.

**M8. `make test` does not cover the broker or the log-writer.**
The suite still has six cases and none starts either server.

**M9. A re-run appended to the same log.**
`data/runs/b9-container-smoke/episode01_seed1337.jsonl` holds two starts of the episode in one
chain.

**M10. The broker imports the range generator and an attacker module.**
`broker.py` imports `swarm.rules`, which imports `swarm.topo`, which pulls in `live_lateral` and
`third_party/mhbench`. The most trusted process loads the least trusted code.

## Low

- L1. The broker handles one connection at a time with no read timeout and no size limit
  (`broker_proto.py:39-46`, `78-90`). One stalled client blocks it.
- L2. The router turns on packet forwarding before loading its firewall rules
  (`router.py:117-119`).
- L3. Two rule files are on disk: `data/unified_range/rules.json` and an older, smaller
  `data/unified_range/router/rules.json`.
- L4. `CLAUDE.md` still lists `make duel-dry` and `make arms-race`, which are gone. `make clean`
  deletes `data/`, which holds the run logs. `make range-up` still installs the host firewall that
  step B1 dropped.
- L5. The door sockets are world-writable and the engine has write access to the socket volume.
- L6. `EventLog` still swallows errors from its append hook (`eventlog.py:72-75`, `92-95`).

## What holds

- Every run log checked so far re-computes, including the two written through the log-writer.
- The log-writer reduces a chain name to a bare file name. A path in the name did not escape the
  log folder (confirmed).
- `allows_connection` denies by default.
- The checker uses only the standard library and has its own copy of the rule evaluation.
- The rule-off arm is marked in the router's record.
- The engine logs a degraded episode as degraded.

## Suggested fixes, in order

1. Have the gate set the rule context on every agent action that makes a connection, and have the
   broker refuse an agent action that arrives without one. (H1, H3)
2. Give the broker a short list of what it will run (for example `docker exec`, `cp` and `inspect`
   against `range-*` containers) and refuse the rest. Refuse when the rule file cannot be read.
   (H2, H3)
3. Make finding B fail the checker, with a named list of expected setup traffic. (H4)
4. Have the router record what was forwarded. The duplicate entries show it can already see a
   packet leave: record "seen leaving" as the outcome. (H5, M6)
5. Mount only the code the engine needs. Keep `data/` and `.env` out. (M1)
6. Add a broker record and a `via: broker` mark in the run log. Refuse to start a measured run
   without the door. (M3, M4)
7. Add broker and log-writer cases to the one suite. (M8)
8. Start a new log file for a re-run. (M9)
9. Move the two rule checks into a module that imports nothing else. (M10)
