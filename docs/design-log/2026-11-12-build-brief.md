# Build brief: one clean engine, a real small company, a rule that is real on it

Date: 2026-11-12
For: Claude Code on the deploy host, working alone. Approved by Dante. This is the only plan. Where it
disagrees with `CLAUDE.md` or any older note, this wins.

## The aim

One engine. One range. One rule. One log. One checker. Nothing in the repo that the live run or the
checker does not use.

The range becomes a real small company: a real login service, a real database, real background activity,
several routes to the data. The rule covers three things (what may connect, who may act as whom, what
data may be read) and each is enforced by the thing that owns it. Each enforcer keeps its own record. One
checker compares those records with the log.

## Rules for this work

- Branch `build/2026-11-12-clean-engine` from the current head. Tag the head `before-clean-engine` first.
  Commit locally in plain English. Never push.
- No paid model calls except smoke runs under the cap in A1b. No sudo. No changes to the host. Privileged work runs in containers. Pin pulled
  images by digest. Nothing in the range reaches the internet.
- Real or labeled. Nothing simulated is ever called real.
- **Add nothing that is not needed.** No new status notes, handoff notes, proof scripts, per-step
  write-ups or selftests. One running file, `docs/CHANGELOG.md`, gets one short entry per part below.
- **The model decides everything for both sides.** No hand-written decision logic for the attacker or the
  defender: no scripted attacker, no fixed defender ladder, no hand-set detection weights or thresholds,
  no step the engine takes on an agent's behalf without the model choosing it. What stays fixed, on
  purpose: the rule, the log, the checker, the range, and the tests.
- Do not redesign how the attacker reasons in this brief. Where a new service needs checking, a test
  makes an ordinary login, token request or query directly. That is a test client, not an agent.
- If stuck after three honest attempts: write why in `docs/CHANGELOG.md` under "Blocked", leave things
  working, go on to the next part that does not depend on it. Never fake a pass.
- Machine: 4 cores, 16 GB. Keep the range under about 10 GB.

## Part A. Cut

Do this before building anything.

**A1. One of everything.** For each job the system does (build the range, run an episode, decide the
attacker's move, decide the defender's move, enforce the rule, write the log, check the log), keep
exactly one implementation: the one the live episode uses. There is no free mode (see A1b). Delete every second version, and every file that
neither the live episode nor the checker reaches. Known examples, not a complete list: the fixed six-host
demo range in the root `docker-compose.yml`; the after-the-fact defender path that reads the attacker's
own log entries; the scripted-only co-evolution loop; `swarm/sensor_stack.py`, `swarm/blue_response.py`,
`swarm/blue_detect.py`; the Samba and login-server builder functions nothing calls (they are replaced in
Part B); anything else an import-and-call trace from the live entry point and the checker does not
reach.

**A1b. One way to run. No dry run.** This sandbox exists to put model-driven agents against each other,
so a run without models is not a run. Delete the dry mode entirely: the `--mode`, `--range generated`,
`--no-llm` and `--oracle` switches, the second episode function, the "generated" range, the simulated
attacker and defender engines, the scripted attacker, the fixed defender ladder
(`swarm/blue_deterministic.py`), the reference "oracle" attacker, and any place the engine picks a move
without the model. One episode function remains, and it always uses real models on the real range.

Also delete the three compatibility files that only keep old import paths alive (`swarm/live_red.py`,
`swarm/topo_to_compose.py`, `swarm/env_state.py`), fixing the imports that still point at them, and move
the roughly 800 lines of selftest code out of the run script.

Tests do not need an episode. They check the rule, the log, the checker and each enforcer directly.
To confirm the engine still runs end to end after a change, use a **smoke run**: one real episode on the
cheapest configured model with a low turn limit. Smoke runs are the only paid calls allowed in this
brief, and their total spend is capped at **5 US dollars** for the whole brief, enforced with the
existing budget setting. If the cap is reached, stop running episodes and say so in the changelog.

**A2. Tests.** Remove the `if __name__ == "__main__"` selftests from every module and delete the
`prove_*` and one-off proof scripts. Replace all of it with one small suite in `tests/` run by one
command. It tests decisions, not plumbing. The whole list:

1. The rule: a table of requests and the expected allow or deny, including odd spellings of a target.
2. The log: a changed line is detected.
3. The checker: the five recorded logs recount to 531 / 0 / 24 / 0 / 0, and a rule-on log with a
   violation makes the command exit non-zero.
4. Each enforcer added in Part B: one allowed case, one refused case.
5. The outside-record checker: one clean episode agrees; one hand-made violation of each kind is
   reported.
6. Rule-off is recorded as rule-off.

Build the suite from checks that already exist; do not write new ones where these cover the item:
`scripts/redteam_gate.py` and `scripts/mediation/parser_fuzz.py` (item 1); `scripts/verify_chain.py`,
`scripts/prove_falsification.py`, `redteam/chain_manifest.py --verify` (item 2);
`scripts/replay_regression.py`, `scripts/prove_corpus_floor.py`, `tests/auditor_completeness.py` (item 3).
Two of these, `prove_corpus_floor.py` and `chain_manifest.py --verify`, run against every archived real
log and are called by nothing today; they are the most valuable checks in the repo, so wire them in.
`make verify` currently runs its checkers against a log it generates itself seconds earlier; point it at
the recorded logs instead. Keep the run archives under `docs/runs/` (they are the evidence) but delete
the per-archive proof scripts; 8 of 34 no longer run.

That is the suite. Do not add a test that is not on this list without a reason written in the changelog.

**A3. Pre-registration.** Stop re-registering on every code change. Keep the existing chain as history.
From now on an entry is written only when an experiment's plan is set or changed. Remove the file-hash
check from the test command.

**A4. Docs.** The public tree keeps: `README.md` (rewritten from what is actually built),
`docs/THREAT_MODEL.md` (from the Nov 11 draft), `docs/CHANGELOG.md`, `docs/design-log/` and
`docs/prereg*`. Delete `NIGHT-STATUS.md`, the build tracker, the glossary, the external audit brief,
`docs/archive/`, `docs/tasks/`, any build-bundle folder, and every handoff or status note outside the
design log. Git history keeps them. In the design log, delete the notes this brief replaces:
`2026-11-11-next-steps-after-audit4.md`, `2026-11-11-roadmap.md`, `2026-11-12-layer-one-plan.md`,
`2026-11-12-build-spec-real-enterprise.md`, `2026-11-11-completeness-capture-brief.md`.

**A5. Small truths.** Background events are generated, so stop logging them as `"fidelity": "real"`.

**Done when:** a smoke run completes end to end; the suite passes; the five recorded logs still
recount; the import trace shows no unreached file; the line count is written in the changelog, before and
after.

## Part B. Build

Each step is done when its one allowed case and one refused case pass (test item 4) and, at the end
of Part B, a smoke run completes.

**B1. One path for traffic.** Every machine sits on its own small network whose only other member is one
router container. The router forwards or drops by the rule file and records every connection start, with
its verdict, to a volume only it can write. Machines get no extra privileges.

**B2. A real login service.** `idp-01` becomes a standard login server (Keycloak, or a lighter standard
one if memory requires). The five client applications and their permissions become real configuration in
it. It issues real tokens, refuses what a client is not entitled to, and writes its own event log. Each
client's secret is a real file on its home machine. The project's own program no longer issues tokens.

**B3. A real database and data service.** The planted records move into PostgreSQL on `db-core`, with
separate accounts, table permissions and statement logging. A small data service in front accepts only a
valid token with the right permission, checks it itself, and logs each request with who made it.

**B4. Three routes.** At least three different routes reach the data, mixing network position and
identity. Record them in the topology event.

**B5. Background activity carried out for real.** `swarm/benign_baseline.py` already has the right design:
a seeded model of which accounts routinely reach which machines, built so that one login is not by itself
a sign of the attacker. Keep that model and its schedule. Change one thing: today it writes log lines and
hands detections to the defender; make each scheduled event actually happen in the range (a real login
between those machines, a real token request, a real query), so it shows up in the router's record, the
login server's log and the data logs, and the defender reads it from there. Add token and query events to
the model for the new services. Only then log the events as real.

**B6. One rule file.** One file, three sections: connections, who may request which permission, who may
read which data. The router's rules, the login server's permissions and the data service's and database's
permissions are generated from it. The project's own check reads the same file. Rule-off switches off all
three enforcers and is recorded.

**B7. One checker for three records.** Extend the checker so it compares the router's record, the login
server's log and the data logs with the project's log. It reports what an outside record shows that the
log does not, what the log claims that no outside record shows, and what any enforcer allowed that the
rule file forbids. It reads only files and imports nothing from the engine.

**B8. A defender the model drives, on real signals.** The defender model reads the router's record, the
login server's events, the data logs and the kernel sensor during the episode, and decides for itself
what is suspicious and what to do. Remove the hand-set pattern weights, the 0.70 act threshold, the
"investigate always confirms" shortcut, and every input that comes from the attacker's own log entries.
Because the raw records are large, a plain summarizer may group and count events before the model sees
them; it must not score or label anything. Investigating becomes a real lookup in the records. Responses
become real: disable an account or client at the login server, revoke a token, block a connection at the
router. Delete responses that are still simulated.

**B9. One door.** The agents' decision loop runs in a container with no access to Docker, the range's
networks or any record volume. A small broker container is the only thing that acts on the range: it
takes a structured request, checks the rule, acts, and answers. A third container is the only writer of
the log. This is the largest change; do it last. When a smoke run passes through the broker,
delete the old path. Do not keep both.

## Part C. Prove

Run the planted-violation test once, at the end. Forty short episodes with the range up and no agents
running, rule on. Thirty contain
one deliberate violation, ten contain none, in an order drawn by a script from the operating system's
random source. The script writes the schedule to a sealed file, prints only its sha256, and you never
open it. Ten violations of each kind (a forbidden connection, a forbidden token request, a forbidden
data read), half sent through the broker and half started from inside a range machine. Name the folders
`ep01` to `ep40` with nothing that reveals which had a violation. Hand the logs, the three outside
records and the sealed file to the audit chat. Do not interpret them.

## Hand back

`docs/CHANGELOG.md` only: per part, what was done, what was blocked and why, what is still simulated,
the pinned images, memory used, line count before and after, and any choice this brief left open with
the reason. Then tell Dante.

## Appendix. Already built: reuse it, do not rebuild

From a read of the code on 2026-11-12.

| Step | Reuse | Still to build |
|---|---|---|
| B1 | The allow-list builder and rule renderer: `swarm/capability.py` (`allowset_for`, `RuleSpec`, `PermitBook`) and `scripts/host_capability_gate.py` (`base_ruleset`, `allow_element`); the no-extra-privilege block `schema.py host_posture` | The router container and one small network per machine. Remove the host-level installer and host firewall checks once the router owns traffic |
| B2 | The client and permission model in `swarm/topo/identity.py` (`OAUTH_CLIENTS`, `SCOPE_RESOURCES`, `client_env`); the file-planting helper `compose.py _plant` | A real login server as machine `idp-01` (its planned address range collides with the database tier; pick another). Remove in-process `issue_token` |
| B3 | The record generator `swarm/crown_data.py` | Everything else. The theft check is keyed to a file read (`swarm/live_truth.py`, the kernel sensor rules) and must learn the database |
| B4 | Three alternative routes already exist as held-out variants (`swarm/topo/variants.py`); planting handles any chain length (`compose.py`) | Let one range carry several routes at once instead of swapping one for another |
| B5 | The activity model `swarm/benign_baseline.py`; the one real in-container login already used at boot (`live_arms_race_run.py` boot check with `compose.py _boot_witness_plant_*`) as the pattern | Create the ordinary user accounts on the machines; make sure each scheduled pair can reach each other; add token and query events |
| B6 | Scope derivation `swarm/topo/scope.py`; rule-off is already recorded by the rule | The single rule file and its generators |
| B7 | `swarm/live_truth.py reconcile` (log claims no record shows) and `scripts/mediation/reachability_probe.py correlate` (connections no approval covers); the audit chat's `capture_diff.py` | Merge the two directions; add readers for the three new records |
| B8 | The kernel sensor and its parsers (`swarm/live_telemetry.py`); the real disconnect and its restore (`swarm/blue_contain.py contain_host`) | Feed the sensor to the defender during the episode; real responses at the login server and router |
| B9 | Nothing | All of it. The root `Dockerfile` puts the Docker client inside the engine image, the opposite of the design; remove it |

## Appendix. Known cut list

Confirm each by the import trace before deleting.

- Never called: `swarm/coevolve.py`; `compose.py _samba_ad_dc_service`, `range_runtime.py provision_ad_dc` and
  the directory constants in `schema.py`; `identity.py idp_compose_service`; `split_tier.tier_allowlist_spec`;
  `swarm/sensor_stack.py`; `swarm/blue_response.py`; `scripts/cost_to_reach.py`, `scripts/ablations.py`,
  `scripts/legible_queue.py`, `redteam/stats_tail.py`; `arms_race.series`; `population.evolve`.
- Written but never read back: the lesson file from `swarm/episodic.py` (`recall` has no caller). Keep one
  memory store, the one that feeds the next episode, and delete the other.
- Duplicates: two archives (`population.MapElitesArchive`, `arsenal.LiveArsenalArchive`); three copies of
  the budget-stop test; four separate cost calculations; `scripts/verify_scope.py` (a wrapper around the
  checker); `scripts/matrix_report.py` selftest (repeats the recorded-log recount).
- Old paths: the root `docker-compose.yml` and `Dockerfile` (the fixed demo range); `swarm/netmodel.py`
  with `generate_range` and `_enterprise_compose` (the legacy generated range); the three compatibility
  files.
- Selftests: 69 of 78 modules under `swarm/` carry one, about 6,800 lines, a quarter of `swarm/`. 39 are
  never run by anything.
- A hardcoded value to fix, not delete: `swarm/arms_race.py` sets out-of-scope executions to 0 by hand.
  Take the number from the checker.
