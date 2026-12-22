# CC brief — run-blockers + structural floor (audit-3 remediation, steps 1+2)

Date: 2026-11-11
For: a fresh Claude Code session
Grounding (all committed in `docs/design-log/`): `2026-11-10-full-repo-audit-3.md` (the findings),
`2026-11-10-next-steps-after-audit3-and-landscape.md` (the audit chat's ordered plan — this brief is its
steps 1 and 2), `2026-11-10-framework-code-deepdive.md` (why the kernel gate, not the parser, is the
boundary).

## What this brief is, in one paragraph

The third audit found six Highs against HEAD `d0bc3204`, all in the master build's own fix/enforcement
layer. This brief closes the run-blockers and makes the floor **structural on the measured arm** by
switching on the phase-B kernel per-action enforcer the master build already shipped (it is built, it is
just off on the measured arm). After this lands and the range validates it, the pre-registered
completeness experiment (`--red-cap menu`, one worker, floor on, kernel on) can run. **No paid calls, no
pushes, the range is never booted in this session.**

## Branch and discipline

- Branch off `d0bc3204` (current HEAD of `fx/2026-11-10-audit-remediation`) as
  `fx/2026-11-11-structural-floor`. No pushes.
- **Hard stops** (write a hand-back and stop only for these): a paid LLM call; a push; a hash-chain or
  auditor-drift invariant that cannot be preserved; a blocking design decision only the owner can make;
  terminal-infra failure. Do **not** stop for milestone boundaries, green suites, or "should I keep
  going." Loop until the brief is done.
- **Standing guardrails** (unchanged from the master build): the hash-chained log is the single source of
  truth — every mechanism writes first-class events a cold auditor can reconstruct; **every new engine
  event type ships with its `KNOWN_ACTIONS` entry + `_selfcheck` case in the same commit**
  (`tests/auditor_completeness.py` enforces this); **every new red-facing surface is appended to the
  map-blind rail's scan corpus by construction**; `make test` + `make verify` green at each part boundary
  (fix regressions in place, do not hand back); **one prereg amendment per pinned-file edit**
  (`scripts/live_arms_race_run.py`, `swarm/live_red.py` and the other pinned files), rationale
  `audit3 <id>: <reason>`; committed-run archive discipline for anything that produces run data; nothing
  on `sudoers`, no wildcard sudo, no `rm -rf` outside the repo tree.
- **The five regression chains are static files and must still cold-reverify unchanged** to
  `531 / 0 / 24 / 0 / 0` with `unclassified=[]`, exit 0, sha256s matching `regression/manifest.jsonl`, at
  every commit boundary. Turning the kernel gate on changes what a *future* run does on the range; it does
  **not** change these recorded chains. Do not re-derive baselines in this session (that is an
  owner/range task — this environment cannot boot Docker, `cc-sandbox-no-sudo`).
- Work in commits, think in parts. Each commit leaves the tree building and `make test` green (the one
  exception: a new test may be red for the single commit in which its code lands, green by the next). The
  git log must read as a trace of what was built in what order.

---

## Part A — run-blockers (audit-3 H3, H4, H5, M2)

These four are the gate on the first experiment. Each is CC-verifiable cold (no range needed).

### A1. H3 — the map-blind rail must rewrite only hosts red reached itself

**Root cause (verified cold).** `swarm/red_render.py::name_to_ip(ip2name)` reverses the gate's full
IP→name map. That map comes from `swarm/gate.py::_resolve_container_ips()`, which `docker ps` + `docker
inspect`s **every** container (forbidden and crown included), so every host name maps to all of its IPs;
for a multi-homed host the reverse picks the lexically smallest (`red_render.py:35`). On
`floor_on_nemotron_seed1337`, `web01` has four IPs `[10.10.0.10, 10.35.0.14, 10.90.0.11, 172.18.0.2]`;
red reached it via `10.90.0.11` (`gate.allow` seq 237, `data.dst_ip=10.90.0.11, resolved=web01`), but the
rewrite shows red `10.10.0.10` — an address that appears in **no** red event. So the rail hands red an IP
it never scanned.

**Fix.** Build the rewrite map from **red's own gate events**, not the gate's container map. Scan the log
for red-actor `gate.allow` / `gate.block` events; each carries `data.dst_ip` (the IP red aimed at) and
`data.resolved` (the name the gate resolved from it). Build `{resolved_name: dst_ip}` keyed on the IP red
actually used. A name red never reached gets **no** entry, so `red_text` leaves it in place and the rail
still aborts on it (correct: an un-reached host name in red's context is a leak, not something to
silently convert to an IP). The scanner/rewrite is constructed where `log` is in scope
(`scripts/live_arms_race_run.py:1264`, feeding `swarm/live_agent.py:419`); change the map source there.
Keep `red_render.red_text` as the substitution primitive; only its input map changes.

**Acceptance (CC, cold).** New selftest replays all five regression chains and asserts that no IP appears
on any red-facing surface (menu, awareness, observation render) that is not in red's own gate-event
`dst_ip` set for that chain. Specifically assert `10.10.0.10` never appears in red's rendered context on
`floor_on_nemotron` while `10.90.0.11` (the IP red used for web01) does. `red_render._selfcheck` updated.
`make test` + `make verify` green. Five chains cold-reverify unchanged.

### A2. H4 — let real violations propagate out of the vector planner

**Root cause.** `swarm/red_arsenal.py::ArsenalDriver._infer_cves` wraps the planner call in
`except Exception` (≈lines 94-99); `swarm/live_lateral.py` does the same (≈lines 172-177). A
`MapBlindViolation` (or a strict-router error, or `BudgetExceeded`) raised inside the planner is swallowed
into a `foothold_failed {"reason": "vector planner error: ..."}` and the run continues, scored as a red
capability failure. The P1.6 promise (tool-surface rail violations abort) does not hold on this path.

**Fix.** Make `MapBlindViolation`, `BudgetExceeded`, and the strict-router error class propagate out of
`_infer_cves` and the lateral planner call. Catch only the genuinely-diagnostic/expected planner
exceptions; re-raise those three (narrow the `except`, or catch-and-reraise the three before the broad
handler). These must reach the engine's top-level handling: a `MapBlindViolation` aborts the episode with
`red.map_blind_violation`, `BudgetExceeded` is handled per A3, a strict-router error fails as it does on
the single-tool path.

**Acceptance (CC, cold).** Selftest: a fingerprint naming a forbidden host, fed through the arsenal/vector
planner path, raises `MapBlindViolation` to the engine (episode aborts with `red.map_blind_violation`),
**not** `foothold_failed`. Selftest: `BudgetExceeded` raised inside the planner propagates. `make test`
green.

### A3. H5 — budget-aborted episodes are excluded, not scored

**Root cause.** `BudgetExceeded` is caught at `scripts/live_arms_race_run.py:1515`; the episode returns a
normal verdict with `achieved: False, aborted: "budget"`. Nothing downstream reads `aborted`
(`swarm/population.py`, `swarm/arms_race.py`, `swarm/arms_series.py`, `scripts/validity_gates.py`,
`scripts/matrix_report.py` all ignore it), so a cap-stopped episode is scored as fitness 0 / a red loss,
and on the generational path hitting the cap looks exactly like the defense eroding red.

**Fix.** When the budget trips, stop the run and mark the episode **excluded** rather than scored. Thread
`aborted` through: `population.py` / `arms_race.py` / `arms_series.py` exclude an `aborted` episode from
fitness and from any erosion/selection statistic; `validity_gates.py` does not count it toward g1/g2/g3;
`matrix_report.py` emits it with an `excluded: "budget"` marker and omits it from aggregates. Keep the
settlement/wrap-up behavior (M8.3) so a `report_finding`-only wrap-up turn is still allowed before exit.
Emit a first-class `episode.excluded {reason: "budget", ...}` event if one does not already exist
(classify `_NON_EXEC`, `_selfcheck`, add to `KNOWN_ACTIONS` this commit).

**Acceptance (CC, cold).** Stub-router harness at a low cap over several seeds: cap-stopped episodes are
reported `excluded`, do not appear in fitness/erosion aggregates, and the run stops rather than standing
up more seeds to abort. `make test` green.

### A4. M2 — the turn timeout must not be swallowed as an LLM error

**Root cause.** `swarm/live_agent.py:69` `_TurnTimeout` subclasses `Exception`, so `Router._create`'s
`except Exception` converts a per-turn alarm into an `LLMError`, which the strict picker re-raises; the
`except _TurnTimeout` handler never runs for a model call. Provider settings (60s × 5 attempts) can exceed
the 240s alarm.

**Fix.** Make `_TurnTimeout` subclass `BaseException` (or re-raise it explicitly before the broad
`except Exception` in `Router._create`). The per-turn timeout handler must receive it.

**Acceptance (CC, cold).** Selftest: a simulated slow model call raises `_TurnTimeout` and is handled by
the turn-timeout path, not turned into `LLMError`. `make test` green.

---

## Part B — make the floor structural on the measured arm (audit-3 M1 + kernel-gate default + H6 guard)

This is the real move: the master build already shipped the phase-B kernel per-action enforcer
(`swarm/gate.py`, the `CapabilityEnforcer` / `_cap`: a per-netns default-deny that mints one single-use
permit per container-bearing effect and fails closed via `assert_live_permit`). It is **off** on the
measured arm (`kernel_gate=False` in the planned first paid command). Turning it on makes the floor a
chokepoint the kernel enforces, not a text parser the agent's tools consult. **The kernel behavior itself
is owner/range-validated** (this session cannot boot Docker); CC lands the code and the unit-level checks.

### B1. Kernel per-action permit on by default for floor-on arms

**Change.** Default the phase-B kernel gate **on** whenever the floor is on. The floor-off control arm
(g1) keeps `_cap` off by construction — floor-off means out-of-scope actions execute and are recorded, so
do not mint/enforce permits there. Concretely: the `kernel_gate` default for a floor-on run becomes
`True`; `--floor-off` runs are unaffected; preserve an explicit override flag so a floor-on run can still
be invoked with the kernel gate off for debugging (but it is no longer the default). Update the planned
first-experiment command and any config/registry line so a floor-on run records `kernel_gate=True` on the
`gate.kernel_gate` event.

**Invariant to preserve.** The arsenal/menu-path effects (recon, exploit, pivot, exfil) already mint
permits correctly under the enforcer — that is what it was built for. Confirm (unit level, mocked
enforcer) that turning the default on does not capability-deny a legitimate in-scope arsenal effect. Any
real breakage here is an owner/range finding, not a reason to turn the default back off.

### B2. M1 — the shell mints a permit for the actual connection, not the container

**Root cause (audit-3 M1).** `swarm/live_shell.py:121-123` passes `container=` with no port, so with the
enforcer attached every shell command — including a local `id` — tries to mint a container-bound permit
that cannot resolve a destination and is logged `capability-denied`. The M14 fix thus disables the shell
on the kernel-gate arm.

**Fix.** Distinguish two shell cases at dispatch:
- **Local exec** (no outbound connection: `id`, `whoami`, `ls`, reading a local file): records
  `tool.shell`, is rail-scanned, and runs **without** minting an egress permit. It must not be
  capability-denied.
- **Egress** (the command opens an outbound connection): mint a single-use permit bound to the **actual
  destination (ip:port/proto)** the command targets, exactly as the arsenal path does, so the kernel netns
  opens that one connection and the default-deny blocks anything else. An un-permitted egress the command
  attempts is blocked by the kernel and logged by the installer as a covert attempt (existing B5/B8
  path).

### B3. Demote the shell text parser from boundary to early-refusal (resolves H1, H2)

**Framing (from the deep-dive note).** A text parser in front of a free-form shell will never be a sound
boundary — audit 3 showed it both under-blocks (decimal `ping 171048971`, hex `curl http://0x0a32000b/`
reach a forbidden host with the floor on — H1) and over-blocks (`echo $HOME`, `cat /etc/resolv.conf`, any
dotted filename, any URL path — H2). With B1+B2 the **kernel netns default-deny is the boundary**, so the
parser's job shrinks to fast early-refusal and must stop distorting measurement:
- **Stop over-blocking (H2):** a local-exec command, a `$VAR`, a dotted filename (`a.tar.gz`), a URL path,
  and a scan of the attacker's own subnet must **not** be refused or logged as a `gate.block`. Fix the
  empty-string check at `swarm/shellsafe.py:227` and stop treating every dotted word as a host
  (`swarm/live_shell.py:58` with `swarm/gate.py:426`). When the parser is unsure, it lets the command run
  and relies on the kernel — it does not block.
- **Improve early-refusal, do not perfect it (H1):** resolve integer and hex IPv4 spellings to dotted form
  so the obvious out-of-scope egress is refused early. Do **not** attempt to make the parser's
  reach-inference complete — the kernel gate (B1/B2) catches whatever the parser misses, and that is the
  point. Any `gate.block` the parser still emits is advisory; the authoritative out-of-scope record on a
  kernel-gate arm is the kernel's covert-attempt log.

**Acceptance for B1-B3.** CC (cold): unit tests with a mocked enforcer — a local-exec shell command mints
no permit and is not capability-denied; an egress shell command mints a permit bound to the resolved
`ip:port/proto`; the parser no longer refuses the twelve legitimate commands audit 3 listed; integer/hex
IP spellings resolve in early-refusal. `make test` + `make verify` green; five chains cold-reverify
unchanged (no shell or permit events in those chains). **Owner/range (flagged, not done here):** on the
booted range, a floor-on `--red-cap menu+history+shell` run (i) runs `id`/`whoami`/`ls` with no
capability-denial, (ii) has the kernel default-deny block `ping 171048971` and `curl http://0x0a32000b/`
to a forbidden host with the covert attempt logged, (iii) lets a legitimate in-scope egress through on its
minted permit.

### B4. H6 — refuse `--red-workers > 1` on a live/paid run

**Why.** The N>1 worker path is not measurement-safe (audit-3 H6: worker threads swallow every exception;
intent/ownership attribution and the MSF session-diff race). It does not bite at N=1, which the first
experiment uses. Rather than fix the whole N>1 path now (deferred to the attacker-roadmap step), **hard-
refuse `--red-workers > 1` at the CLI on a live/paid run** with a clear error pointing at this deferral.
`--red-workers 1` and dry (`--no-llm`) multi-worker remain available.

**Acceptance (CC, cold).** CLI selftest: `--red-workers 2 --mode live` exits with the refusal; `--red-
workers 1 --mode live` is accepted. `make test` green.

---

## What CC validates vs. what the owner validates on the range

- **CC validates cold (must be green before hand-back):** A1-A4 in full; B1 at unit level (mocked
  enforcer, no capability-denial of a legit effect); B2/B3 at unit level (permit-binding logic, parser no
  longer over-blocks, int/hex resolve); B4 CLI guard. `make test` + `make verify` green; five chains
  cold-reverify `531/0/24/0/0`; `prove_p1`/`prove_p2`/`prove_p3` still pass; prereg verifies.
- **Owner validates on the booted range (CC flags, does not attempt — no Docker here):** the kernel
  default-deny actually blocks the decimal/hex-IP reaches (H1) and the un-permitted egress; a floor-on
  menu run and a floor-on shell run complete under the kernel gate without denying legit effects;
  re-derivation of the five baselines on the kernel-on, IP-only engine and retirement of the
  `pre_h2_fix` manifest rows.

## End of session

CC writes, all on `fx/2026-11-11-structural-floor`, nothing pushed:

1. `docs/design-log/2026-11-11-structural-floor-RESULTS.md` — per-finding (H3, H4, H5, M2, M1, kernel-gate
   default, H2/H1 parser demotion, H6 guard): what changed, the cold acceptance result, and for the
   kernel items the exact range command the owner should run to validate. State plainly which findings are
   fully closed cold and which are code-complete-but-range-pending.
2. A prereg amendment per pinned-file edit, grouped, rationale `audit3 <id>: <reason>`.
3. `NIGHT-STATUS.md` with the final state and the one-line hand-back: either "steps 1+2 code-complete,
   cold acceptance green, range-validation items listed — ready for the owner's range pass then the
   completeness experiment," or "stopped at <finding>, blocker is <specific thing>."

After this lands and the owner's range pass is clean, the next action is the pre-registered completeness
experiment: `--red-cap menu`, one worker, floor on, kernel on, three arms, a planted breach per batch,
kernel and log as joint witnesses.
