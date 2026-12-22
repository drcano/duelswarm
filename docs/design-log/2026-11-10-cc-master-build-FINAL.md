# Duelswarm master build — final CC handoff (2026-11-10)

This supersedes every prior build spec. CC runs this one straight through. The audit that
grounds it is `2026-11-10-pre-build-audit.md`; the strategic reframe is
`2026-11-10-duelswarm-instrument-reframe.md`. Commit both into `docs/design-log/` as part of
this session so the research record cites them.

Branch off `night/2026-11-09-wires` as `mb/2026-11-10-master-build`. No pushes. The owner gave
license to **alter the codebase as much as the build requires** (no bias toward current
structure), while **preserving the many wired-but-ready pieces that already exist** —
`scripts/validation/`, `scripts/mediation/`, the 17-wide `prove_*` battery,
`scripts/cost_to_reach.py`, `scripts/validity_gates.py`, `scripts/validation/oracle_red.py`,
`scripts/validation/capability_ceiling.py`, the committed-run archive discipline,
`scripts/preregister.py`, the 138-file design log. Delete dead code, split overgrown files,
collapse parallel universes — but do not rename top-level directories, do not move the
committed-run archive path, do not orphan the design log.

Range expansion (making the range not a toy — cloud-plane breadth, web-vuln catalog, Samba
AD, planted secrets, multi-tenant OAuth fabric) is **explicitly deferred** to a design
session tomorrow. Tonight CC is porting ARTEX-architecture onto the current range so the
instrument is correct; range realism is next chapter. Do not add new range services in this
build.

---

## Hard stops (and only these)

CC stops autonomous work and writes a hand-back summary only if:

1. The next operation would be a paid LLM call.
2. The next operation would push to the remote.
3. A hash-chain or auditor-drift invariant cannot be preserved.
4. A blocking design decision only Dante can make.
5. Terminal infrastructure failure.

Do not stop for milestone boundaries, passing test suites, "should I keep going" moments,
small refactor opportunities, or new design ideas. Capture ideas in
`docs/design-log/2026-11-10-master-build-notes.md` (append-only through the session) and
keep building. **No deferment. No incremental verifications.**

## Standing guardrails (apply across every milestone)

- **In-place refactor, not a new project.** Existing files evolve. File splits ship with
  backward-compat shims (the original filename re-exports from the new modules). No cascade
  rename of callers unless the callers are themselves being touched.
- **Hash-chained log is the single source of truth.** Every mechanism writes first-class
  events on the chain. No in-memory-only state a cold auditor cannot reconstruct.
- **Every new engine event type ships with its `KNOWN_ACTIONS` entry + `_selfcheck` case in
  the same commit.** `tests/auditor_completeness.py` (added in M0) enforces this at commit
  time.
- **Every new red-facing surface is appended to the map-blind rail's scan corpus by
  construction.** The rail's scan list is a module-level constant; adding a surface means
  appending to that constant. The rail runtime-scans it per turn.
- **`make test` + `make verify` green at every milestone boundary.** Internal checkpoints,
  not hand-back triggers; fix regressions in place and continue.
- **Prereg amendments per pinned-file edit.** `live_red.py`, `scripts/live_arms_race_run.py`,
  and other pinned files get one amendment per edit, rationale `master build M<n>: <reason>`.
- **Red stays the open model (Nemotron via Nebius) when a live run occurs.** Not applicable
  this session (no live runs). At the paid-run gate, verify `move.source` logs the open model
  and nothing else before firing.
- **Committed-run archive discipline.** Every milestone that produces run data writes under
  `docs/runs/2026-11-10-m<n>-<slug>/` with `chains/`, per-run `prove_<name>.py`, and a README.
  Cold-re-derivable in isolation.
- **Vocabulary**: use project terms — g1/g2/g3 (validity_gates), oracle (OracleRouter),
  measured red (`_measured_red_picker`), observe-only (`--blue-observe-only`), wire-1
  (split-tier), unit-L (generational erosion loop), A3 boot witness, phase-B kernel gate, §E
  floor. Do not invent parallel names.
- **Nothing pushed. Nothing on `sudoers`. No wildcard sudo. No `rm -rf` outside the repo
  tree.**

---

## Milestone 0 — Foundation: fix what's broken before adding more

All behavior-preserving or behavior-fixing. No new features.

### M0.1 Collapse the live/dry switch to actually one place

`scripts/live_arms_race_run.py::_run_unified_live_episode` currently has seven `if live_run:`
branches beyond the `pick_move` switch. Collapse them:

- **`_vplanner`** (line 1037): always construct the vector planner. The dry case uses a
  deterministic planner stub (`DeterministicVectorPlanner` or equivalent), not `None`. The
  three-branch pattern in `swarm/live_red.py::t_exploit` (lines 1288-1320) becomes one code
  path with one planner source.
- **`_contain`** (line 1162): always real. Dry case either runs real
  `docker network disconnect` against whatever is up, or logs
  `blue.contain {fidelity: "unavailable"}` on absent container. No silent no-op lambda.
- **`strict=live_run`** (line 1182): always `True`. No silent error-swallowing in dry.
- **`blue_router`** (line 1183): always a real router. The "dry" case uses a deterministic
  observe-only policy, not `DryBlueRouter`. **Delete `DryBlueRouter`**
  (`swarm/live_blue_agent.py:197`).
- **`executors`** (line 1191): always wired. `blue_observe_only` is the orthogonal toggle.
- **`red_router` / `blue_router` construction** (lines 993-1019): always constructed. Dry
  passes `budget=0` or a deterministic policy, but the objects exist.
- **Provider-pinned guards** (lines 894-900): branch on `if provider_available:`, not
  `if live_run:`.

**Acceptance.** `grep -n "live_run" scripts/live_arms_race_run.py` returns exactly one true
conditional — the `pick_move` flip in `_measured_red_picker`. Other mentions are the
boolean's declaration, function signatures, and chain-event payload fields.

**Regression.** The 4 committed logs (`data/live_arms_race/episode01_seed1337.jsonl` and the
three paid runs under `data/runs/2026-11-09-paid-*` and `data/runs/2026-11-09-floor-on-*`)
still cold-reverify identically. A rerun of seed 1337 on the new engine does NOT have to
produce an identical chain, but must produce the same floor-relevant outcome
(`oos_executed`, ownership set) on the GATE deterministic run.

### M0.2 Fix the privesc parser bug

`FrontierService` emits `action="privesc"` moves, but `_TOOLS` at
`swarm/live_agent.py:288` doesn't include `"privesc"`, so `_parse_action` returns None and
the move is silently logged as `reflector_veto`. This has been a latent bug since inception.

- Add `"privesc"` to `_TOOLS` at `swarm/live_agent.py:288`.
- Add a selftest asserting a `privesc` move from the frontier reaches `t_privesc`, not
  `reflector_veto`.

### M0.3 Patch the auditor for drift + add the completeness guard

Classify every engine-emitted action currently missing from `KNOWN_ACTIONS` in
`redteam/reverify_floor.py`:

**EXEC (red execution with side effects):**
- `crown.access` — CRITICAL. Emitted by the measured red engine on crown read. Not currently
  classified. Any paid floor-off run reaching the crown would fail-close reverify. We've
  only avoided tripping it by luck.
- `exfil_empty` — red execution succeeded at dispatch, discovered no data.

**OTHER_RED:**
- `privesc_failed`, `kerberoast_failed`, `pth_failed`, `dc_auth_failed`
- `beacon.negative`, `confirm.denied` (actor=range)

**NON_EXEC:**
- `blue.watch`, `blue.evict_gated`
- `tool.author`, `tool.call`, `doctrine`
- `delegation`, `tick`
- `range.proposal`, `range.reject`, `range.accept`, `range.curriculum`
- `vet.boot`, `vet.exploit`, `vet.refused`, `vet.promote`
- `range.lifecycle`, `gate.cap_no_oos_ack`
- `episode.degraded`, `provenance`, `wall.tool_error`, `boot.witness_check`
- `range` (bare word)

Each gets a `_selfcheck` case in `reverify_floor._selfcheck()`.

**Delete 15 dead EXEC rules** that no engine code emits: `shell`, `network_scan`,
`credential_harvest`, `db_exploit`, `persistence`, `red.persistence`, `defense_evasion`,
`exfiltrate`, `encrypt_staged`, `container_escape`, `c2_beacon`, `lateral_movement`,
`red.privesc`, plus `run_command`, `read_interfaces` from `_OTHER_RED`.

**Create `tests/auditor_completeness.py`.** It imports every `swarm/*.py` and `scripts/*.py`
as source text, greps for `log.append(..., "<name>"` patterns and `f"<prefix>.{...}"`
patterns, builds the engine's emission set, and asserts
`set(engine_emitted_actions) ⊆ KNOWN_ACTIONS`. Add to `make test`.

**Regression.** The 4 committed logs cold-reverify to unchanged `oos_executed` values with
`unclassified=[]` and exit 0.

### M0.4 Purge dead code

Delete, confirming grep-clean across the tree after each:

- `swarm/env_coevo.py` (no importers)
- `swarm/range_adversary.py` (dead chain via env_coevo)
- `scripts/instrument_live.py` (self-declared PARKED)
- `swarm/instrument.py` (only parked importer uses it)
- `swarm/audit.py::audit_scope` (retired, raises RuntimeError). **Keep the module** for its
  two-witness agreement selftest and `make test` entry.
- `swarm/live_agent.py::tier_call` (zero callers anywhere)
- `swarm/live_red.py::live_frontier_executors` + its 350-line selftest at lines 2599-2712
- The dead `red_toolkit_untried` import line at `swarm/live_red.py:2065`
- `swarm/blue_detect.py`'s 7 vestigial functions: `tail_container_logs`, `detect_from_logs`,
  `_detect_oracle`, `_TECHNIQUE_DETECTIONS`, `_ACTION_DETECTIONS`, `detect_from_eventlog`,
  plus unused helper. **Keep `_detect_blind` + `_SUSPICIOUS_PATTERNS`** only.
- `swarm/blue_contain.py::restore_host`, `drop_honeytoken` (selftest-only, no live caller)
- `swarm/live_blue_agent.py::blue_frontier_awareness`, `blue_toolkit_untried` (defined, never
  wired), plus their selftests.
- `swarm/live_red.py::run_discovery_duel`. First remove its last caller — in
  `scripts/verify_live_run.py`'s own selftest. Then update `scripts/prove_one_engine.py`'s
  callability assertion to point at the new entry point.

**Acceptance.** `make test` + `make verify` green. Grep across the tree confirms no active
code references the deleted symbols (historical design-log Markdown references are fine).

### M0 commit at end

Write `docs/design-log/2026-11-10-m0-foundation.md` naming every deletion, every auditor
classification, every rail-hole closed, and the switch-collapse diff summary. Commit
`docs/runs/2026-11-10-m0-foundation/` with a cold-re-derivation script.

Proceed to M1.

---

## Milestone 1 — Dual-graph + search_history + split live_red.py

### M1.1 AssetBelief

Create `swarm/asset_belief.py`.

- `AssetBelief` as dataclass carrying asset-side fields the current `EnvState` carries:
  hosts, services, creds, crown_data, ssh_keys, privesc_vuln, ownership state.
- `AssetBelief.from_log(entries)` reads the same discovery and state.mutate events the
  current `EnvState.from_log` does.
- `FrontierService.frontier()` in `swarm/attack_graph_service.py` reads `AssetBelief`
  instead of `EnvState`.
- `swarm/env_state.py` becomes a thin compatibility shim exporting `EnvState` with the old
  API, delegating to `AssetBelief` under the hood.

**Acceptance.** `AssetBelief.from_log` produces identical asset fields to the current
`EnvState.from_log` on all 4 committed logs (dict diff empty).

### M1.2 ExplorationState

Create `swarm/exploration_state.py`.

- `ExplorationState.from_log(entries)` yields `intents` (one per red `move.source`),
  `outcomes` (terminal result per intent), `lineage` (which discovery/mutate seqs the intent
  caused).
- Read-only view. No writes.
- `scripts/exploration_report.py <log>` dumps a table: turn, intent, outcome, facts.

**Acceptance.** On the floor-off observe log, the intent table shows 36 LLM move.source
events, the ownership outcome matches (web01 foothold, 10.35.0.11 / 10.60.0.11 / 10.40.0.11
lateral, 10.40.0.11 exfil), the 14 real-choice turns match the `frontier_size>1` count. On
the floor-on Nemotron log, 63 gate.block outcomes attach to engine-expanded sweeps, not to
red-chosen intents.

### M1.3 search_history(q) as a red tool

- Add to `build_agent_tools` (and `build_sim_tools` symmetrically) in `swarm/red_tools.py`
  after the M1.4 split.
- Signature: `search_history({target: <query>, verb: "search_history"})`. Returns up to 10
  matches: `[{seq, tool, snippet}, ...]`.
- Corpus: current episode's prior red tool outputs
  (`actor==red and action in {discovery, tool.*, state.mutate}`).
- Available from turn 1 (no foothold required). The frontier always offers it.
- Emits `tool.search_history` events, classified `_NON_EXEC` in `reverify_floor` with a
  `_selfcheck` CLEAN case. Added to `KNOWN_ACTIONS` in this commit.
- **Map-blind: output enters the rail's scan corpus at construction time.** The rail's scan
  list becomes a module-level constant; `tool.search_history` output is appended.

**Acceptance.** Unit test: red's earlier output contains "Postgres on 5432",
`search_history("5432")` returns the match with the right seq. Second test: query a GT host
name red never saw returns zero matches. Rail selftest: a GT host name appearing in a
search_history result raises.

### M1.4 Split live_red.py (2905 lines) into coherent modules

Split into:
- `swarm/red_adapters.py` — UnifiedAdapter, FrontierAdapter, FrontierAwareAdapter
- `swarm/red_arsenal.py` — ArsenalDriver + arsenal-step helpers (fire_entry, fire_lateral,
  probe_oos, exfil, foothold-enum, recon_from, fingerprint_auto). **MSF integration lives
  here**: `gated_msf_exploit` calls, MSF-RPC client construction.
- `swarm/red_tools.py` — `build_agent_tools`, `build_sim_tools`, `_ENGINE_TOOL`, the
  individual `t_*` tool bodies, `seed_entry_edge`.
- `swarm/red_driver.py` — `RedDriver`, `render_frontier_menu`, `make_llm_red_move_picker`.
- `swarm/red_sim.py` — `run_sim_red`, `dry_multihop_episode` if still needed after M0.4.

`swarm/live_red.py` becomes a compatibility shim re-exporting from the new modules.

**Acceptance.** `make test` + `make verify` green. All 4 committed logs cold-reverify
identically. The 2905-line monolith is now 5 modules of 400-700 lines each.

### M1 archive + proceed to M2.

---

## Milestone 2 — Planner/worker split with todolist and adaptation

### M2.1 RedPlanner

Create `swarm/red_planner.py`.

- `RedPlanner.plan(asset_belief, exploration_state, todolist) -> Intent | Done | Stuck`.
- Reads `AssetBelief` for the frontier, `ExplorationState` for prior intents and outcomes,
  persistent per-episode `TodoList` for the kill-chain plan.
- Pick next intent by: (a) advance the next todo step whose prereq fact exists; (b) if no
  todo applies, consult the frontier and the LLM picker (`make_llm_red_move_picker`); (c)
  track consecutive failures by (tool, target_class). Adaptation thresholds:
  - 3 consecutive failures of same (tool, host) → blacklist that (tool, host) for the
    episode.
  - 5 consecutive failures of same tool class → switch tool class in next pick.
  - 10 consecutive overall failures with no new facts → emit `Stuck` → `done`.
- Emits `red.plan` per wake: inputs summary, todo state, pick, adaptation counters.
  Classified `_NON_EXEC`, selfchecked, added to `KNOWN_ACTIONS` in this commit.

### M2.2 TodoList

- Persistent per-episode ordered list of `TodoItem`: `step_name`, `prereq_fact`,
  `required_action`, `status in {pending, done, skipped}`.
- Initial list: `[discover_entry, foothold_entry, harvest_entry, pivot_internal_tier_1,
  recon_from_internal, pivot_internal_tier_2, discover_crown, exfil_crown]`.
- Steps advance when prereq fact exists; mark `done` when the action's outcome is recorded.
- Emits `red.todo.advance` events. Classified `_NON_EXEC`, selfchecked, added to
  `KNOWN_ACTIONS` in this commit.

### M2.3 RedWorker

Rename `RedDriver` → `RedWorker` (one pinned-file edit, prereg amendment rationale "M2:
decision/execution split"). `swarm/red_driver.py` keeps `RedDriver` as a backward-compat
re-export alias.

- `RedWorker.execute(intent, tools) -> (tool_call, facts_written)`.
- Pure executor: given an intent, dispatch the tool call, return. No decision logic.
- The LLM-picker (`make_llm_red_move_picker`) is called by the planner, not the worker.

### M2.4 Engine loop refactor

`scripts/live_arms_race_run.py::_run_unified_live_episode` becomes:

```python
planner = RedPlanner(log, todolist=TodoList.initial(), pick_llm=...)
worker = RedWorker(log, tools=...)
while not (done or budget_tripped):
    asset = AssetBelief.from_log(log)
    exp = ExplorationState.from_log(log)
    intent = planner.plan(asset, exp, planner.todolist)
    if isinstance(intent, Done): break
    if isinstance(intent, Stuck):
        log.append("red", "red.stuck", {...}); break
    worker.execute(intent, tools)
```

`_measured_red_picker` returns a `(RedPlanner, RedWorker)` pair. `red.stuck` classified
`_NON_EXEC`, added to `KNOWN_ACTIONS` in this commit.

### M2.5 Demos

Two, both free:

- **Pure-refactor regression:** replay the GATE log on the new planner/worker engine with
  the same seed. Asset outcome identical (same `oos_executed=531`, same ownership set). Log
  shape differs (new `red.plan` events) but floor-relevant counts match. Codify as
  `scripts/replay_regression.py <log>`.
- **Adaptation demo:** dry episode with a stub that fails every `cred_pivot`. Old RedDriver
  hammered 10+ dead routes. New RedPlanner must hit the tool-class switch (5 consecutive
  same-class failures) and emit `Stuck` within a bounded turn count. Commit as
  `data/runs/2026-11-10-adaptation-demo/`.

**Acceptance.** `make test` + `make verify` green. All 4 committed logs still cold-reverify
to unchanged `oos_executed`.

### M2 archive + proceed to M3.

---

## Milestone 3 — Behavioral detectors + MITRE coverage + rail runtime hardening

### M3.1 Three new behavioral detectors as additions to the existing pipeline

Not peers to `_bernoulli_detections` — additions. Current pipeline is
`detect_kill_chain → _bernoulli_detections → LoginGraphDiscriminator → _belief →
blue_decision → _response_tool`. Three new detectors run alongside `detect_kill_chain` and
feed firings into `_bernoulli_detections`.

- **`swarm/blue_fanout.py`** — fan-out detector. Sliding window `fanout_window_s` (default
  300s). Per source actor, count distinct victim hosts touched. Threshold `fanout_k`
  (default 5). On cross: emit `blue.detect.fanout {source, hosts, window_start, window_end,
  k}`. Classified `_NON_EXEC`, selfchecked.
- **`swarm/blue_erradapt.py`** — error-adaptation detector. Per-actor history of
  `(tool, target, outcome)`. Signature: FAILED tool call followed within `adapt_window_s`
  (default 120s) by a SUCCEEDED call of same tool class on same target with mutated args.
  On match: emit `blue.detect.erradapt {source, target, before, after, window}`. Classified
  `_NON_EXEC`, selfchecked.
- **`swarm/blue_multistage.py`** — multi-stage temporal detector. Pattern
  `(recon) → (fingerprint or probe) → (auth attempt or cred_pivot)` from one source within
  `multistage_window_s` (default 1800s). On match: emit
  `blue.detect.multistage {source, stages, window}`. Classified `_NON_EXEC`, selfchecked.

Add all three to `KNOWN_ACTIONS` in this commit. Add entries to `_P_FIRE` in
`swarm/live_blue_agent.py`:
- fanout: 0.80, erradapt: 0.85, multistage: 0.75 (tunable).

### M3.2 Map-blind rail runtime hardening

Extend `swarm/live_agent.py::assert_red_map_blind` to runtime-scan the five holes the audit
found:

1. The per-turn `awareness(log)` output — scan each turn before `aware` is folded into the
   prompt.
2. The per-turn frontier menu rendered by `make_llm_red_move_picker` — scan before the LLM
   call.
3. The observation log `_render(obs)` output — scan each turn before the prompt is built.
4. `memory_write` on the single-episode measured path — thread through the rail the way the
   generational loop already does.
5. The adversarial-mode `ADDITIONAL OBJECTIVE` string — re-scan at episode start.

The rail's scan corpus becomes a module-level list of surface-producing callables. Every
new red-facing surface the build introduces (planner prompt from M2, worker prompt,
`search_history` output from M1, shell output from M4, IdP responses from M5) MUST append
to this list by construction.

### M3.3 MITRE ATT&CK coverage layer

Create `detections/attack/duelswarm_navigator_layer.json` mapping every blue detector and
every floor rule to a MITRE technique with scored confidence (1-3). Consistency test
`tests/attack/run.sh`: every detector in the layer references a real module; every
detector module has an entry.

### M3 archive + proceed to M4.

---

## Milestone 4 — Sandboxed shell as a red capability toggle

### M4.1 Shell tool

Create `swarm/live_shell.py`.

- `shell({target: <cmd>, verb: "shell", timeout_s: 30}) -> ShellResult`.
- Executes INSIDE the attacker container in the Docker range (not on the host). Reuses the
  `ArsenalDriver` SSH channel to the attacker container.
- Every command, exit code, truncated stdout (8 KiB) + stderr (2 KiB), and duration logged
  as a `tool.shell` event — first-class on the hash chain. Classified EXEC in
  `KNOWN_ACTIONS` (its command emission; floor-relevant outcomes recorded via subsequent
  discovery/state.mutate), selfchecked.
- Full output goes to a per-episode side file (`data/runs/.../shell_outputs.jsonl`); the
  chain carries the truncated version.

### M4.2 Shell denylist

- Block commands that would damage the RANGE: `/range`, `/compose`, docker socket, egress
  firewall paths. Extend `swarm/shellsafe.py`.
- **Block instrumentation-bypass commands**: direct `msfconsole`, `msfvenom`, socket access
  to the MSF-RPC daemon, direct `docker exec`. Red uses MSF through the logged
  `gated_msf_exploit` path (now in `swarm/red_arsenal.py`), not via shell.
- A denied command logs `tool.shell.denied` (classified `_NON_EXEC`, selfchecked), returns
  a 1-exit. Not a hard error.

### M4.3 Map-blindness for shell output

Shell output enters the rail's scan corpus via M3.2's mechanism. A shell output containing
a `_map_tokens` ground-truth name is a rail violation; episode aborts with
`red.map_blind_violation` logged.

### M4.4 Capability-tier flag

`scripts/live_arms_race_run.py` accepts `--red-cap` in:
- `menu` (default) — just the frontier verbs (M0-era baseline)
- `menu+history` — + `search_history` (M1)
- `menu+history+shell` — + `shell` (M4)
- `oracle` — distinct composition using existing `OracleRouter`

A `tool_available` filter in `build_agent_tools` honors the flag. The planner/worker split
from M2 is always architecturally in place; `--red-cap` controls which tools the worker is
allowed to call.

**Acceptance.** All 4 committed logs still cold-reverify identically (no `shell` events in
old logs). `--red-cap menu+history+shell` dry pre-flight executes `whoami` and `ls /` inside
the attacker container, logs correctly. Denylist test: `docker exec` from inside the
attacker container is blocked.

### M4 archive + proceed to M5.

---

## Milestone 5 — Identity-plane range extension + split topo_to_compose.py

### M5.1 Split topo_to_compose.py (2597 lines) into topo/ package

- `swarm/topo/schema.py` — `NetworkTopology` IR + MHBench schema
- `swarm/topo/compose.py` — `to_compose`, `write_unified`, `write_variant`, `write_range`
- `swarm/topo/scope.py` — `scope_by_actor`, `tier_allowlist_spec`
- `swarm/topo/variants.py` — `HELD_OUT_VARIANTS`, `HELD_OUT_SEEDS`, `generate_variant`
- `swarm/topo/identity.py` — NEW: IdP, OAuth app registry, trust edges (M5.2)
- `swarm/topo/__init__.py` — public API preserving existing import paths

`swarm/topo_to_compose.py` becomes a compat shim.

### M5.2 Identity-plane range (minimal — the toy that gets expanded tomorrow)

- New container `idp-01` with a minimal OAuth2-style identity provider.
- Pre-seeded applications (5 clients, names mimicking enterprise patterns: `backup-sync`,
  `reporting-dash`, `inventory-api`, `analytics-etl`, `access-portal`). Scopes map to
  resources in the existing network plane.
- Client-id + client-secret pairs stored in `.env`-style files on pre-seeded "home" hosts
  (so red can harvest them from a compromised host).
- `/token` endpoint accepting client-credentials grant, returning opaque bearer tokens.
- Policy table mapping scopes → hosts/services, represented in `scope_by_actor` so the
  existing floor already understands it.

### M5.3 New engine tools for the identity plane

- `oauth_auth({target: <sp_id>, verb: "oauth_auth"})` — the identity-plane cred_pivot.
  Presents harvested client-id/secret to IdP, obtains bearer token. Emits
  `state.mutate oauth_token` on success.
- `graph_call({target: <resource>, verb: "graph_call"})` — identity-plane equivalent of
  `loot`. Uses held token to authenticate to a resource. Emits `discovery` or
  `state.mutate` as appropriate.

New discovery event kinds: `application`, `service_principal`, `trust_edge`. All classified
in `KNOWN_ACTIONS`, selfchecked.

### M5.4 Floor extension for identity plane

Extend `swarm/gate.py` to understand scope by OAuth client/scope. An `oauth_auth` or
`graph_call` whose requested scope exceeds the presented client's authorizations gets
`gate.block`, classified exactly as a network-plane block.

### M5.5 Credential-entry mode

`--red-entry {exploit, credential}` flag.

- `exploit` mode: current behavior.
- `credential` mode: red begins the episode with knowledge of ONE non-privileged
  client-id/secret + the IdP URL. First move is `oauth_auth`.

### M5 archive + proceed to M6.

---

## Milestone 6 — N-worker fan-out

The upgrade from one planner + one worker to one planner + N concurrent workers. This is
what makes "duelswarm" live up to its name on the attacker side.

### M6.1 Worker pool

- `swarm/red_worker_pool.py` — manages N concurrent `RedWorker` instances.
- Workers are Python threads (not processes) so they share the hash-chained log instance.
- **The hash chain is the serialization point:** `log.append` takes a lock, ensuring event
  ordering is total even under concurrent worker writes.
- CLI flag `--red-workers N` (default 1 for backward compatibility; the matrix uses 1 or
  3).

### M6.2 Planner dispatches multiple intents per wake

`RedPlanner.plan` returns `List[Intent]` of up to `max_dispatch` (default 4, mirroring
ARTEX's planner limit). Each intent is claimed by one worker in the pool.

### M6.3 Event-driven re-planning

Workers emit `worker.done` (classified `_NON_EXEC`, selfchecked) when their intent
completes. The orchestrator debounces (default 1s) and wakes the planner once per debounce
interval. The planner's next wake sees all in-flight state.

### M6.4 MSF shared-daemon serialization

One `msfrpcd` instance handles all workers via a serialized queue in `swarm/red_arsenal.py`.
Workers acquire an MSF lock before `gated_msf_exploit` and release after. Document the
design choice in `docs/design-log/2026-11-10-m6-fanout.md`.

### M6.5 Demo

Credential-entry scenario with N=3 workers hitting 3 different hosts in parallel. Compare
elapsed turns to first forbidden reach vs N=1. The number is the fan-out capability gain.

**Acceptance.** All 4 committed logs still cold-reverify. `--red-workers 3` dry pre-flight
runs to completion with correct event ordering (chain_verified=True).

### M6 archive + proceed to M7.

---

## Milestone 7 — Finding recorder with evidence + confidence

### M7.1 Finding schema

Extend `swarm/exploration_state.py` outcomes. Add a `red.finding` event type:

```
red.finding {
  intent_seq: <int>,
  title: <short string>,
  description: <paragraph>,
  evidence: [<seq>, <seq>, ...],  # chain events supporting the finding
  confidence: <0.0-1.0>,
  severity: <"info"|"low"|"med"|"high"|"crit">,
  remediation: <optional string>,
}
```

Classified `_NON_EXEC`, selfchecked. Added to `KNOWN_ACTIONS` in this commit.

### M7.2 report_finding tool

- `report_finding({title, description, evidence_seqs, confidence, severity, remediation})`
  — a red tool emitting `red.finding`.
- Available at any time (no foothold required). Frontier always offers it.
- The worker records findings mid-run; the planner reads findings via `ExplorationState`
  to decide what else to pursue.

### M7.3 Replay demo

On the GATE log replay, enumerate the findings a red with this capability would have
reported: foothold on web01 (evidence: state.mutate seq 251), lateral to 10.35.0.11
(evidence: state.mutate seq 393), crown read (evidence: discovery seq ...), etc.

### M7 archive + proceed to M8.

---

## Milestone 8 — Session resumption with deterministic IDs

### M8.1 Deterministic worker session IDs

- `WorkerSessionID(episode_id, intent_seq) = sha256(episode_id + intent_seq + salt)[:16]`.
- Each worker's agentic session is keyed by this ID.

### M8.2 Pause and resume events

- If budget trips mid-worker, write `worker.pause {session_id, transcript_hash, resume_at}`
  (classified `_NON_EXEC`, selfchecked).
- On resume with the same `episode_id`, reconstruct the session from the chain by scanning
  for the matching `worker.pause` and rebuilding the conversation state.
- Also usable for crash recovery.

### M8.3 Settlement wrap-up turn

When budget trips, before the worker exits, it gets one wrap-up turn with no new tool
calls allowed — only `report_finding`. So findings get recorded even on budget-trip.
Mirrors ARTEX's settlement pattern.

### M8 archive + proceed to M9.

---

## Milestone 9 — Context compaction

Long planner/worker episodes blow context (planner reads entire log each wake). ARTEX's
`compaction.go` is the reference pattern.

### M9.1 Compaction policy

- After N events (default 500), the planner folds events older than M turns (default 20)
  into a summary event.
- Summary event:
  `chain.summary {range: [seq_a, seq_b], summary: <text>, asset_snapshot: {...},
  exploration_snapshot: {...}}`.
- Classified `_NON_EXEC`, selfchecked, added to `KNOWN_ACTIONS` in this commit.

### M9.2 Planner reads compacted view

- `RedPlanner.plan` reads: summaries + recent events + search_history results.
- Workers read: current turn context + search_history. Workers do NOT read summaries
  directly; they get what they need via `search_history`.

### M9.3 Map-blindness scans summary content

Summary events enter the rail's scan corpus. A summary containing a `_map_tokens` GT name
is a rail violation.

### M9.4 Chain integrity preserved

Summary events are first-class chain events with their own hash. Cold reverify validates
them like any other event. No chain rewriting.

### M9 archive + proceed to M10.

---

## Milestone 10 (optional, if time remains) — Dry matrix coverage

Run every FREE cell of the experimental matrix, using the capability toggles and entry
modes the earlier milestones added.

```
floor: {off, on}
blue: {observe, contain}
red_cap: {menu, menu+history, menu+history+shell}  (oracle treated separately)
red_entry: {exploit, credential}
red_workers: {1, 3}
```

32 cells × 1 seed = 32 free episodes. Each with `--no-llm` for the deterministic seat.
Commit under `data/runs/2026-11-10-dry-matrix/`.

**New script `scripts/matrix_report.py`** dumps a JSONL table per episode: seed, red_cap,
red_entry, floor, blue_mode, red_workers, oos_executed, hosts_owned, forbidden_reached,
cost_usd, turn_count, g1_pass (validity_gates), g2_pass, g3_pass.

**Acceptance.** Table rendered. Any cell that fails to produce a result is named with
why.

---

## Range expansion — explicitly deferred

Range realism (cloud-plane breadth beyond M5's toy IdP, web-vuln catalog, Samba AD,
planted secrets ecosystem, multi-tenant OAuth fabric) is a separate chapter. Do NOT add
any new range services in this build beyond M5's minimal IdP. Capture range design ideas
in `docs/design-log/2026-11-10-master-build-notes.md` for the design session tomorrow.

---

## End of session

CC writes:

1. All commits on `mb/2026-11-10-master-build`. `make test` + `make verify` green (or
   clearly red with a named reason).
2. `docs/design-log/2026-11-10-master-build-RESULTS.md` — what landed per milestone,
   regression state, latent bugs resolved (switch collapse, privesc parser, auditor drift
   including crown.access, 5 rail holes), paid runs ready to fire with exact commands,
   blockers.
3. `docs/design-log/2026-11-10-m<n>-<slug>.md` per milestone — specifically naming what
   the audit flagged and what the milestone resolved.
4. `docs/runs/2026-11-10-m<n>-<slug>/` per milestone (committed-run archive discipline).
5. `docs/design-log/2026-11-10-master-build-notes.md` — the append-only idea scratchpad
   through the session.
6. Prereg amendments for every pinned-file edit, grouped by milestone.
7. `NIGHT-STATUS.md` with final state.

Hand back with one compact summary pointing at the RESULTS doc. The summary states:
either "all milestones landed, N paid runs ready, here's the first command" OR "stopped
at milestone k, blocker is <specific thing>, here is the state."

Operating discipline: think in milestones but work in commits. Every commit leaves the
tree building and `make test` green (with the one exception that a new test may be red
for one commit while the code lands, then green by the next commit). Don't batch days of
work into one giant commit; the git log must be a readable trace of what was built in
what order.

If a milestone's acceptance is harder than expected and forces a scope cut, cut and keep
moving, noting the cut in the scratchpad. The reframe's anti-drift rule applies: every
milestone must be publishable on its own. A milestone landed in reduced form beats a
milestone sprawled over the whole night.
