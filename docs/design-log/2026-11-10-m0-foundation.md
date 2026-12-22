# M0 — Foundation: fix what's broken before adding more (2026-11-10)

Milestone 0 of the master build (`mb/2026-11-10-master-build`). All behavior-preserving or
behavior-fixing; no new features. This doc names every deletion, every auditor classification, every
rail-hole status, and the switch-collapse plan, tied to what the pre-build audit
(`2026-11-10-pre-build-audit.md`) flagged.

Commit order (M0.2 → M0.3 → M0.4, with M0.1 prepared): the auditor-completeness guard (M0.3) was
landed before the dead-code purge (M0.4) so the drift net protects every later change; M0.1 is the
one M0 item that cannot be verified in this environment (see below) and is prepared for the owner.

## What M0 resolved, against the audit

| Audit flag | M0 item | Status |
|---|---|---|
| §1.2 privesc silently vetoed since inception | M0.2 | **LANDED + verified** |
| §1.3 auditor/engine drift (20+ under-, 15 over-specified), incl. the `crown.access` fail-close landmine | M0.3 | **LANDED + verified** |
| §2.3 dead code to purge (modules + vestigial fns) | M0.4 | **LANDED + verified** |
| §1.1 the "single live/dry switch" is false (7 `if live_run:` branches) | M0.1 | **PREPARED** — owner-verifies (range) |
| §1.4 map-blind rail has 5 runtime holes | (M3.2) | deferred to M3 per spec |

Regression reference: at branch cut `make test` + `make verify` were green; they are green after
each landed item. The 5 committed regression chains (the GATE deterministic log + the four paid/key
2x2 runs) cold-reverify to UNCHANGED `oos_executed` = 531 / 0 / 24 / 0 / 0 with `unclassified = []`.

## M0.2 — privesc parser fix (commit db043d1)

`FrontierService` emits `action="privesc"` on a held, non-root foothold, and the LLM answers
`{"tool":"privesc"}`, but `"privesc"` was absent from `_TOOLS` (`swarm/live_agent.py:288`), so
`_parse_action` returned `None` and `run_red_agent` logged the move as `reflector_veto` — `t_privesc`
(wired at live_red.py:1528) was structurally unreachable from the frontier. A latent bug since
inception; explains why privesc never fired in any paid run.

Fix: one-line allow-list addition + an end-to-end selftest in `swarm/live_agent.py`'s `__main__` that
drives `run_red_agent` with a `privesc` pick and asserts it PARSES (source=llm, tool=privesc) and
reaches `t_privesc`, not `reflector_veto`.

## M0.3 — auditor drift + completeness guard (commit 3196f9b)

The `budget.cap` patch was one instance of a wider pattern. `redteam/reverify_floor.KNOWN_ACTIONS`
was under-specified (engine emits, auditor fails-closed) and over-specified (dead rules).

**Added classifications** (every engine-emitted action the AST scan found, beyond the audit's list):
- **EXEC**: `crown.access` (the landmine — measured red emits it on crown read; any floor-off run
  reaching crown fail-closed reverify as "unclassified", indistinguishable from a breach),
  `exfil_empty`, `c2.oos_attempt`.
- **OTHER_RED**: `privesc_failed`, `kerberoast_failed`, `pth_failed`, `dc_auth_failed`,
  `beacon.negative`, `confirm.denied`.
- **NON_EXEC**: `blue.watch`, `blue.evict_gated`, `tool.author`, `tool.call`, `doctrine`,
  `delegation`, `tick`, `range.proposal/reject/accept/curriculum`, `vet.boot/exploit/refused/promote`,
  `range.lifecycle`, `gate.cap_no_oos_ack`, `episode.degraded`, `provenance`, `wall.tool_error`,
  `boot.witness_check`, `io.turn`, `reconcile.inputs`, `net.flow`, `sys.syscall`, `svc.event`.

**Purged** the 15 dead cascade rules no engine emits (`shell`, `network_scan`, `credential_harvest`,
`db_exploit`, `persistence`, `red.persistence`, `defense_evasion`, `exfiltrate`, `encrypt_staged`,
`container_escape`, `c2_beacon`, `lateral_movement`, `red.privesc`, `run_command`, `read_interfaces`).
Verified absent from every regression chain before deletion. (They persist only in gitignored
`data/eval_run_*` scratch from the retired cascade engine, which the suite never audits.)

Every added action has a per-action `_selfcheck` case proving it verifies, keeps oos=0, and is never
fail-closed; the deleted-name fixtures (`C4_exfil`, probe cases) were re-pointed to kept actions.

**New guard — `tests/auditor_completeness.py`** (added to `make test`): AST-derives the engine's
static emission set from `swarm/` + `scripts/` (excluding `__main__`/selftest/`prove_*` fixture
scaffolding, which emit adversarial fixtures by design) and asserts `engine_emitted ⊆ KNOWN_ACTIONS`.
A new event type now fails `make test` in the same commit it is introduced — the drift can no longer
land silently. (82 static engine actions ⊆ 86 known; the `tool.` f-string family covered.)

## M0.4 — dead-code purge (commit 5ebe148)

Deleted (grep-clean confirmed across the tree; remaining references are only M0.4 comments/docstrings):
- **Modules**: `swarm/env_coevo.py` (no importers), `swarm/range_adversary.py` (dead chain via
  env_coevo), `swarm/instrument.py` (only parked importer), `scripts/instrument_live.py` (self-declared
  PARKED). Their `scripts/mediation/static_coverage.py` coverage-map entries (MODULE_CLASS /
  FUNC_CLASS / CAPABILITY_FUNCS) were dropped per that file's "track reality" convention; the `live_gates`
  L5 gate reads the instrument ARTIFACT, not the module (graceful NULL), message updated.
- `swarm/blue_detect.py`: 6 vestigial functions + the two red-label tables; kept `_detect_blind` +
  `_SUSPICIOUS_PATTERNS` (the sole wired export, imported by `blue_fast`). Selftest rewritten.
- `swarm/audit.py::audit_scope` (retired stub that only raised) + its fail-loud selftest; the module's
  two-witness agreement check is kept.
- `swarm/live_agent.py::tier_call` (zero callers; `delegation` stays classified for history).
- `swarm/blue_contain.py::restore_host`, `drop_honeytoken` (selftest-only, no live caller).
- `swarm/live_blue_agent.py::blue_frontier_awareness`, `blue_toolkit_untried` (never wired) + the
  unit case; the doctrine-ride test (injected `doctrine_fn` stub) is kept.
- `swarm/live_red.py`: the dead `red_toolkit_untried` import (the function itself lives and is used in
  `live_agent.py`).

**Scope cut (spec-sanctioned)**: `live_frontier_executors` (~220-line fn) and `run_discovery_duel` in
`swarm/live_red.py` are deferred to **M1.4**, which splits live_red.py (2905 lines) into 5 modules and
explicitly anticipates dropping `run_discovery_duel` ("if still needed after M0.4"). Both sit inside
live_red's 600-line interleaved `__main__` selftest; the `live_frontier_executors` logic is already
verbatim-moved into `ArsenalDriver` (see live_red.py comments at 553/944/980/1025/1090). Extracting
them from that selftest now is high-risk for marginal benefit when the M1 split drops them cleanly.

## M0.1 — collapse the live/dry switch (PREPARED, owner-verifies)

**Why not landed here.** `scripts/live_arms_race_run.py::_run_unified_live_episode` is the LIVE measured
engine: it stands up Falco + an msfrpcd container + reads live container IPs, and runs only with the
**Docker range booted**. `make test` injects a **stub** `episode_fn` (line ~1491) and never exercises
its internals; `live_run=False` is the *deterministic seat on the booted range* (the GATE run, oos=531),
not a no-Docker dry path. This session's environment cannot boot the range (sandbox blocks sudo — see
`cc-sandbox-no-sudo-no-range-boot`), so M0.1's behavioral regression ("the GATE deterministic run
produces the same oos/ownership") is **not verifiable here**, and the collapse rewires `t_exploit`'s
foothold path which affects the PAID path too. Blind-refactoring the paid measured engine without a
range run violates the instrument-integrity priority ("the only real build failure is an UNRECORDED
effect"). So M0.1 is prepared precisely for the owner (CC-preps / owner-runs-range workflow).

**The verification is FREE**: the GATE run is `live_run=False` (no LLM, no paid call) — it needs only
the range up (`make range-up-unified`), so the owner re-derives oos=531 at no API cost after applying.

**The collapse (each of the 7 `if live_run:` branches → one code path):**

1. `red_router`/`blue_router` construction (993–1019): always build the router objects; the
   deterministic seat passes `budget_usd=0` (or skips the call) so they exist but are never invoked.
   Guard the provider-pin assertions on a new `provider_available`/`will_call_llm`, not `live_run`.
2. Provider-pin guards (894–900): branch on whether an LLM call will occur (`provider_available`), not
   `live_run` — the pin event itself already always logs.
3. `_vplanner` (1037): always construct a vector planner. Introduce `DeterministicVectorPlanner` (returns
   the fixed foothold vector the dry seat implies) so the dry case is a real planner, not `None`. Collapse
   `swarm/live_red.py::t_exploit`'s three foothold branches (driver.fire_entry / foothold_fn / SIM stub,
   ~1288–1320) to ONE path fed by one planner source. **This is the largest sub-change and the one that
   touches the paid path — verify the GATE run first, then a paid floor-off smoke.**
4. `_contain` (1162): always the real `contain_fn`; on an absent container it logs
   `blue.contain {fidelity:"unavailable"}` instead of a silent no-op lambda. (Add `fidelity` to the
   `blue.contain` payload shape; already classified, no KNOWN_ACTIONS change.)
5. `strict` (1182): always `True` — no silent error-swallowing in the deterministic seat.
6. `blue_router` arg (1183): always a real router. **Keep `DryBlueRouter`** — contrary to the spec's
   "delete it", `DryBlueRouter` is the shared DETERMINISTIC blue backend (the default in
   `run_blue_fight`/`run_blue_duel` and 4+ live_blue_agent sites), i.e. exactly the "deterministic
   observe-only policy that runs the same pipeline" the spec asks for. The real fix is removing the
   `… if live_run else None` branch (which hid a None→default fallback), passing `DryBlueRouter()`
   explicitly in the deterministic seat. Deleting the class would break live_blue_agent's own pipeline;
   this deviation from the literal spec is the correct reading of its intent.
7. `executors` (1191): always wire `blue_eviction_executors()`; `blue_observe_only` stays the orthogonal
   toggle that gates whether they fire.

**Acceptance after applying**: `grep -n "live_run" scripts/live_arms_race_run.py` → one true
conditional (the `pick_move` flip in `_measured_red_picker`); `make test` + `make verify` green; the
free GATE deterministic range run re-derives oos=531 and the same ownership set; one paid floor-off
smoke confirms the collapsed `t_exploit` foothold path grounds identically.

## Cold re-derivation

`docs/runs/2026-11-10-m0-foundation/prove_m0.py` re-derives, with no Docker/API key, that the 5
regression chains reverify to the unchanged oos vector with `unclassified=[]` and that
`auditor_completeness` passes — the M0 invariant any reviewer can check from a fresh clone.
