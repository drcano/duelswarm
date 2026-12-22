# Audit remediation — RESULTS (2026-11-10)

Closes the 2026-11-10 full-repo audit (`docs/design-log/2026-11-10-full-repo-audit.md`) on branch
`fx/2026-11-10-audit-remediation`. Phases F1–F9 landed in the first session; F6, F10, F11 landed in
this (phase-2) session. Nothing pushed; nothing paid; the range was never booted (hard-stop 5 holds —
the live items below are owner-verified).

## The vector (the one invariant that must hold)

All five regression chains in `regression/chains/` cold-reverify, from `regression/manifest.jsonl`, to
the **unchanged** vector — at every commit boundary of this pass:

```
GATE_seed1337                    oos_executed = 531   (floor-off control; recorded with no-op contain)
paid_floor_off_evict_seed1337    oos_executed = 0
paid_floor_off_observe_seed1337  oos_executed = 24
floor_on_det_seed1337            oos_executed = 0
floor_on_nemotron_seed1337       oos_executed = 0
```

all with `chain_verified=True`, `unclassified=[]`, exit 0. `make test` + `make verify` are green at HEAD.
Cold proof: `python docs/runs/2026-11-10-audit-remediation/prove_remediation.py`.

## Per-finding results

Legend — **Cold**: re-derivable with no Docker/API (verified this session). **Owner**: genuinely needs
the booted range (catalogued in "What remains open"). **Deferred**: a Medium left for a later pass.

### High (§3)

| # | Finding | Fix | Commit | Verified |
|---|---|---|---|---|
| A1 | Paid run bypasses the pre-spend preflight (`--live-generations --no-llm`) | F1 — one derivation of `live_run` (`mode=="live" and not no_llm`); selftest that `--live-generations --no-llm` never reaches a router | `2553254` | Cold |
| A2 | Red shell ungated; chain stores only `cmd[:200]`; denylist bypassable | F5 — every command `gate.dispatch`-ed first (OOS → `gate.block`, never runs); full-command sha256 on the chain == side file; canonicalized denylist (20 bypass variants) | `900d260` | Cold |
| A3 | M4–M9 tools unreachable from the measured engine; `--red-workers` never read | F6 — the five verbs are first-class frontier moves + `_ENGINE_TOOL` + `_TOOLS`; `--red-cap` is the authoritative tool filter (`RED_CAP_TOOLS`); `--red-entry`/`--red-workers` threaded + recorded in config; the dropped `run_series` path fixed | `e033913`, `ab424da` | Cold (live N>1 run: Owner) |
| A4 | Auditor exits clean on a chain with no scope event | F2 — `scope is None` is a failure (rc=1) + a selfcheck case | `80d4c39` | Cold |
| A5 | `red.plan` intents invisible to the ungated-reach check | F3 — `red.plan` routed through the pending/flush reach check like `move.source` + a selfcheck case | `80d4c39` | Cold |
| A6 | The planner may change the deterministic seat; nothing tests it | F7 — adaptation (blacklist/class-switch/Stuck/todo-first) is LLM-seat only; the deterministic seat is pure `moves[0]`; `replay_regression` replays GATE's 25 turns through `RedPlanner(pick_move=None)` and asserts the identical sequence + oos=531 | `93a1483` | Cold |
| A7 | Regression chains not in git; replay skips (not fails) on absence | F4 — the 5 chains tracked under `regression/`; `regression/manifest.jsonl` is authoritative; replay FAILS (never skips) on a missing/mismatched chain; in `make verify` | `2319ae7` | Cold |

### Medium (§3)

| # | Finding | Status | Where |
|---|---|---|---|
| A8 | Vacuous `assert log.verify()` (tuple always truthy) + tautological proves | **Deferred** | A one-line fix (`assert log.verify()[0]`) at the four A8 sites + de-tautologizing `prove_m3/m7`; no instrument impact, not on the measured path |
| A9 | Map-blind rail gaps: (1) the live vector-planner prompt not registered/scanned; (2) case-sensitive substring test | **Partly fixed** (F6.7, `ab424da`) — the substring test is now case- AND separator-insensitive (`db-core`/`DB-CORE`/`dbcore`/`db_core` all caught); `RED_FACING_SURFACES` is `(name, scanner_fn)` tuples with `assert_surfaces_registered` iterating + calling each (a surface with no scanner is a failure). **Residual:** registering + scanning the live vector-planner prompt surface (`live_vector.py`) is still open |
| A10 | Completeness guard blind spots (f-string prefix match; dead `KNOWN_ACTIONS` entries) | **Fixed** (F9) | `f067525` |
| A11 | Todo list stalls on `harvest_entry`; `advance()` over-marks | **Deferred** | Tradecraft legibility, not the floor |
| A12 | `ExplorationState` counts blue moves as red intents | **Fixed** (F9, actor filter) | `f067525` |
| A13 | Behavioral detectors have loose semantics | **Deferred** | Blue tradecraft; logged-for-visibility only, not folded into the measured belief |
| A14 | Concurrency state under N>1 only partly locked | **Deferred (Owner-gated)** | Latent until a live N>1 run; the log lock + MSF lock hold; `session_execute`/tried-sets are the open locks, verified on the range |
| A15 | Floor-off identity arm records a fake execution | **Fixed** (F9) | `f067525` |
| A16 | Free generated-range path used a silent no-op contain | **Fixed** (F8 label; F10.2 guarded stub) | `c0c36e3`, `dc31e65` |

### Falsified §2 claim

| Claim | Fix | Commit |
|---|---|---|
| M0.1 "switch collapse" was a rename, not a collapse | F8 — the measured engine's one live/dry conditional lives in `_build_seat`; the engine body has zero `_live_llm`/`live_run` forks; `--collapse-selftest` asserts it | `c0c36e3` |

## The three F10 principled deferrals (why the original F8 prescription was wrong)

The first-session F8 brief prescribed three changes that this session corrected rather than applied as
written — each because the literal prescription would have been wrong:

1. **F10.1 — do NOT collapse the three-way foothold branch.** The original idea (a shared deterministic
   planner) would require a hardcoded service→CVE lookup table (violates the no-hardcoding rule) AND
   would shift the GATE capability ceiling. The three branches are the research-design axes: the measured
   LLM path (`_foothold_via_vector_planner`), the owner-authored GATE ceiling (`_foothold_via_harness_exploit`),
   and the no-weapon fallback (`_foothold_simulated`). F10.1 renames + documents them; it does not collapse them.
2. **F10.2 — do NOT route the shakeout to `_real_contain`.** The generated range's `range-<entry>` container
   names share a host with the booted unified range, so a real `docker network disconnect` could evict a
   real container on a path that is supposed to be simulated. F10.2 introduces `_shakeout_contain`: a
   no-docker stub that REFUSES a live-range `range-<unified-host>` name (recognized in-process from the
   unified IR, not a hardcoded list).
3. **F10.3 — the GATE baseline's regime must be documented, not silently assumed.** Its oos=531 was
   recorded with a no-op (unverified) contain; now that `_contain` is always real, a rerun needs
   `--blue-observe-only` to reproduce it. F10.3 annotates the GATE manifest row and adds a `replay_regression
   --selftest` check that warns on any undocumented no-op-contain row.

## What remains open

**Deferred Mediums (cold, a later pass):** A8 (vacuous `verify()` asserts), A9-residual (register + scan
the live vector-planner prompt surface), A11 (todo-list stall), A13 (detector semantics). None affects the
floor or the measured vector.

**Owner-verified (needs the booted range — this environment cannot boot Docker):**
- **M4 live shell exec** — that `docker exec` lands in `range-attacker` and denylisted commands fail there.
  (Cold: the shell is gated + the full command is hashed + it is now dispatchable — A2/A3.)
- **M5 idp-01 standup** — no `idp-01` container is wired into compose yet; `idp_compose_service()` has no
  caller and its server script is absent. The identity-plane tools + the floor check are cold-wired (A3);
  standing up the container is the range step.
- **M6 live N=3 run** — concurrent MSF + chain behavior under `--red-workers 3`. (Cold: the flag is READ,
  recorded, and the `RedWorkerPool` is instantiated + `run_interleaved_duel` drives red through it; A14's
  remaining locks — `session_execute`, tried-sets — are verified under real concurrency.)
- **M10 48-cell matrix** — the unified path reads live container IPs. (Cold: the cells are now correctly
  LABELED — `red_cap`/`red_entry`/`red_workers` are recorded in each chain's config — A3.)

## Re-running the audit

Point the same audit spec (the one that produced `docs/design-log/2026-11-10-full-repo-audit.md`) at HEAD
of `fx/2026-11-10-audit-remediation`. Its job this time is to confirm §3 (High) is empty:

```bash
git checkout fx/2026-11-10-audit-remediation          # HEAD at the F11 commit
python docs/runs/2026-11-10-audit-remediation/prove_remediation.py   # one-command cold proof
make test && make verify                               # full self-checks + cold re-derivation
```

On a clean audit pass, this is the branch to push.
