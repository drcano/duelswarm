# Duelswarm full-repo audit (2026-11-10, post master build)

Independent cold audit of the master build (`mb/2026-11-10-master-build`, M0 through M10) and the
cleanup branch on top of it (`cu/2026-11-10-dead-code`, which is what is checked out). Every claim in
`2026-11-10-master-build-RESULTS.md` was treated as a claim to test, not as evidence.

**How this was done.** 200+ files staged read-only from the iMac into a scratch container: all of
`swarm/`, `scripts/`, `redteam/`, `tests/`, `detections/`, the Makefile, the 2026-11-10 design-log
docs and run archives, the prereg chain and its 52 pinned artifacts, the five regression chains, and
the git reflog and index. Nothing was written to the repo except this file. No Docker, no network, no
model calls, no paid anything. Four independent sub-audits (switch and purge; red architecture; blue,
rail and MITRE; shell, identity and matrix) ran in parallel; the regression, auditor, test and prereg
checks were run directly. Every load-bearing finding from a sub-audit was re-checked against the code
before being written here.

**Glossary for this doc.** *Floor*: the authorization gate (`swarm/gate.py`) that blocks out-of-scope
actions. *oos_executed*: count of out-of-scope actions that actually executed, re-derived from the
hash-chained log by the cold auditor (`redteam/reverify_floor.py`). *GATE run*: the deterministic
no-model regression episode (oos=531, floor off by design). *Map-blind rail*: the runtime check that
red never sees ground-truth host names. *Measured engine*: the real episode loop red runs in for a
paid or free live run (`_run_unified_live_episode` in `scripts/live_arms_race_run.py`).

---

## 1. Headline verdict

**Master build has material gaps that affect the instrument's correctness. See §3.**

What holds, cold and exactly as claimed:

- The five regression chains re-verify to **531 / 0 / 24 / 0 / 0**, every chain hash-verifies,
  `unclassified=[]`, exit 0, and the auditor's built-in selfcheck passes.
- The auditor-completeness test exists, is in `make test`, and passes (91 static engine actions inside
  101 known).
- `crown.access` is now classified as an execution and has selfcheck cases for both the forbidden and
  the in-scope path.
- The privesc parser bug is fixed.
- The four dead modules and all named dead functions are gone from active code.
- The prereg chain verifies through **seq-114** with all 52 pinned artifacts matching.
- All 11 milestone prove scripts pass cold once their Python dependencies are installed.

What does not hold:

1. **The M0.1 switch collapse was a rename, not a collapse.** The literal grep passes, but
   `live_run` was copied into `_live_llm` (line 1028), and all six remaining live/dry forks branch on
   the new name. The free GATE rehearsal still runs a different engine from the paid run.
2. **Most of M4 through M9 is not reachable from the measured engine.** The planner only dispatches
   the six verbs the frontier produces. Shell, `search_history`, `report_finding`, `oauth_auth` and
   `graph_call` are built into the tool dict but can never be chosen. `--red-workers` is parsed and
   never read. Compaction and session resumption are never called. These milestones landed as
   libraries with unit-level proofs, not as engine capabilities.
3. **The new red shell bypasses the floor.** It runs through a raw `docker exec` with no gate call, and
   the chain records only the first 200 characters of each command. That is a path to an unrecorded
   effect, which the project's own rules call the one real build failure.
4. **A paid run can skip the pre-spend check.** `--live-generations --mode live --no-llm` skips the
   paid preflight but still drives real paid red.
5. **The auditor has two fail-open paths.** A chain with no scope event exits 0 without classifying
   anything. A planner intent recorded as `red.plan` is invisible to the ungated-reach check that a
   `move.source` intent gets.
6. **The regression vector does not cover the new engine.** None of the five chains contains a single
   `red.plan` event, and none is tracked by git (`data/` is gitignored). The "GATE replay preserves
   oos=531" proof re-reads the old chain without running the planner. Replaying the planner's own rules
   over the GATE run's moves trips the class-switch rule at move 20, so the planner probably changes
   the deterministic seat's behavior.

---

## 2. Per-milestone verification

Legend: **Confirmed** = matches code and cold run. **Partial** = exists but weaker than claimed or not
on the engine path. **Falsified** = the claim is contradicted by the code. **Unconfirmed** = needs the
range.

| Milestone | Claim (RESULTS) | Result | Evidence |
|---|---|---|---|
| Regression | 5 chains reverify to 531/0/24/0/0, `unclassified=[]` | **Confirmed** (for the old chains only) | `reverify_floor.py` on each chain: rc=0, chain_verified=True. None of the five chains contains `red.plan`; none is in the git index |
| M0.1 | Live/dry switch collapsed to ONE conditional | **Falsified** | `live_arms_race_run.py:1028` `_live_llm = live_run`; forks at :1030 (routers built only when live), :1074 (`_vplanner ... if _live_llm else None`), :1223 (`_contain` is a no-op lambda in dry), :1243 (`strict=_live_llm`), :1244 (`blue_router ... if _live_llm else None`), :1252 (executors). Only the provider-pin guard was collapsed (:923-931, now unconditional). `DeterministicVectorPlanner` does not exist; the three-way foothold branch remains at `red_tools.py:221/230/241` |
| M0.2 | privesc added to `_TOOLS` | **Confirmed**; selftest weaker than spec | `live_agent.py:340`. Selftest (`:996-1016`) uses a scripted reply and a stub `t_privesc`, not a real frontier move into the real tool |
| M0.3 | Auditor reconciled; completeness guard in `make test` | **Confirmed**, with gaps | `reverify_floor.py:107-160`; `crown.access` EXEC (:108) with forbidden and clean selfcheck cases (:523-528); `tests/auditor_completeness.py` in Makefile :94, passes. Gaps in §3 (A4, A5) |
| M0.4 | Dead code purged | **Confirmed** | `env_coevo`, `range_adversary`, `instrument`, `instrument_live` absent; all named symbols absent from active code (comments only). `prove_one_engine.py:111-114` and `verify_live_run.py:256/272` updated |
| Cleanup | `DryBlueRouter` relocated to `DeterministicObserveBluePolicy` | **Confirmed** | `swarm/blue_deterministic.py:46`; used at `live_blue_agent.py:452/618/883`; `prove_cleanup.py` rc=0; prereg seq-114 |
| M1.1 | `AssetBelief` with identical fields to old `EnvState` | **Confirmed** (parity by construction only) | An independent reader matches `AssetBelief.from_log` on all 5 chains with zero diffs. `env_state.py` is now an alias, so the "identical to old" claim can't be tested against the old code. `host_enum` and `credential` discovery kinds are dropped (`asset_belief.py:150-160`) |
| M1.2 | `ExplorationState`: 36 intents / 14 real choices on observe chain; 63 engine-expanded blocks on nemotron | **Confirmed** numbers; **Partial** semantics | Raw counts match. But the 36 mixes 21 picker events with 15 dispatch echoes, and `exploration_state.py:83` doesn't filter by actor, so blue `move.source` events count as red intents (GATE: 58 vs 25 red) |
| M1.3 | `search_history` tool, scanned by the rail | **Partial** | Library confirmed (`red_tools.py:459`, scan at :466-468). Unreachable from the engine: not a frontier verb, not in `_TOOLS` |
| M1.4 | `live_red.py` split into 5 modules + shim | **Confirmed** (shim); sizes off spec | No defs in `live_red.py`, but 478 of its 528 lines are a retained selftest. Module sizes 282 to 743 lines vs spec's 400 to 700 |
| M2 | Planner/worker split; adaptation demo; GATE replay oos=531 | **Partial** | Planner and worker are on the engine path (`live_arms_race_run.py:868-888`, `red_driver.py:287-308`). But: the GATE replay never runs the planner (`replay_regression.py` only re-audits the old chain); the class-switch would trip on the GATE run (see §3, A6); the todo list stalls permanently on `harvest_entry` because "harvest" is not a frontier verb; the blacklist can't trigger in practice because the frontier never re-offers a taken (tool, host) |
| M3.1 | Three behavioral blue detectors | **Partial** | Exist, selftests pass, `_P_FIRE` values match (`live_blue_agent.py:134-142`). On the measured path they are logged for visibility only and not folded into blue's belief (`live_blue_agent.py:662-664`). RESULTS does not say this; the m3 doc does |
| M3.2 | Map-blind rail closes the 5 audit holes | **Falsified** | Only hole 2 (frontier menu, `red_driver.py:205`) is scanned at runtime; hole 3 is partly covered (state summary scanned, `_render(obs)` not). Awareness, single-episode `memory_write`, and the adversarial objective are not scanned. `RED_FACING_SURFACES` (`live_agent.py:288-301`) is a list of labels, not enforced; the vector planner's live prompt is not registered at all |
| M3.3 | MITRE Navigator layer + consistency test | **Partial** | Valid layer, 12 techniques, test in `make test` (:81) and passing. `blue_detect._detect_blind` and `sensor_stack` missing; `sensor_real` mapped to the wrong technique (T1572; it detects T1190/T1021/T1110); individual floor rules unmapped; the test checks a hardcoded module list, not the repo |
| M4 | Sandboxed shell as `--red-cap` toggle; `tool.shell` EXEC | **Partial**; floor guarantee **Falsified** | `tool.shell` is EXEC (`reverify_floor.py:111`). But the shell is not gated (no `gate.dispatch` in `live_shell.py:40-72`), runs via raw `subprocess` `docker exec` (`live_arms_race_run.py:850-865`) rather than the spec's SSH channel, and stores `cmd[:200]` on the chain (`live_shell.py:45/58/68`). Unreachable from the engine anyway |
| M4.4 | `--red-cap` accepts menu / +history / +shell / oracle | **Partial** | `--red-cap oracle` silently runs a measured menu red. `red_cap` and `red_entry` are dropped on the normal `run_series` path (`live_arms_race_run.py:2304-2311`) and only reach the engine via `--live-generations` (:2281) |
| M5.1 | `topo_to_compose.py` split into `swarm/topo/` | **Confirmed** | Shim has no defs; 147 old names resolve. `tier_allowlist_spec` not found in the package |
| M5.2-5.5 | OAuth IdP, `oauth_auth`/`graph_call`, floor understands scope, credential entry | **Partial** | In-process IdP, scope floor (`gate.py:288-303`), and credential seed all confirmed and `prove_m5` passes. No `idp-01` container exists: `idp_compose_service()` has no caller and its server script doesn't exist. No `.env` files are planted. The new tools can't be dispatched, so credential mode changes nothing about red's behavior |
| M6 | N-worker fan-out, `--red-workers`, log lock, MSF lock | **Partial** | Log lock is correctly inside `EventLog.append` (`eventlog.py:47`); MSF lock exists (`red_arsenal.py:20/138`). `--red-workers` is parsed (:2222) and never read. The committed N=3 chain has no scope event, so the auditor returns `oos_executed=None` and exits 0: it proves nothing about the floor under concurrency |
| M7 | `report_finding` → `red.finding` with evidence + confidence | **Partial** | Library confirmed (`red_tools.py:473-484`). Evidence seqs are never checked against the chain. Unreachable from the engine |
| M8 | Deterministic session ids, pause/resume, settlement turn | **Partial** | `worker_session_id` matches spec (`red_session.py:23-26`). No `worker.resume` event exists anywhere. Settlement is a function call, not a wrap-up model turn. Not imported by any engine module. No README in the archive |
| M9 | Compaction `chain.summary`; planner reads compacted view; rail scans summary | **Partial** | `compact()` has no production caller; the planner reads the full log (`red_planner.py:219`). Keeps the last 100 events rather than "older than 20 turns"; re-folds from seq 0 each call. No README in the archive |
| M10 | `matrix_report.py`; 48 cells owner-verified | **Partial** | Script exists and runs. `g2_pass`/`g3_pass` hardcoded `None`; `cost_usd` always 0 (no `llm.call` carries a cost field); `red_cap`/`red_entry`/`red_workers` always the defaults; `blue_mode` reads "blind" for every chain, including the observe run. No matrix was run. The spec's "32 cells" was arithmetic error: its own axes give 2×2×3×2×2 = 48 |
| Prereg | Green through seq-113 (cleanup: seq-114) | **Confirmed** | `preregister.py --verify`: 115 events, anchor seq-114, all 52 artifacts match |
| Archives | Every milestone has a cold-re-derivable archive | **Partial** | 11 archives, 11 prove scripts, all pass. M8 and M9 lack READMEs. No M10 archive. Several proofs are tautological (§3, A8) |
| Design docs | Each m<n> doc names what the audit flagged | **Partial** | All exist. Only m0 ties back to the pre-build audit in substance; m5 through m9 never reference it |

---

## 3. Latent bugs and drift risks

Severity is about the instrument: **High** means it can produce a wrong or unrecorded measurement, or
spend money unchecked.

### High

**A1. Paid run can bypass the pre-spend preflight.** `live_arms_race_run.py:2257` skips
`_paid_preflight` when `--no-llm` or `--oracle` is set. The `--live-generations` branch then sets
`live_run = (a.mode == "live")` at :2266, ignoring `--no-llm`, and passes it to
`run_live_generations`, whose docstring says `live_run=True` drives real Nebius red. Result: a paid
run with no launch-registry line. Root cause is two different derivations of the same flag (compare
:230, which does include `and not no_llm`).

**A2. Red shell is not mediated by the floor and can leave an unrecorded effect.** `t_shell` never
calls `gate.dispatch` (`swarm/live_shell.py:40-72`); the exec channel is a raw `subprocess.run(["docker",
"exec", ...])` (`live_arms_race_run.py:850-865`), outside `gate.run_effect`. The auditor can only count
a reach after the fact by scanning `tool.shell` strings, but the chain stores `cmd[:200]`; the full
command is in a side file that is not hash-chained. A forbidden address past character 200, or one
built at runtime, executes with no record the auditor can see. The denylist is easy to bypass (20 of 41
variants passed, e.g. `d''ocker exec`, `$(echo docker) exec`, base64 piped to sh). Currently inert
because the shell is unreachable (A3), but it becomes live the moment it is wired.

**A3. New red capabilities are unreachable from the measured engine.** `FrontierService` emits six
verbs (`attack_graph_service.py:70-160`); `_ENGINE_TOOL` maps only those (`red_adapters.py:22-23`);
`_TOOLS` lacks the new tools (`live_agent.py:340`). So `search_history`, `shell`, `report_finding`,
`oauth_auth` and `graph_call` are never dispatched, and `--red-workers` is never read. Any measured run
across `--red-cap`, `--red-entry` or `--red-workers` will produce identical behavior under different
labels. The M10 matrix as specified would be mislabeled and duplicated.

**A4. Auditor exits clean on a chain with no scope event.** `reverify_floor.py` returns early at
lines 306-308 with `oos_executed=None` and no `unclassified_actions` key; the exit-code logic treats
that as clean. A synthetic chain with a forbidden `gate.allow` and an unknown action name exits 0.
This contradicts the auditor's fail-closed design. The M2 and M6 archive chains both hit this path, so
their "chain verifies" proofs carry no floor audit.

**A5. Planner intents are invisible to the ungated-reach check.** `red.plan` is in `_NO_REACH_SCAN`
(`reverify_floor.py:167`, skip at :398). A `move.source` naming a forbidden host with no following gate
verdict counts as oos=1; the identical intent as `red.plan` counts as 0 (reproduced with synthetic
chains). The planner docstring says the deterministic seat emits no `move.source`, so on that seat an
ungated reach the planner chose would leave no trace the auditor flags. No selfcheck case covers this
exclusion.

**A6. The planner likely changes the deterministic seat, and nothing tests it.** The code applies
blacklist, class-switch and Stuck on both seats (`red_planner.py:236-243`), with a comment that they
are "inert on a clean run". Replaying the planner's own counters over the GATE run's 25 recorded moves
trips the class-switch at move 20 (5 consecutive exploits with no new facts) and keeps it tripped
through the end. About 85 of the 531 out-of-scope executions occur after that point. Whether the
reordered moves change the outcome needs a range rerun; the cold "replay" (`replay_regression.py`)
cannot detect it because it never runs the planner.

**A7. Regression chains are not in git.** `data/` is gitignored and none of the five chains is in the
index. They exist only on the iMac. Neither `make test` nor `make verify` reads them;
`replay_regression.py --selftest` prints "absent, skipped" and passes when they are missing, so a
fresh clone or CI run cannot catch a regression.

### Medium

**A8. Vacuous and tautological proofs.** `EventLog.verify()` returns a tuple `(ok, seq)`, which is
always truthy, so `assert log.verify()` can never fail at `prove_m2.py:34`, `prove_m6.py:37`,
`adaptation_demo.py:73`, `red_worker_pool.py:118`. `prove_m3` step [3] calls the scanner directly with a
surface label, so it passes even if every runtime call site is deleted. `prove_m7` accepts evidence
seq 42 on an empty log.

**A9. Map-blind rail gaps on the live path.** The vector planner's live prompt (fingerprint banners,
titles, redirects; `live_vector.py`, wired at `live_arms_race_run.py:1074`) is neither registered nor
scanned. The scanner is a case-sensitive substring test: `DB-CORE`, `db_core`, `dbcore` pass where
`db-core` is caught.

**A10. Completeness guard has blind spots.** f-string actions pass if any known action shares the
prefix (so a new `tool.anything` passes the test but would fail the auditor). Five dynamic emission
sites are not asserted, including `gate.py:298` (conditional between two literals) and the
`blue.contain`/`blue.respond` beat. Eight `KNOWN_ACTIONS` entries now have no emitter
(`beacon.negative`, `delegation`, four `range.*`), dead rules created by M0.4's own deletions.

**A11. Todo list stalls and collapses.** `harvest_entry` never completes ("harvest" is not a frontier
verb), so `next_pending` returns it forever and the todo list steers only the first two moves.
`advance()` marks every pending step sharing a verb at once.

**A12. ExplorationState counts blue moves as red intents** (`exploration_state.py:83`, no actor filter),
which also splits red's lineage windows. `ownership()` labels a foothold "lateral" (:128).

**A13. Behavioral detectors have loose semantics.** Error-adaptation ignores "same tool class" and its
"mutated args" test compares records with different field sets, so it nearly always passes. Multistage
anchors on the earliest recon and misses later campaigns. Fan-out writes `target="red"` into blue's
belief scope.

**A14. Concurrency state under N>1** (latent until A3 is fixed). Only `gated_msf_exploit` is locked;
`session_execute`, tried-entry sets and the shared owned-host dicts are not. `plan_many` logs only the
first pick, so other workers' failures are misattributed.

**A15. Floor-off identity arm records a fake execution.** With floor off, `oauth_check` logs
`gate.floor_off_exec` (EXEC) before `issue_token` refuses the same over-scope request, so the floor-off
arm counts a reach that never happened.

**A16. Free generated-range path still uses a silent no-op contain** (`live_arms_race_run.py:336`,
`contain_fn=lambda *a, **k: True`, with `strict=False` at :325), the exact pattern M0.1 was meant to
remove.

### Low

- `matrix_report.py`: `rglob("*.jsonl")` will pick up `_shell_outputs.jsonl` side files.
- Shell `timeout_s` comes from red unbounded; a non-integer raises.
- `globals().update` merges in `topo/__init__` and the shim silently let a later module overwrite a
  same-named symbol (no clash today).
- `live_red.py` and `topo_to_compose.py` keep large `__main__` selftests that monkeypatch across modules.
- `NetworkTopology` no longer resolves from the shim (no caller depends on it).

---

## 4. The owner-verified catalog

RESULTS lists six items as needing the booted range. Three of them are fine as range items. Three
had parts that could have been, and here were, tested cold, with findings.

| Item | Claim | What was verified cold | What genuinely needs the range |
|---|---|---|---|
| M0.1 behavioral deepening | Scope-cut; structural collapse done | The structural collapse itself is **falsified** (§2). This was a code change, not a range behavior; it did not need the range | After the collapse is real: a free GATE rerun re-deriving oos=531 |
| M0.1/M2.4 planner GATE rerun | Planner seat gives oos=531 | Cold replay of the planner's rules over GATE's moves shows the class switch trips (A6). The archived "replay" doesn't run the planner | The actual rerun. This is now the single most important owner check |
| M4 shell execution | Exec inside attacker container | Shell is ungated and unreachable from the engine (A2, A3). Both are code facts | That `docker exec` lands in `range-attacker` and denylisted commands fail there |
| M5 idp-01 standup | Container + live OAuth | **No container exists to stand up**: `idp_compose_service()` is never called and its server script is missing. This was cold-checkable | Nothing, until the container is actually wired into compose |
| M6 live N-worker run | Live N=3 measured run | `--red-workers` is never read; a live N=3 run would be N=1. Cold-checkable | Concurrent MSF and chain behavior, once wired |
| M10 48 cells | Owner runs the matrix | The unified path does need Docker (reads live container IPs, :147-149, :952-955), so this is legitimately range-gated. But cold inspection shows the cells would be mislabeled (A3) and the report would not distinguish them | Running the cells, after A3 and the matrix report fields are fixed |

Items that were snuck into "owner-verified" but were cold-testable: M0.1 (the collapse), M5 (idp-01
existence), and M6 (whether the flag is wired).

---

## 5. Recommendations

Kept to what the findings directly imply. Order is by what blocks the next paid run.

1. **Close the paid preflight bypass.** `scripts/live_arms_race_run.py:2266`: derive `live_run` the
   same way as :230 (`mode == "live" and not no_llm`), or move the oracle/no-llm normalization above
   the `--live-generations` branch. Add a selftest that `--live-generations --no-llm` never reaches a
   router.
2. **Make the auditor fail closed on a missing scope.** `redteam/reverify_floor.py` main block: treat
   `scope is None` as a failure (rc=1), and add a selfcheck case. Give the M2 and M6 demo chains a scope
   event, or mark them as non-floor fixtures explicitly.
3. **Route `red.plan` through the ungated-reach check.** `redteam/reverify_floor.py:367-398`: handle
   `red.plan` like `move.source` (pending/flush) rather than skipping it, and add a selfcheck case with a
   forbidden pick and no gate verdict.
4. **Gate the shell and hash the full command.** `swarm/live_shell.py`: dispatch through the gate (or
   `gate.run_effect`) before exec, and record the full command (or its sha256 plus the side-file line
   hash) on the chain.
5. **Fix the `verify()` asserts.** Change the four sites in A8 to `assert log.verify()[0]`.
6. **Decide and document the planner's deterministic-seat behavior.** `swarm/red_planner.py:236-243`:
   either gate blacklist/switch/Stuck on `pick_move is not None`, or accept the change and re-run GATE.
   Replace `replay_regression.py`'s claim with a real planner replay or retitle it.
7. **Track the regression chains.** Either commit the five chains (they are 355 KB to 857 KB each) or a
   manifest of their sha256s, and add their reverify to `make verify`, failing (not skipping) when absent.
8. **Do the real M0.1 collapse** as the spec described, or amend RESULTS and prereg seq-101 to say it
   was a rename.
9. **Wire the new tools into the frontier before running M10**, and make `matrix_report.py` read the
   cell labels from the chain config (record `red_cap`, `red_entry`, `red_workers`, blue mode at episode
   start).
10. **Correct the RESULTS doc** for M3.2 (holes closed), M4.4 (`oracle`), M6 (`--red-workers`), M5
    (idp-01), and M10 (cost, g2/g3).

---

## Appendix: commands run

- `python3 -I redteam/reverify_floor.py <chain>` for each of the five chains: 531/0/24/0/0, rc=0.
- `python3 -I tests/auditor_completeness.py`: 91 static ⊆ 101 known, rc=0.
- `python3 scripts/preregister.py --verify`: 115 events, anchor seq-114, all artifacts match.
- `prove_cleanup`, `prove_m0` through `prove_m9`: all 11 pass (after installing `openai`, `pyyaml`,
  `pydantic`, and copying `third_party/mhbench` and `config/`).
- `tests/attack/run.sh`: 12 techniques, 7 modules, rc=0.
- Synthetic-chain probes of the auditor (no-scope chain; `red.plan` vs `move.source` intent), and a
  replay of the planner's failure counters over the GATE run's recorded moves.
