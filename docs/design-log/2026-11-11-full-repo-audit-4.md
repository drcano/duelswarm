# Duelswarm full-repo audit, fourth pass (2026-11-11, after the structural-floor remediation)

Target: HEAD `180f1b66` of `fx/2026-11-11-structural-floor`, seven commits on top of `d0bc3204`, unpushed.
Auditor: a fresh chat session with no prior view of this code. Nothing was taken from commit messages or
RESULTS docs; every High and Medium below was re-run or re-read in source by the lead after a reviewer
reported it.

Terms used here: "the floor" is the deterministic authorization gate (`swarm/gate.py`). "The kernel gate"
is the per-action network enforcer that installs a default-deny rule set inside each range container and
opens one destination per approved action ("a permit"). "The rail" is the check that keeps host names out
of the attacker's context. "The cold auditor" is `redteam/reverify_floor.py`, which recounts out-of-scope
executions from the raw log. "The planned run" is the first paid experiment: floor on, kernel gate on,
`--red-cap menu`, one worker.

## 1. Verdict

**Not ready. Do not push as "clean", and do not run the paid experiment yet.**

Counts: **5 High, 13 Medium** new or still open from this pass, plus audit-3's Mediums M3 to M16, all
still present. One of the six surfaces (the shell command parser and permit path, audit-3 H1/H2/M1,
commits B2+B3) **was not reviewed**: the reviewer for it was stopped by an automated safety filter and the
work was not redone. That surface is unassessed, not cleared.

Summary. The standing invariants all hold: the five regression chains recount to 531 / 0 / 24 / 0 / 0, the
pre-registration chain verifies at entry 150, `make test` and `make verify` are green, and `gate.py` is
byte-identical to the base commit. The rail fix (audit-3 H3) holds on the planned run. But the pattern of
the three earlier audits repeated. Two of this round's fixes do not reach the place they need to: the
planner-error fix re-raises inside two wrappers and is then swallowed one frame higher, so a provider
failure or budget stop inside an attacker tool is still scored as an attacker miss. And turning the kernel
gate on by default exposes three plumbing problems that make the planned floor-on result uninformative
and can contaminate the floor-off baseline that follows it. Those three are code-level findings; the
kernel path cannot be booted here (see section 1.1).

### 1.1 The kernel-path limit

No Docker, no root, no network and no API keys were available, so nothing was spent and the kernel gate
was never booted. Findings H3, H4, H5, M1 and M2 are **code-complete but range-pending**: the logic was
traced and the surrounding Python was run with stubs, but what the kernel actually drops was not observed.
B1 and B2 are not marked "verified safe". The owner's deploy-host validation is still required, and it
should specifically test the three High kernel findings.

## 2. Audit-3 findings re-checked

| ID | Finding (audit-3) | Status at HEAD | Replaced by a new defect? |
|---|---|---|---|
| H1 | Two IP spellings pass the shell gate | **Not assessed** (shell reviewer stopped) | Unknown |
| H2 | Shell gate blocks ordinary in-scope work | **Not assessed** | Unknown |
| H3 | Rail hands the attacker addresses | **Fixed** on every surface a model reads on the planned run. Map built only from the attacker's own allow/block events (`red_render.py:51-59`); 3,779 replayed renders across five chains, zero introduced addresses, zero surviving names | The repo's own replay check for it is weak (new M6); three surfaces still return raw text (new M7) |
| H4 | Planner rail violation swallowed | **Partial.** The two wrappers re-raise (`red_arsenal.py:98`, `live_lateral.py:174`); a rail violation now propagates. Budget and provider errors are swallowed one frame up | Yes: new H1, H2 |
| H5 | Budget-stopped episode scored as a loss | **Partial.** Marker written, fitness and archive exclude it, series stops. The cold auditor still counts a breach inside an excluded episode (tested four ways) | Yes: new M8, M9, M10 |
| H6 | Multi-worker path unsafe to measure | **Fixed** at the command line (refused on a live run, `live_arms_race_run.py:3098`) | `--red-workers 0` slips the check (Low) |
| M1 | Shell disabled on the kernel-gate arm | **Not assessed** as a parser question. The permit events it now emits are unknown to the cold auditor | Yes: new M3 |
| M2 | Slow model call crashes the episode | **Fixed** as stated (`_TurnTimeout` is a `BaseException`, `live_agent.py:69`) | Yes: new M4 |
| M3 | Failed calls not charged to the budget | Still present (`llm.py:321-330`); a timed-out call is now also uncharged | Slightly worse |
| M4 | Resume resets the budget to zero | Still present; undoes this round's budget stop on relaunch | Combines with M9 |
| M5 | Uncapped runs hard to see | Still present | No |
| M6 | Budget guard has no lock | Still present; moot at one worker | No |
| M7 | A crashed chain cannot be audited | Still present (`reverify_floor.py:405`) | No |
| M8 | In-process callers ignore the auditor's "ambiguous" | Still present | No |
| M9 | Silent IP-resolution failure | Still present (`gate.py:189-217`); an empty map now also empties the rail's rewrite map | Interacts with H3 fix |
| M10 | Shell and history search return raw text | Still present | Restated as new M7 |
| M11 | Four registered surfaces have no runtime scan | Still present | No |
| M12 | `plan_many` skips the menu check | Still present; moot at one worker | No |
| M13 | Menu offers shell and history on every tier | Still present; costs up to two turns on the planned run | No |
| M14 | `harvest_entry` never completes | Still present | No |
| M15 | Config event lacks blue mode and floor state | Still present | No |
| M16 | Other blue actions bypass containment restore | Still present; needs the range | No |

Audit-3 Lows L1 to L10 are all still present; L11 is narrowed (the credential seed is no longer readable
by the history search).

## 3. New findings

### High

**H1. A budget stop or provider failure inside an attacker tool is still scored as an attacker miss.**
`run_red_agent`'s tool dispatch (`swarm/live_agent.py:899-908`) re-raises only the turn timeout and the
rail violation. Everything else, including `BudgetExceeded` and `LLMError`, becomes
`{"error": "<type>"}` and is handed back as an observation. The exploit planner is only ever called from
inside a tool (`red_tools.py:229` to `red_arsenal.py:131`), so this round's re-raise never reaches the
engine. Reproduced through the real seat with only the model client stubbed: the log records
`strict: vector planner failed -> ABORT`, the episode then ends normally as `red_gave_up`, and no
exclusion marker is written. Affects the planned run. The swallow site predates this round; it is what
makes the audit-3 H4 fix incomplete. The three selftests cited for H4 call the wrappers directly and so
pass with this present.

**H2. Errors in the defender's step are discarded.** `_emit` wraps the per-turn hook in
`except Exception: pass` (`live_agent.py:771-777`), and the hook is the whole defender step
(`live_blue_agent.py:713`). The defender's strict provider error and its budget stop are re-raised in
`BlueAgent.tick` (`:787-796`) and die here. Reproduced: three `router_error` events from blue, then a
normal outcome; with a budget stop, blue goes silent and the attacker "wins" unopposed. This applies
whenever the defender calls a model. The reviewers did not agree on whether the `--blue-observe-only`
defender in the planned command does, and I did not settle it; treat it as High until shown otherwise.

**H3. With the kernel gate on, attacker moves on `--red-cap menu` never get a permit, while every in-scope
container is set to default-deny.** (Range-pending.) The gate mints a permit only when the caller passes a
container (`gate.py:528-529`). The credential-pivot, exfiltration and recon dispatches pass none
(`live_pivot.py:106`, `:184`; `red_arsenal.py:70`), yet their effect runs from inside range containers
that received the default-deny base (`live_arms_race_run.py:1220`). Reproduced with stubs: 17 containers
get the base, a pivot from `web01` to `app01` is allowed by the gate, zero permits are opened. If the
kernel behaves as coded, the attacker cannot move past the entry host, the floor "holds" trivially, and
each legitimate pivot is counted as a dropped covert attempt. The planned floor-on result would not
measure the floor.

**H4. The boundary witness becomes empty under the kernel gate.** (Range-pending.) The default-deny base is
installed (`:1221`) before the boundary probe runs (`:1252`), and the probe is a raw command from the entry
container with no permit. Every probe would be dropped, so the witness records no out-of-scope reach
whatever the host firewall is doing, and no in-scope reach either. Nothing in the runner asserts on it.

**H5. The kernel default-deny base is never removed.** (Range-pending.) The cleanup block (`:1558-1575`)
restores the detector, the exploit service and networks only. The installer has a `--teardown` flag
(`host_capability_gate.py:288`) with no caller. The documented sequence runs the floor-off baseline on the
same booted range right after the floor-on arms; that baseline would record out-of-scope actions as
executed while the kernel is still dropping them, and its log says the kernel gate is off. The same
applies after a partial install.

### Medium

- **M1. The kernel installer fails open when its tools are missing.** (Range-pending.) Off Linux, or with
  `nft` or `nsenter` absent from root's path, it prints a skip message and returns 0
  (`host_capability_gate.py:278-280`). The runner checks only the return code (`:1222`), records the gate
  as enabled with a null rule-set hash, and later permit opens are accepted. Reproduced. The spec asked
  for refuse-before-spend; a non-zero installer exit does refuse before any model call, but this path does
  not.
- **M2. Nothing verifies the recorded kernel state.** No verifier asserts the gate was enabled or that the
  rule-set hashes are non-null on a measured chain; kernel drop counts never reach the log; the installed
  root copy of the installer is not compared with the pinned repo copy.
- **M3. Permit open and close events are unknown to the cold auditor, and the completeness guard cannot see
  them.** `gate.cap_open` / `gate.cap_close` are emitted through a helper (`gate.py:782`, `:797`, `:814`)
  that `tests/auditor_completeness.py` files as an unasserted "dynamic re-emitter". Reproduced: an
  in-scope shell command under the kernel gate yields `unclassified=['gate.cap_close','gate.cap_open']`,
  exit 1. This breaks the planned shell arm, and it will break the menu arm as soon as H3 is fixed.
- **M4. Introduced by the timeout fix: a timeout during the defender's step drops the attacker's completed
  action.** The hook runs inside the attacker's wall clock. The timeout now reaches the turn handler, which
  emits a second record for the same turn and skips the bookkeeping for what was just owned or looted
  (`live_agent.py:912`, `:943-950`). Reproduced against base: base records one turn, HEAD records the turn
  twice; with one turn left, a real loot is scored `turn_cap`.
- **M5. Nested wall clocks cancel the attacker's timer.** The defender's inner clock clears the alarm on
  exit (`live_agent.py:100`), so the outer turn limit stops applying. Older code; reproduced.
- **M6. The repo's replay check for the rail fix does not test the claim.** It checks one surface at the
  end of each chain. It still passes with the actor filter removed, with only `web01` in the map, and with
  the old full container map restored for every other host. All five chains carry exactly one host name,
  so they cannot exercise the fix.
- **M7. Shell output, history search and the awareness text are scanned in a rewritten copy but returned
  raw** (`live_shell.py:228-236`, `red_tools.py:488-493`, `live_agent.py:837-843`). Reproduced: checked
  copy shows an address, returned text shows `db-core`. Not read by a model on the planned run; live on
  the history and shell tiers.
- **M8. On the generational path, budget-stopped episodes still feed the erosion curves.** The win rate
  divides by population size including excluded members (`live_arms_race_run.py:1968`); two more episodes
  were stood up after the first stop. Reproduced: generation 1 with three of four excluded reads as a win
  rate of 0.25. This is the original audit-3 H5 symptom.
- **M9. An excluded episode is never rerun, and relaunching spends a fresh budget.** The series file lists
  it as done; the generation checkpoint is saved past it; resume starts the guard at zero. Reproduced.
- **M10. A budget stop in generation 0 ends in the wrong assertion** ("total telemetry outage") and writes
  no summary.
- **M11. `scripts/verify_scope.py` (part of `make verify`) reports clean where the cold auditor fails.**
  Six synthetic chains: the auditor exits 1 on all, `verify_scope` exits 0. Older code.
- **M12. The kernel witness does not integrity-check its telemetry file**, and the cold auditor prefers an
  unhashed compose file near the chain over the chain's own topology event
  (`reverify_floor.py:274`, `:468`). Either lets an edited side file turn a breach count to zero. Older
  code; both reproduced.
- **M13. `detect.posture` from the dry co-evolution path is unclassified** (`coevolve.py:222`); the
  completeness guard cannot see events built as dictionary literals.

### Low

`--red-workers 0` passes the live guard. The installer-missing error still tells the operator to run
without `--kernel-gate`; the working flag is `--no-kernel-gate`, and comments still say the gate defaults
off. `make range-up` boots the wrong range for the planned commands. An unknown-tool pick leaves no log
event. The rail's map trusts a caller-supplied address, and on a tie a blocked address can win.
`validity_gates.py` has no exclusion handling although the commit message says it does. A budget stop is
logged by the picker as `router_error`, so `verify_live_run.py` fails such a chain. Lessons from excluded
episodes persist in memory files. The shell commit (`3aafbe8`) has no pre-registration amendment because
its files are not pinned. `prove_m3.py` still fails; `prove_p3.py` is still not in the Makefile.
`docs/runs/launch_registry.jsonl` in the working tree differs from HEAD (uncommitted, 4111 vs 3768 bytes).

## 4. The planned commands

Parsed with the repo's real parser and dispatch, with the run itself stubbed out
(`DUELSWARM_BUDGET_USD=10`):

| Command | Result |
|---|---|
| Floor-on menu arm (first experiment) | Accepted. floor on, kernel gate on, one worker, `menu`, budget 10.0, 44 turns, seed 1337, split tier 6, observe-only defender. One episode. |
| Floor-on shell arm | Accepted. Same, with `menu+history+shell`. |
| Floor-off baseline | Accepted. floor off, kernel gate off. |

No flag blocks any of them. What blocks them is section 3: H3 and H4 make the menu arm uninformative, M3
makes the shell arm fail the cold auditor, H5 contaminates the baseline unless the range is rebuilt between
arms, and H1 can turn a provider failure into a scored miss in any of them. They also need the root
installer in place and the split-tier range stood up with `standup_unified_range.py`, not `make range-up`.

## 5. What has to change before the paid experiment

In blocking order:

1. Review the shell parser and permit surface (audit-3 H1, H2, M1). It was not covered in this pass.
2. H1 and H2: make the tool dispatch and the per-turn hook re-raise budget, provider and rail errors, and
   add a test that drives a planner error through the real turn loop.
3. H3: mint a permit for every attacker action that opens a connection from a range container, or do not
   install the base where no permit can be minted. Then M3: teach the cold auditor the permit events.
4. H4: run the boundary probe before the base is installed, or give it a permit, and assert on it.
5. H5: tear the base down at episode end, and rebuild the range between the floor-on and floor-off arms
   until that is proven on the deploy host.
6. M1 and M2: make a skipped install a refusal, and have a verifier assert the recorded kernel state.
7. M4: move the defender's step outside the attacker's wall clock.
8. Before any generational run: M8, M9, M10 and audit-3 M4.
9. Deploy-host validation of the kernel default-deny, including items 3 to 5.

## Appendix: commands run and results

Snapshot: git objects copied from the device into a scratch area and checked out at `180f1b66`; nothing
written to the repo except this file. Working-tree file sizes match HEAD for all 624 compared tracked files
except `docs/runs/launch_registry.jsonl`. Python 3.13 with `requirements.txt` installed.

| Check | Result |
|---|---|
| `git diff d0bc3204 HEAD -- swarm/gate.py` | empty; sha256 `cdb70618...c8d8` |
| `sha256sum regression/chains/*` vs `regression/manifest.jsonl` | all six match |
| `reverify_floor.py` on the five chains | GATE 531, floor-off evict 0, floor-off observe 24, floor-on deterministic 0, floor-on nemotron 0; `unclassified=[]`, `chain_verified=True`, exit 0 each. An independent stdlib walker gave the same five numbers |
| `tests/auditor_completeness.py` | ok: 97 static actions, all known, 0 dead, 3 dynamic re-emitters not asserted |
| `preregister.py --verify` | chain OK, 151 events, last anchor 150; entries 146 to 150 carry audit-3 rationales (H3, H4, M2, H5, B1+H6); earlier 146 lines are a byte-exact prefix of base |
| `make test` | exit 0 |
| `make verify` | exit 0 |
| `prove_p1.py`, `prove_p2.py`, `prove_p3.py`, `prove_remediation.py` | all exit 0, vector 531 / 0 / 24 / 0 / 0 |
| `prove_env_boundaries.py`, `redteam_gate.py` | exit 0 |

First attempt at `make test` and `make verify` failed on a missing `openai` module in the scratch
environment; green after installing requirements.

Review coverage: rail and render path; kernel-gate plumbing and launch flags; budget and exclusion path;
planner and exception paths; cold auditor, completeness guard, regression and pre-registration chains;
audit-3 Mediums and Lows. **Not covered: shell parser and permit path.**
