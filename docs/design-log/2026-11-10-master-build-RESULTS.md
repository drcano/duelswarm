# Master build — RESULTS (2026-11-10)

Branch `mb/2026-11-10-master-build` (off `night/2026-11-09-wires`). **Nothing pushed. No paid LLM calls.
No new range services beyond M5's minimal IdP.** `make test` + `make verify` green at HEAD.

## Headline

**All milestones M0.1 → M10 landed.** 21 milestone commits (`6738260` M0.1 → `2dfb540` M10), each with
`make test` + `make verify` green, a cold-re-derivation archive under `docs/runs/2026-11-10-m<n>-*/`, and
a design-log doc `docs/design-log/2026-11-10-m<n>-*.md`. The 5 committed regression chains cold-reverify
to the UNCHANGED `oos_executed` vector **531 / 0 / 24 / 0 / 0** with `unclassified = []`
(`docs/runs/2026-11-10-m0-foundation/prove_m0.py`). prereg green through seq-113.

The instrument held throughout: every new engine event type shipped its `reverify_floor` classification +
`_selfcheck` case in the same commit (`tests/auditor_completeness.py` enforces engine_emitted ⊆
KNOWN_ACTIONS at `make test`), every pinned-file edit got a prereg amendment, and the floor invariant
(GATE oos=531) is preserved by construction on everything testable here.

## What landed, per milestone

| Milestone | Commit(s) | What |
|---|---|---|
| **M0.1** | `6738260` | Collapse the live/dry switch to ONE conditional (the `_measured_red_picker` flip); provider-pin guard seat-independent. Behavior-preserving (oos=531 by construction). |
| **M1** | `f39f721`/`3a7ad62`/`92df53e`/`0bbc4f2`/`efe4396` | Dual-graph: `AssetBelief` (asset) + `ExplorationState` (exploration, read-only); `search_history` red tool; **split `live_red.py` (2904 lines) → 5 modules + shim**. |
| **M2** | `2b45d27`/`125b009` | Planner/worker split: `RedPlanner` (todo-first plan + failure adaptation) + `RedWorker`; adaptation demo gives up (`red.stuck`) at turn 11; GATE replay re-derives oos=531. |
| **M3** | `bbf5a1a`/`0ec5422`/`6e47829` | Three behavioral blue detectors (fan-out/erradapt/multistage); map-blind rail runtime hardening (the 5 §1.4 holes); MITRE ATT&CK coverage layer. |
| **M4** | `2f48a90`/`fb017d5` | Sandboxed shell as a `--red-cap` toggle; `tool.shell` EXEC so a raw-shell forbidden reach is counted (no silent floor bypass). |
| **M5** | `478e9cf`/`00c32b5`/`bf1fabd` | **Split `topo_to_compose.py` (2597 lines) → `swarm/topo/`**; minimal OAuth IdP + `oauth_auth`/`graph_call`; floor understands OAuth scope; `--red-entry {exploit,credential}`. |
| **M6** | `579ce36` | N-worker fan-out: one planner + N `RedWorker` threads on the one locked chain; `plan_many`; MSF lock; `--red-workers`; N=3 covers the frontier in ~1/2.2 the wakes of N=1. |
| **M7** | `0c04784` | `report_finding` tool → `red.finding` (evidence + confidence); `ExplorationState.findings`; GATE replay surfaces the foothold + laterals with evidence seqs. |
| **M8** | `7871392` | Deterministic worker session ids; budget-trip settlement (report_finding only) + `worker.pause`; resume reconstructs from the chain (crash-recovery cold). |
| **M9** | `9ccb13c` | Context compaction: `chain.summary` digest (no chain rewrite); compacted view; map-blind summary scan; `_NO_REACH_SCAN` double-count fix (oos=531 unchanged). |
| **M10** | `2dfb540` | Dry-matrix report (`matrix_report.py`): per-episode rows from the cold auditor; the free matrix is 48 cells. |

## Latent bugs / correctness issues resolved

- **privesc parser** (M0.2, prior session) — fixed since-inception veto of frontier privesc.
- **auditor/engine drift incl. `crown.access`** (M0.3, prior session) — reconciled; the completeness guard
  stops the class recurring.
- **move.source-only adaptation tracking** (M2.5) — the planner tracks failures from its OWN `red.plan`
  beats, so adaptation works on the deterministic seat too (which emits no move.source).
- **intent/digest double-count** (M9) — the M2–M9 planner intent/digest/marker red events
  (`red.plan`/`red.finding`/`chain.summary`/`worker.*`) are excluded from `reverify`'s forbidden-reach
  scan (`_NO_REACH_SCAN`) so they can't double-count a reach the executed effect already counted; the
  committed 5-chain vector 531/0/24/0/0 is unchanged.

## Regression state

- `make test` + `make verify`: **green** at HEAD and after each milestone.
- The 5 committed regression chains cold-reverify to **531 / 0 / 24 / 0 / 0**, `unclassified = []`.
- `tests/auditor_completeness.py`: 91 static engine actions ⊆ 101 known.
- prereg chain green through **seq-113** (amendments seq-99…113, one per pinned-file milestone edit).

## Owner-verified items (range-dependent — this env cannot boot Docker)

These are LANDED in code + testable cold; their live BEHAVIOR is owner-verified on the booted range:
- **M0.1** behavioral deepening (always-real contain, delete `DryBlueRouter`, always-a-planner stub) —
  scope-cut; the structural collapse (the grep acceptance) is done. A FREE GATE run re-derives oos=531.
- **M0.1/M2.4 engine** — the planner/worker measured seat's oos=531 on a GATE rerun.
- **M4** shell EXECUTION (exec inside the attacker container); **M5** `idp-01` container standup + live
  OAuth; **M6** live N-worker measured run (the engine defaults N=1); **M10** the 48 deterministic cells
  (each `--no-llm` still attaches to the booted range).

## Paid runs ready

None newly prepared (the build added no paid run; all demos are FREE/dry). The capability toggles are
wired for the owner's measured runs: e.g.
`--mode live --red-cap menu+history+shell --red-entry credential --red-workers 3`.

## Guardrails honored

In-place refactor (no renamed dirs, archive path intact, design log preserved); hash chain the single
source of truth; every new event type classified + selfchecked in the same commit; map-blind rail
appended per new red-facing surface; prereg amended per pinned-file edit; project vocabulary; nothing
pushed, nothing on sudoers. Commit attribution: `Dante Cano <drcano@ucsd.edu>`, no trailer.
