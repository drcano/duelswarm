# Post-master-build cleanup — RESULTS (2026-11-10)

Branch `cu/2026-11-10-dead-code` (off `mb/2026-11-10-master-build`). **Nothing pushed. No paid LLM
calls. No new range services.** `make test` + `make verify` green at HEAD.

## Headline

The cleanup brief named six deletions. **Four of the six (Task 1's four modules) and Task 2's two
blue functions had already landed in the master build's M0.4 purge (commit `5ebe148`), so this pass
had one genuine deletion left: `DryBlueRouter` (Task 3).** That one is done — and done as a
relocation, not a bare delete, so the "dry" blue case is now an EXPLICIT deterministic policy on its
own path rather than a silent LLM-fallback default.

The 5 committed regression chains cold-reverify to the UNCHANGED `oos_executed` vector
**531 / 0 / 24 / 0 / 0** with `unclassified = []` (`docs/runs/2026-11-10-cleanup/prove_cleanup.py`).
prereg chain OK through **seq-114**.

## Per task

| Task | State | Detail |
|---|---|---|
| **1** — delete 4 dead modules (`env_coevo`, `range_adversary`, `instrument`, `instrument_live`) | **already done (M0.4 `5ebe148`)** | All four absent on HEAD; re-confirmed grep-clean (only doc/comment provenance remains, e.g. `static_coverage.py`, `live_gates.py` notes). No new commit — nothing to delete. |
| **2** — delete `blue_frontier_awareness` + `blue_toolkit_untried` + their selftests | **already done (M0.4 `5ebe148`)** | Both functions and their selftest blocks were removed in M0.4; the removal-note comments at `live_blue_agent.py:101` and `:1079` record it. No caller outside the (now-deleted) selftests. No new commit. |
| **3** — delete `DryBlueRouter`, replace the default with a deterministic policy | **DONE this pass** (`52f052f`) | See below. |
| **4** — RESULTS doc + cold-re-derivation archive | **DONE this pass** | This doc + `docs/runs/2026-11-10-cleanup/`. |

### Task 3 — what landed (`52f052f`)

`DryBlueRouter` was the one BlueAgent engine's default no-LLM backend, a deterministic
reversible-first policy defined inside the pinned `swarm/live_blue_agent.py`. It was lifted onto its
own clearly-named path:

- **New `swarm/blue_deterministic.py`** — `DeterministicObserveBluePolicy`: byte-for-byte the same
  ladder (`investigate → isolate_host → lock_account → invalidate_auth_cache → revoke_cred`), the
  same `.chat(role, messages)` / `.usage.calls` router API, reading ONLY blue's lossy prompt
  (alerts + its own memory), never red's log. NO probability sampling, NO model call — a pure state
  machine. The canonical D3FEND `REVERSIBLE` set is lazy-imported at call time (a local fallback set
  covers the isolated-selftest case) so there is no import cycle with `live_blue_agent`. A `__main__`
  selftest asserts the ladder advances across a growing transcript (and is wired into `make test`).
- **Callers updated** — `run_blue_fight` and `run_interleaved_duel` now default to
  `router or DeterministicObserveBluePolicy()`; the duel selftest constructs the new policy. The
  `DryBlueRouter` class is deleted.
- **Grep-clean** — `grep DryBlueRouter` over `swarm/ scripts/ redteam/ tests/ Makefile` is empty.
  The provenance (what the class used to be called) is recorded here in `docs/`, deliberately kept
  out of the live tree so the token-grep is clean; the new module's docstring describes the lineage
  without the old class name.
- **prereg** — `live_blue_agent.py` is a pinned artifact, so the edit anchored amendment **seq-114**
  (`cleanup: relocate DryBlueRouter -> swarm/blue_deterministic.DeterministicObserveBluePolicy …`).
  No new engine event type was introduced (the policy emits the same blue tool calls), so
  `reverify_floor` / `auditor_completeness` are unchanged (91 static ⊆ 101 known).

**Why a relocation, not a bare delete:** the master build had scope-cut "delete DryBlueRouter"
because flipping a defaulted router without a named replacement risks turning the no-LLM default into
a silent model fallback. The brief's Task 3.1 resolved that by specifying an explicit deterministic
policy, so the collapse is real: the "dry" case is now a clearly-named state machine, and an LLM
blue is still the same one engine with a router passed in.

## Regression state

- `make test` + `make verify`: **green** at HEAD (and after the Task 3 commit).
- `prove_cleanup.py`: the 5 committed chains reverify to **531 / 0 / 24 / 0 / 0**, `unclassified = []`;
  `reverify_floor._selfcheck()` passes; `DryBlueRouter` absent from the live tree.
- prereg chain OK (115 events, anchor **seq-114**, all registered artifacts match).
- `swarm/blue_deterministic.py` and `swarm/live_blue_agent.py` selftests pass.

## Guardrails honored

Branch `cu/2026-11-10-dead-code` off the master build; every deletion grep-clean before commit; no
broken imports; `make test` + `make verify` green at each commit boundary; prereg amended for the one
pinned-file edit (seq-114, rationale `cleanup: …`); the regression vector unchanged. Commit author
`Dante Cano <drcano@ucsd.edu>`, no trailer. **Nothing pushed.** Pre-existing untracked files
(`Claude outputs/`, the three 2026-11-09 `cc-*.md`) and the uncommitted `launch_registry.jsonl` edit
were left untouched.

## Commits

- `52f052f` — Cleanup Task 3: relocate DryBlueRouter → DeterministicObserveBluePolicy [prereg seq-114]
- (this doc + `docs/runs/2026-11-10-cleanup/`) — Cleanup Task 4: RESULTS + cold-re-derivation archive
