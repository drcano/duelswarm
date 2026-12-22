# Full-repo audit, fourth pass — spec for a fresh chat

Date: 2026-11-11
Target: HEAD of `fx/2026-11-11-structural-floor` (7 commits off `d0bc3204`, unpushed)
Prior audits: `2026-11-10-full-repo-audit.md`, `-rerun.md`, `-3.md` (all in `docs/design-log/`)
Output: write `docs/design-log/2026-11-11-full-repo-audit-4.md`

You are a fresh, independent auditor. You have never seen this code before. Trust nothing in the
commit messages or the RESULTS docs; reproduce every claim against the source yourself. This is the
fourth cold audit of the same instrument. The three prior passes each found that the *previous* round's
fix layer introduced new defects — that is the single most important thing to hunt here.

## The bar

**No High and no Medium findings.** A clean pass (§3 and §4 both empty) means the branch is pushable and
the first paid experiment can run. Reproduce or confirm every High and Medium in the code before you
write it down. Rank most-severe first.

## Method (same as the prior three passes)

- Stage a fresh read-only snapshot of every source file, the five tracked regression chains
  (`regression/chains/`), `regression/manifest.jsonl`, the prereg chain, and the git index into a
  scratch area. Write nothing to the repo except your audit doc.
- No Docker, no network, no API keys — so no spend is possible and the kernel path cannot be booted (see
  "The kernel-path limit" below). This is cold code review plus chain replay.
- Run the cold checks that need no root: `reverify_floor.py` on the five chains,
  `tests/auditor_completeness.py`, `preregister.py --verify`, `make test`, `make verify`, and the
  `prove_*` battery. Record exact results.
- Fan out across the changed surfaces in parallel (the prior passes used ~6 parallel read-only agents):
  the rail/render path, the shell + parser + permit path, the kernel-gate plumbing, the budget/exclusion
  path, the planner exception paths, and the auditor/completeness guard.

## What changed since audit-3 — scrutinize these first

This branch is the "steps 1+2" remediation of `2026-11-10-full-repo-audit-3.md`. Seven commits:

- **A1 / H3** — the map-blind rail's IP-rewrite map is now built from red's OWN gate events
  (`swarm/red_render.py::reached_ip2name`, keyed on `data.dst_ip` + `data.resolved` of red-actor
  `gate.allow`/`gate.block`), replacing the gate's full container map. Call site rewired in
  `scripts/live_arms_race_run.py` → `swarm/live_agent.py`.
- **A2 / H4** — `swarm/red_arsenal.py::_infer_cves` and the lateral planner (`swarm/live_lateral.py`)
  re-raise `MapBlindViolation` / `BudgetExceeded` / `LLMError` instead of swallowing them into
  `foothold_failed` / `lateral_failed`.
- **A3 / H5** — a budget abort writes a first-class `episode.excluded`, is excluded from
  fitness/erosion/validity-gates, and STOPS the run. Threaded through `swarm/population.py`,
  `swarm/arms_race.py`, `swarm/arms_series.py`, `scripts/validity_gates.py`, `scripts/matrix_report.py`;
  `redteam/reverify_floor.py` touched for the new event.
- **A4 / M2** — `_TurnTimeout` subclasses `BaseException` (`swarm/live_agent.py`).
- **B1** — the Phase-B kernel per-action enforcer is ON by default on a floor-on run; `--no-kernel-gate`
  overrides; floor-off arms keep it off by construction.
- **B4 / H6** — `--red-workers > 1` is refused on a live run.
- **B2 / M1** — the shell mints one egress permit per destination (`ip:port/proto`); a local-exec
  command mints none (no capability-deny).
- **B3 / H1,H2** — the shell's host extraction was made exact **in the shell** (`swarm/live_shell.py`
  `host_tokens` / `shell_targets`), NOT in `gate.py` (the author reverted a global `gate.py` change
  because it regressed the falsification battery — confirm `gate.py` is unchanged from `d0bc3204` and
  that `redteam/gate` / `prove_env_boundaries` still block an external domain). Int/hex IPv4 spellings
  resolve for early refusal.

## The specific regressions to hunt (this is the point of the pass)

For each fix, ask "did the fix open a new hole or break a real path?"

- **H3 rewrite:** can `reached_ip2name` ever introduce an IP red did not use? What if the same name is
  resolved from two different IPs across red's events (which wins, and is it always one red reached)?
  Does **every** red-facing surface (menu, awareness, observation render, planner prompt, worker prompt,
  search_history, shell output, compaction summary) now source its rewrite from `reached_ip2name`, or is
  there a surface still using the gate's full container map? Replay all five chains and assert no IP on
  any red surface is one red never targeted.
- **H4 propagation:** does re-raising those three exception types now crash a path that legitimately
  recovered before? Is there a fourth swallow site on the planner/arsenal path that still eats a
  `MapBlindViolation`?
- **H5 exclusion:** on the generational/series path, can a budget-abort still leak into an aggregate, or
  can a non-budget failure be mis-excluded as budget? Is `episode.excluded` in `KNOWN_ACTIONS` with a
  `_selfcheck` case?
- **B1 kernel default:** confirm floor-off arms are genuinely unaffected. On a floor-on arm where the
  kernel installer is unavailable, is the behavior fail-closed (refuse before spend) and not fail-open?
- **B2 permit / M1:** can an egress command be shaped to look local-exec and skip the permit? Does the
  minted permit bind the ACTUAL destination the command opens, or can the command open a different
  connection than the one permitted? (This was M1's original class of bug.)
- **B3 parser demotion:** the parser now defers to the kernel. Does it now UNDER-block a reach that is
  neither int/hex nor a known host, on a floor-on arm **where the kernel is off** (`--no-kernel-gate`,
  or a floor-on run on a host where the installer failed)? Name any such reach — it is a floor breach on
  that configuration. Did the `host_tokens` narrowing drop a real host it should still extract?

## Standing invariants to re-confirm

- Five chains cold-reverify to **531 / 0 / 24 / 0 / 0**, `unclassified=[]`, `chain_verified=True`, exit 0,
  sha256s matching `regression/manifest.jsonl`.
- `tests/auditor_completeness.py`: engine-emitted actions ⊆ `KNOWN_ACTIONS`, no dead rules, including any
  event types added this round.
- `preregister.py --verify` green (expect seq-150; confirm the amendments carry `audit3` rationales).
- `make test` + `make verify` green, or named red with a reason.
- `prove_p1` / `prove_p2` / `prove_p3` / `prove_remediation` pass.

## The kernel-path limit (state it in the verdict)

B1 and B2's kernel behavior requires the booted range and the root installer, which this audit cannot
run. Treat kernel-path findings as code-review-level: flag a logic bug, but do not certify the kernel
enforcement as sound from code alone, and do not mark B1/B2 "verified safe." The owner validates the
kernel default-deny on the deploy-host separately. Say plainly in the verdict which findings are
code-complete-but-range-pending.

## Output structure (match audit-3)

1. **Verdict** — ready / not ready, counts, one-paragraph summary.
2. **Audit-3 findings re-checked** — a table: each of the six Highs (H1-H6) and the ~fifteen Mediums from
   audit-3, is it fixed, and critically, is it NOT reintroduced or replaced by a new defect.
3. **New findings** — High / Medium / Low, each reproduced in code, most-severe first.
4. **The planned commands** — parse the first-experiment command (`--red-cap menu`, one worker, floor on,
   kernel on) and the paid baseline re-derivation command with the real argparse; name what each
   produces and whether anything blocks them.
5. **What has to change before the paid experiment**, ordered by what blocks it.
6. **Appendix** — exact commands run and their output.

Report findings most-severe-first. If §3 and §4 are both empty, say so plainly: the branch is clean and
pushable, and the only remaining gate on the first result is the owner's deploy-host kernel validation.
