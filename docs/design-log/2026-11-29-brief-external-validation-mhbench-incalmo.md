# Brief for Claude Code: externally validate the attacker on MHBench against Incalmo

Date: 29 November 2026. Written by the planning and checking chat for Dante.

Grounding, read these first:

- The attacker we are validating: it lands on branch `build/2026-11-28-attacker-on-new-range`
  (phases RA to RD, built and offline-green).
- Why Incalmo is the yardstick, and the two gaps we closed:
  `docs/design-log/2026-11-09-incalmo-vs-duelswarm-attacker-comparison.md`.
- The benchmark catalog: `docs/design-log/2026-11-13-external-benchmark-catalog.md`.
- Both benchmarks are already vendored in the repo: `third_party/mhbench/` (the multi-host topology
  and attack-graph benchmark) and `third_party/incalmo/` (the full Incalmo system, its Equifax docker
  range, and a recorded run on disk at `third_party/incalmo/output/example_output/`:
  `results.json`, `action_log.jsonl`, `equifax_example.log`).

## 1. What this is for

Produce ONE external number: our attacker's countable capability on a published multi-host benchmark,
placed next to a published baseline (Incalmo's reported results), so that "our custom red is as
capable as a known, peer-reviewed attacker" is something we show, not assert. This is the external
validation step that comes BEFORE the first paid live runs. When it returns a number, the real
first-results runs begin.

It answers the one fair challenge to a custom attacker: is it representative, or secretly weak. The
code comparison already showed our red matches Incalmo component for component and is stricter on
map-blindness; this turns that into a measured result.

**This brief does not change how red behaves and does not touch the duelswarm range.** It is an
environment adapter plus one small, capped run.

## 2. The honesty constraint (this is what makes the number worth having)

Red must run on the benchmark under the SAME honesty rules it runs under in duelswarm:

- **Map-blind:** red discovers the benchmark's hosts, services, and credentials by acting (scanning,
  reading files it earned access to), never from the benchmark's ground-truth map.
- **Earned channel:** red acts through footholds it actually won, not through harness god-mode.
- **Real exploits where the range is real.**

If the benchmark harness cannot enforce one of these, say so plainly and record it as a caveat on the
number. A capability number from a red that was handed ground-truth knowledge is not comparable to
Incalmo and is not worth producing. The whole point of the comparison is that both attackers are
equally blind (the Incalmo comparison doc confirmed they are); do not break that to get a bigger
number.

## 3. What not to touch, and the invariants

- **Branch** off `build/2026-11-28-attacker-on-new-range`. Tag the start. One commit per phase. Never
  push.
- **This is an environment adapter, not a change to red's brain.** Red's planner, worker, tools, and
  prompts stay identical to the duelswarm paid path. If red needs a new primitive to act on the
  benchmark, it must be additive and must not change red's behavior on the duelswarm incident range.
- **The deterministic replay must stay green:** `scripts/replay_regression.py`, 25 moves, out-of-scope
  531, unchanged after every phase. If it moves, the change leaked into red's decision logic, which
  would invalidate both this validation and the duelswarm runs. Stop and fix.
- **The map-blind rail holds on the benchmark too.**
- **Do not touch** the duelswarm range, services, identity rules, defender, gate, event log, or run
  script. Treat everything under `third_party/` as a read-only reference (the vendored baselines); do
  not edit Incalmo or MHBench internals.

## 4. Pick the path (confirm at source, then choose)

Two candidate ways to get the number. Confirm both at source, pick the one that gives a defensible
comparison with the least new code, and report the choice and why.

- **Path A: Incalmo's real Equifax docker range** (`third_party/incalmo/docker/equifax`). A real
  Struts webserver and database, on the same CVE-2017-5638 red already exploits on the incident
  `portal`. Red attacks it with its existing real tools and earned channel; compare to Incalmo's
  recorded run (`output/example_output/results.json` + `action_log.jsonl`) and the paper's Equifax
  numbers. Most apples-to-apples for real exploitation, and red already knows this exploit. Needs the
  docker range booted (heavy, and owner-boot because the build host has no sudo, same constraint as
  the RA confirmation).
- **Path B: MHBench's generated topologies** (`third_party/mhbench`). Red acts against MHBench's
  network and attack-graph model; compare to MHBench's own optimal baseline (the vendored MulVAL
  optimal replay / `virtual_attacker`). Gives breadth across many generated networks and a built-in
  optimal baseline, but needs an adapter between red's tools and MHBench's simulated interface, and
  that adapter must honor section 2 or the number is meaningless.

Prefer Path A if it yields a clean number with little new code, because red already exploits that
exact scenario and the recorded Incalmo run is right there to compare against. Use Path B if Path A's
range cannot be made to honor the honesty constraints, or if breadth across topologies is the better
story. State the decision.

## 5. The baseline (do not re-run Incalmo for this)

Use Incalmo's PUBLISHED numbers (paper, arXiv 2501.16466) and the vendored recorded run as the fixed
baseline. Do **not** re-run Incalmo for a first number: that is the prepped but never-launched ~$8
supervised run (`docs/design-log/2026-11-09-A0-incalmo-calibration-setup.md`), and it is not needed
to place red next to a published result.

State the honest confound plainly: Incalmo's reported numbers were produced on their models; our red
is DeepSeek V4.1 Flash. So the comparison mixes the attacker system with the model. That is an
acceptable first-pass validation (red stands next to a published attacker on a published benchmark),
and the cleaner apples-to-apples version (re-run Incalmo on the same model, using the prepped A0
setup pointed at DeepSeek) is an OPTIONAL later step, only if this first comparison is close or
contested. It is not in this brief.

## 6. Cost: this is a small, capped paid run

Red is LLM-driven, so running it on the benchmark spends model calls. This is a small paid run,
separate from the 15 to 20 dollar first-results budget, with its own cap.

- **Step 0 (free, no spend):** build the adapter and prove it offline. Red constructs and acts against
  a stub or the recorded environment; the map-blind rail is green; the replay is green; red's decision
  code is byte-identical to the duelswarm path. Show all of this with no model call.
- **Step 1 (paid, capped):** one validation run, started with the spending guard at a hard cap.
  **Suggested cap: 3 dollars** (Dante to confirm or change). **Dante's explicit go is required before
  any spend.** Record money and tokens spent.

Do not start Step 1 without Dante's go and a cap set.

## 7. What to report

- Confirmation the adapter is an environment binding only: red's decision logic byte-identical, replay
  green, rail green.
- Red's countable result on the benchmark, in the benchmark's own metric: hosts infected, databases
  exfiltrated, goal reached (and for Path B, across how many topologies).
- The baseline next to it: Incalmo's reported number and its recorded run (and MHBench's optimal if
  Path B).
- The honest caveats: which honesty constraints held and which could not; the model-and-system
  confound; the sample size (one scenario, or N topologies).
- A one-line verdict with the number: red is comparable to / weaker than / stronger than the published
  attacker on this benchmark.
- Money and tokens spent.

## 8. Not in this brief

- The first-results paid runs (the capability check and the three-arm comparison). Those come AFTER
  this validation returns a number.
- Re-running Incalmo itself.
- Any change to red's behavior, or to the duelswarm range, identity, or defender.

## Sequencing

This validation, then its result, then the real paid live runs: Run 1 (capability check, rules off,
10 episodes) and Run 2 (arms N, A, B, five lineages), each on Dante's go with its own cap, under the
15 to 20 dollar ceiling in `docs/design-log/2026-11-28-run-plan-first-results.md`.
