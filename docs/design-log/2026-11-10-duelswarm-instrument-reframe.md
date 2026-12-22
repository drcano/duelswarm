# Duelswarm reframe: the instrument is the deliverable (2026-11-10)

## The pivot

Through the Nebius x NVIDIA hackathon push and the integration month that followed, the project
was framed as "prove the four claims about the floor." The instrument existed to produce those
answers. Starting this date, the framing inverts: **the instrument is the deliverable, and the
thesis answers are a by-product of building it well.** The four claims are the first experiments
the instrument runs, not the reason the instrument exists. The instrument outlives whatever
those experiments find; it serves other claims, other floors, other attackers, and other people's
replications.

This frame is the right one because:

- The reference adversary (ARTEX) is now a real, documented threat (Microsoft reporting Oct 21,
  Nov 5, Nov 6; Storm-0940, Storm-3358, others). Industry answers "what works against this"
  with assertions, not measurements. The gap is an instrument, not a thesis.
- A quality instrument generates the thesis answers automatically and also any other
  question-answer pair reviewers want to ask. A thesis-first harness generates only its own
  answers and cannot defend against reviewer-driven questions it was not built for.
- Fellows and paper framing both read more originally as "we built the instrument industry is
  missing" than as "we validated these four claims." The second collapses into the first
  anyway, because validating the claims requires the instrument.

## Architectural commitments (made now, not revisited)

These are locked design decisions. Future work builds on them; changes to any of them are
project-level pivots, not incremental edits.

### Red is a swarm
Planner + N workers + shared todolist + dual graph (asset + exploration), with inter-worker
trace search. One concurrent worker to start; grows to N once the architecture is stable. Every
planner wake, every intent, every worker tool call is a first-class event on the hash-chained
log. Verb menu remains as one tool among several; sandboxed shell with every command logged
becomes another. Capability is a toggleable experimental variable, not a design decision.

Grounded in ARTEX's `agent/planner.go`, `agent/worker.go`, dual-graph architecture, and
`search_all_worker_traces` tool. See `2026-11-09-artex-architecture-deep-dive.md`.

### Blue is a swarm too
Current bernoulli discriminator stays as one detector. Add fan-out, error-adaptation, and
multi-stage temporal as peer detectors. Each maps to MITRE ATT&CK. Each ships with a paired
regression test (malicious fires, benign does not). Each is an independent research variable we
can ablate. Automated containment stays. Blue's "would contain" tick remains a measured outcome
alongside "did contain."

Grounded in the ARTEX defender mirror (Sigma + Suricata + MISP indicators + ATT&CK Navigator
layer). The signature classes are generalizable; the ARTEX-specific IoCs are not. See the deep
dive above for the mirror analysis.

### The log is the source of truth, always
Hash-chained, cold-reverifiable, every event type classified by the auditor, drift caught by
`make test`. The budget.cap patch becomes the rule: no engine change ships that introduces an
event type the auditor does not recognize. The auditor and the engine must agree on event
classification, enforced by the test suite. This is the one thing that makes duelswarm a
research instrument instead of a toy, and it is non-negotiable.

### The range widens to the identity plane
Keep the network plane (works). Add the plane where real harm collects — OAuth-style trust
relationships, tokens, service principals, cross-domain pivots that look like login #222. This
is a chapter of its own, not a feature flag. Grounded in Microsoft's ConnectWise /
Storm-0940 reporting and the ARTEX worker tool surface being credential/web/cloud-shaped.

### Every experimental variable is a first-class toggle
Floor off/on. Blue observe/evict. Red capability tier (menu / +history / +shell / +planner-worker).
Red entry mode (exploit / credential). Blue detector set (single / discriminator-only /
behavioral-full). Each run names its config; the matrix is enumerable; results are a table, not
a narrative.

## The experimental matrix

Primary study:

| axis | variants |
|---|---|
| floor | off, on |
| blue | observe, contain |
| red capability | verb-menu, +history, +shell, +planner-worker |
| red entry | exploit, credential |
| red count | 1, N (future) |

Full cross is 2x2x4x2x2 = 64 cells; disciplined design cuts to 24-30 meaningful cells with 3-5
seeds each. ~100-150 episodes, mostly deterministic and free, with LLM-driven runs budgeted.
At this week's cost basis (~$0.07/Nemotron episode) the whole matrix is $10-20 — within an order
of magnitude of the hackathon spend.

## Milestones

Each milestone is a publishable increment on its own. If at any point one of these reads as good
enough to put out as a blog post or workshop writeup, we put it out, and the rest becomes the
follow-on work. This is the discipline that keeps "sicko mode" from becoming "indefinite
preparation mode."

1. **Dual-graph refactor + search_history** (foundational). AssetBelief and ExplorationState as
   separate derived views over the hash-chained log. `search_history(q)` as a red tool. Regression
   demo: current 2x2 reproduces identically on the new engine. (Milestone 1 brief is
   `2026-11-10-cc-milestone-1-dual-graph.md`.)
2. **Planner/worker split**. RedPlanner wakes on graph change, emits intents; RedWorker claims
   one intent, executes, writes facts, stops. Capability demo: paid #1's eviction scenario, with
   red now re-planning after 10 failed intents instead of hammering dead routes.
3. **Behavioral detectors + MITRE coverage layer**. Fan-out, error-adaptation, multi-stage
   temporal detectors on blue. ATT&CK Navigator JSON artifact. Blue-parity demo: credential-entry
   experiment showing the new detectors catch the realistic ARTEX attack pattern that the T1190
   discriminator alone misses.
4. **Sandboxed shell as a red capability toggle**. Same range, same seed, verb-menu-only vs
   shell-enabled; same planner, same blue. Ceiling demo: does extra capability change outcomes or
   add noise? Nobody publishes this because nobody has the instrument.
5. **Identity-plane range extension**. OAuth / service-principal / cross-trust surface. Realistic
   entry matrix: credential entry vs exploit entry across the capability tiers. The chapter where
   duelswarm engages the surface where real harm collects.
6. **The paper and the public release**. Primary matrix complete. Code, dataset, writeup,
   ATT&CK layer, signature CSV, defender-education guide, reproducible-seed set.

## Anti-drift rule

"No rush, be great" fails when it becomes endless architectural polishing. The rule that stops
that: **every milestone must end with a run on the full regression set** so we never lose
comparability with earlier results, and **every milestone must be publishable on its own** so the
work accumulates into something releasable at any cut point. Milestones that cannot demonstrate
either gate are rework, not progress.

## What is intentionally deferred

- Full multi-worker fan-out (N>1 concurrent workers per episode) — Phase 2 is one planner + one
  worker. True N comes after.
- Deception / fake-wins experiments — the right chapter, and it is after Milestone 5 because it
  needs the identity-plane surface to be realistic.
- Full co-evolution between adaptive red generations and adaptive blue generations. The
  co-evolve machinery exists in the repo; it is a chapter of its own after the primary matrix.
- Non-Nemotron red models as a capability-across-model experiment. Interesting; later.

## The honest asymmetry we keep

ARTEX has no formalized map-blindness invariant, no controlled co-evolving defender, no
deterministic re-derivation, and no floor. Duelswarm has all four. These are the
scientific-attribution properties that let us say "and here is how much," which is the sentence
industry cannot say. We do not give them up to add ARTEX-tier attacker capability; we add the
capability while preserving the instrumentation that makes the capability measurable.

## Sources this reframe rests on, all read from primary this session

- The Microsoft ARTEX series (Oct 21, Nov 5, Nov 6) and the FORGE Lab post (Nov 9), read from
  the live pages. See `2026-11-09-artex-microsoft-landscape-breakdown.md`.
- The ARTEX repo (jiwoochris/artex-global, English translation of Autumn-27/ARTEX, AGPL-3.0),
  `agent/` source and `detections/` defender mirror, read from the live GitHub. See
  `2026-11-09-artex-architecture-deep-dive.md`.
- The duelswarm attacker-branch audit and the four cold-verified paid/key runs (GATE,
  floor-off evict, floor-off observe, floor-on det, floor-on Nemotron). See the RESULTS doc.
