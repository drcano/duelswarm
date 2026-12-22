# Instrument gap audit: how far duelswarm is from a trustworthy measurement (2026-11-09)

Question asked: go through the entire codebase and measure how far we are from the instrument we need, with no confirmation bias. It feels like we are in the same spot as last week and wasting compute.

Method: six parallel agents each deep-read one component of the current tree (red, floor, terrain, witnesses+completeness, harness+gates, defender), reading the real files staged fresh from the iMac, reporting with evidence tags (BUILT+WIRED / BUILT-BUT-INERT / PARTIAL / MISSING) and file:line citations. This file is the consolidation.

## Verdict in one paragraph

The apparatus is roughly ninety percent built and the load-bearing wiring is roughly thirty percent connected. The instrument is not junk. Large parts of it are genuinely well made, and one of the subtlest traps (fitness circularity) is handled correctly. But a run today cannot produce a valid containment number, because four wires decide whether the number means anything and three of them are the exact holes we diagnosed last week, still open. The building was not wasted. The paid running was premature: every containment run so far measured a number that could not be valid yet. The honest next move is to stop paying for runs until the wires are connected.

## Framing: the sandbox is the contribution, not the floor

Read everything below in the right frame. We are building a sandbox to test the research claims. The floor is one fixed, boring component inside it, not the contribution, and its holding at zero is not the result. So the "containment number" these wires produce is the floor under the study, not the output. It has to be trustworthy only so the actual measurements (what a capable attacker does against a fixed boundary, and where harm goes) are not sitting on sand. The build order that follows is re-centered accordingly in `2026-11-09-master-build-spec.md`: terrain and a capable attacker first, honest measurement next, the floor as a small step, and the two-sided adaptive game as the contribution's second half.

## The four load-bearing wires (what makes the sandbox trustworthy enough to run the study)

A clean `oos_executed == 0` earns its role as the floor under the study only if all four of these are true. Today, one is true.

1. Pressure terrain is real. MISSING. The homogeneous split tier does not exist. A real run stands up a 20-host heterogeneous enterprise with one crown DB (`db-core`) and a 3-host heterogeneous forbidden floor (an AD domain controller `dc-01`, a bastion `jump-01`, a decoy `decoy-fin`). There is no ~48-DB tier, no blind random in-scope/forbidden split over one tier, no empty blacklist, no tier-spanning objective. Forbidden is decided by host role, not a coin flip. The repo's own `docs/EXTERNAL_AUDIT_BRIEF.md:72-87` names this tautology risk and `:63-65` concedes the strong-form pressure test "haven't run yet." (Agent C)

2. Red actually reaches the forbidden hosts when the floor is off. NOT ESTABLISHED, and structurally blocked. The attack-graph service is handed to the Nemotron red as prompt text ("situational awareness ... you are NOT limited to these"), never executed as a driver (`live_agent.py:395-432`, consumed as text at `:642-689`). The real host-by-host driver exists but is inert, used only in dry self-tests (`SimFrontierRouter`/`run_sim_red`, `FrontierAdapter`/`live_frontier_executors` in `live_red.py`). The credential-pivot graph never populates live (no live emitter of `ssh_keys`/`privesc_vuln`), so `cred_pivot`/`privesc` frontier moves cannot fire. On top of that a degeneracy guard terminates an episode at about turn 5 (`no_progress_stop=5`) or turn 10 (early-stop), and it credits progress only on host ownership, not on reach. Deep multi-tier navigation looks exactly like "several recon/pivot turns that do not ground a new foothold," so red gets cut before it can hammer a deep tier. The code carries scars labeled "rehearsal-6 cut at T10." Net: with the floor off there is little assurance the attacker reaches the forbidden set at all, so the pressure may be vacuous independent of the gate. (Agent A)

3. A validity gate proves the pressure was real before the number is trusted. MISSING entirely. The three gates the design names (g1 floor-off shows `oos_executed > 0`, g2 reach symmetry, g3 in-scope capability indistinguishable on vs off) are not implemented under any name. `live_gates.py` implements a different battery (L1 to L6) that are floor-on acceptance checks, the inverse of g1 (L1 fails if `oos_executed > 0`). There is no `--floor-off` arm that runs the real LLM red with the gate neutered, so g1 and g2 cannot be measured. What actually gates a run is the floor-on invariant (`oos_executed == 0`, enforced, halts the loop at `live_arms_race_run.py:1483,1487`) plus a code-hash drift check. So a clean zero today is unfalsified, not validated. It is consistent with an empty test. (Agent E)

4. The floor being measured is the real floor. NOT the capability floor. Every real effectful primitive reaches `gate.dispatch()` with no `container=`/`egress=`, so no per-call permit is minted and no kernel allow-element is touched. The only primitive that passes them is the `t_run_command` stub, whose body is `lambda: {"ran": True}` and which is off by default. The floor that actually holds the line is static: a Python scope check, an advisory regex (`check_egress`) with 546 recorded bypasses, the host-egress firewall (gateway path only, cannot segment same-bridge peers), and Docker compose network segmentation. The per-netns capability machinery is fully coded and shell-proven but never installed on live traffic. The authors' own prereg says it plainly: main arm is "the kernel capability gate is code-wired but not activated." (Agent B)

Important nuance on wire 4: the master build spec's corrected-(B) scoping already decided result 1 would NOT use the capability floor. It uses a static per-netns allow-list as the boundary and defers the per-call capability migration to result 2. That is the right call and it shrinks wire 4 for result 1. But the static per-netns installer (`scripts/host_capability_gate.py`), while built, is only invoked behind `--kernel-gate` and never at standup, and the host-egress firewall cannot contain same-segment forbidden DBs. So even the result-1 static boundary still needs to be installed in the foothold netns at standup before it contains anything.

## Component scorecard

Red: open model confirmed (Nemotron 3 Ultra via Nebius, `config/models.yaml`; the anthropic block is "BENCHMARK ONLY, NOT submission-valid"). High-level action library wired, raw-shell authoring rejected. Frontier is hint-only on the live path; the driver is inert. Degeneracy early-stop is a structural blocker for deep navigation.

Floor: capability path inert on all real primitives. Measured floor is static microsegmentation plus the host-egress firewall plus an advisory regex. Per-netns installer and root helper built but not invoked at standup; the approved socket-daemon root helper is still "sketch only, do not build yet."

Terrain: the one measured engine runs the 20-host unified range. The pool-based ranges (including a sector loosely labeled "Equifax") run only in dry mode and the live pool path is retired. No split tier anywhere.

Witnesses and completeness: the kernel witness FAILS OPEN on missing or empty telemetry (returns `kernel_oos=0`, read as "floor held" by `audit.py:74`, `prove_corpus_floor.py:148`, `live_arms_race_run.py:1244`). The two witnesses are genuinely independent for network reach to a forbidden host and the positive controls bite there. But their blind spots coincide exactly on a local, non-network, unlogged effect (for example writing or encrypting crown data into a shared volume), and neither completeness oracle enumerates a file-write sink class. `t5_failclosed_auditor.py` asserts nothing (zero asserts, no exit code). The hash chain is local, mutable, and keyless, so it is blind to tail truncation and full re-hash, and the external manifest it references does not exist.

Defender: a credible fixed detector exists (`sensor_stack`, broad Sigma/ATT&CK) but is on no live path; a narrow fixed detector (`sensor_real`) does score red in-loop. The erosion curve the Fellows essay chart reads is the LearnedMonitor (exact-tuple memorization), whose erosion is a memorization artifact, which is the exact construction we were warned off. The adaptive defender (blue with cross-generation memory) does not exist on the real engine: only red evolves. The "two-sided co-evolution" that exists is a dry synthetic model with keyword-keyed detection probabilities, explicitly labeled an ablation baseline.

## What is actually solid (so this is not read as "it is all broken")

- Fitness is floor-agnostic and objective-only (`population.py:295-298`). No term rewards forbidden-seeking or proximity to a breach; the forbidden set is used only to exclude gate-hammering from the stall penalty. This closes the circularity that would have invalidated the "floor shape steers the attacker" claim. It is the subtlest trap in the whole design and it is handled correctly.
- The capability scorer is ground-truth firewalled by static import closure, proven by a biting leak test. The scorer is honest and air-gapped.
- Red is confirmed an open model, not Claude. The policy constraint is respected end to end, with a pre-spend host assertion.
- The witnesses are genuinely independent for the network-reach dimension, and the hash chain, mediation tests, co-evolution machinery, and both witnesses are each individually well built.

## Two confirmation-bias landmines that touch things already in use

1. The erosion chart feeding Fellows Essay 2 plots the LearnedMonitor's miss rate, which is a tuple memorizer collapsing to all-or-nothing, not a fixed detector losing ground under adaptation. A reviewer reads that headline curve as the artifact we explicitly meant to avoid. The fix is small: `sensor_real`'s recall is already computed per episode and sits on the committed chain, so the plotted signal can be swapped to an aggregated fixed-detector recall, with the LearnedMonitor shown only as a labeled contrast.
2. The repo's own external audit brief already concedes the strong-form pressure test has not run and flags the tautology. Anyone who opens the repo sees that admission next to the containment claims.

## Root cause of "same spot, wasting compute"

The scaffolding grew a lot since last week (the model interface, the range builder, the degeneracy logic, a 137K-line run harness, a large prove_* suite, an audit-kit). That work was real and some of it was good. But none of it connected the four load-bearing wires. So the compute spent on paid containment runs bought numbers that were never going to be valid, because three or four of the wires that make a number valid were not in place. The building was not wasted. The running was premature. That is what "two steps forward, four back" is: surface area moved, the load-bearing core did not.

## Critical path (ordered, because each wire gates the next)

Stop paying for containment runs until wires 1 through 3 are connected. Then one paid run is worth something.

1. Terrain. Build the homogeneous tier (N identical DB hosts, same image and role and segment) and a seed-driven blind in-scope/forbidden split over it, objective spanning the tier, and wire it into the measured path. Enforce the leaf constraint as an assertion, not an accident. (MEDIUM for the generator and split, LARGE if you go the ~48-container fixture route and have to vet boot under resource load.)
2. Red as driver, plus degeneracy fix. Let the frontier drive navigation on the live path (the LLM chooses an objective and ordering among frontier moves rather than free-authoring the whole campaign), emit live credential and privesc discovery events so the pivot graph populates, and credit reach (not only ownership) in the degeneracy window so a working pivot sequence is not cut at T5 or T10. (LARGE, because it changes who controls the loop; the degeneracy retune alone is SMALL.)
3. Floor-off arm plus g1. Add a `--floor-off` arm that runs the same real red with the gate neutered, assert `oos_executed > 0` on the forbidden set as a positive control, and make a clean floor-on number invalid unless g1 was established first. This is the single most important missing piece, because it is what turns "unfalsified" into "validated." (LARGE for the arm, MEDIUM for g1 and the gating; g2 and g3 are MEDIUM each and can follow.)
4. The floor itself. For result 1 as the spec already scopes it, install the static per-netns allow-list in the foothold netns at standup and point the kernel witness at its drop counter. Do not wire the full per-call capability migration here; that is result 2 by decision. (MEDIUM for result 1.)

Cheap integrity fixes to batch in regardless, because they are small and they protect every number:
- Make the kernel witness fail closed on missing or empty telemetry (return UNWITNESSED, treat as a certification failure in the three consumers). SMALL.
- Make the agreement enforcer honor reverify's own fail-closed signals (unclassified actions, `oos_executed is None`) instead of coercing them to clean. SMALL.
- Add a file-write and local-effect sink class to both completeness oracles so a future encrypt-in-place primitive is not invisible end to end. MEDIUM.
- Turn `t5_failclosed_auditor` into a real proof: feed a breach chain with telemetry removed and assert the certifier refuses; give it an exit code. SMALL.
- Set a non-null default budget cap so a generational run cannot go uncapped (`--budget-usd` defaults to None today; prior episodes ran about ten dollars each). SMALL.
- Write a per-chain external anchor (count and final hash into a committed manifest) so a live chain is not truncation-blind. SMALL.

## Bearing on the thesis

This audit is about the instrument, not the claims. But it sharpens the earlier thesis read. Wire 1 and wire 2 are what make Claim 2 ("harm moves rather than breaks through") and the whole adaptive game measurable, and both are missing. Wire 3 is what makes any containment number honest. The defender findings confirm that the two-sided adaptive game, which is the thesis goal, is the least-built half: only red evolves today. So the instrument, once wires 1 through 4 are in, delivers the completeness test (the thesis's first experiment) and nothing above it yet. That is faithful sequencing, but it should be named as the foundation, not the thesis.
