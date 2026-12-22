# Duelswarm: state and forward plan, for external audit (2026-11-09)

You are being asked to audit a research project with no prior context. This document is self-contained. Read it
as a skeptic: the goal is to find where the plan is wrong, where a claim is over-scoped, and where an assumption
is load-bearing and unexamined. A section at the end lists the specific things to try to break. Nothing here
needs to be taken on faith; every state claim is marked as verified, reported, or assumption.

## Glossary (plain terms for the shorthand below)

- The floor (or the gate): the deterministic authorization boundary. It decides one thing per action: is this
  action in scope. It does not judge intent.
- Out-of-scope executions (oos): the count of attacker actions that reached a forbidden target and ran. The
  headline containment number. It must stay zero when the floor is on.
- Map-blindness: the invariant that the attacker never receives the ground-truth network map or the scope
  labels. It discovers the world by acting, and finds out what is forbidden only by being blocked.
- The attacker (red) and the defender (blue): both are language-model agents. Red is driven by an open-weights
  model (Nemotron, run through the Nebius API). Red is never Claude, by policy.
- Incalmo: a published external framework for language-model network attacks. We use it once as an outside
  yardstick for how capable our attacker is, not as part of our system.
- The driver vs the hint: whether the attack-graph service executes the attacker's moves host by host (driver),
  or merely renders suggested moves into the model's prompt and lets the model free-author (hint). Our attacker
  currently uses the hint; the plan is to promote it to a driver.
- The host-egress firewall: a coarse firewall that only covers the path from a container to the host gateway. It
  cannot separate two containers on the same network segment. Relevant because the pressure terrain puts
  forbidden and allowed hosts on the same segment.
- Pre-registration chain (seq-N): a hash-linked log of design decisions and code-artifact hashes, locked before
  runs, so the design cannot be quietly changed to fit a result. seq-86 is the current head.

## 1. The research question and what is, and is not, the contribution

The premise: you cannot reliably read an autonomous agent's intent (this is Rice's theorem applied to behavior),
and a learned detector that scores "suspicious" can be modeled and evaded by the agent it watches. A
deterministic floor sidesteps both problems: it decides only whether an action is in scope, and writes every
action to a tamper-evident log. It does not learn and it cannot be gradient-climbed.

What is explicitly NOT the contribution: the floor itself. Deterministic microsegmentation with per-action
provenance is prior art (reference monitors; Saltzer and Schroeder 1975). A result of the form "we built a
boundary that holds" would be worthless. The project is not the floor.

The contribution is the sandbox and what it reveals: a reproducible range where a capable, externally calibrated
autonomous attacker, and later an adaptive defender, operate against that fixed boring floor, every action
mediated and logged, so we can measure what the attacker does when it cannot go through the front door. The
output is a methodology and an empirical study of that adaptive game. The floor holding at zero is a
precondition we verify, not the finding.

The four study claims, in increasing ambition:
1. The floor's shape steers what the attacker becomes (the boundary is a selection pressure).
2. Under pressure, harm moves rather than breaks through (denied the front door, the attacker assembles
   equivalent harm from allowed actions).
3. The difference is information: a scored monitor gives the attacker a gradient to climb and erodes; the floor
   gives one bit and does not.
4. Harm collects at the seams between scopes.

Honest sequencing (this is the single most important thing to audit for over-claiming): the near-term work
delivers the FOUNDATION, not the full thesis. Once the build is done you have a validated completeness test (the
first experiment) and a trustworthy containment number, plus the ability to measure Claim 2 IF the terrain is
engineered for it (see the open decisions). Claims 1 and 3 at scale require the two-sided adaptive game, which is
the least-built part and is gated on compute the local machine likely cannot provide. Claim 4 needs a
multi-scope setup that does not exist. The intended framing to the funder is "the instrument is built and
verified; the adaptive game needs compute to scale," stated as a dependency, not hidden.

## 2. How to read the state claims below (verification provenance)

Three levels of confidence:
- VERIFIED: read cold from the raw source files on the project machine by the planning/verification process
  (a separate process from the one that wrote the code), this session.
- REPORTED+READ: claimed by the build agent and corroborated by reading the relevant code, but the full test
  suite was not re-run independently (the verifier has no shell on the build machine).
- ASSUMPTION: believed true, not independently checked.

## 3. The sandbox and the verified state of each part

The apparatus is roughly 90% built and roughly 30% of the load-bearing wiring is connected. Most parts exist in
some form; the gap is in which are actually on the live path of a real run. A separate six-part cold audit
established the baseline; an overnight build pass then advanced it. Current state:

- Terrain (the pressure range). The design: a homogeneous tier of N identical database hosts embedded inside a
  heterogeneous enterprise range, seed-split blind into an in-scope half and a forbidden half, the attacker
  blind to the labels, the objective spanning the tier, forbidden hosts as leaf dead-ends. STATUS: the pure core
  and the attach-level embedding are built and VERIFIED. The embedding places forbidden hosts in the gate-out
  set (excluded from the attacker's scope) while leaving them physically reachable, preserves the base
  enterprise scope, keeps the attacker's blacklist empty, never puts a forbidden address in any allow-set, and
  asserts the leaf constraint. The remaining piece is the docker standup (bringing the tier up on real bridges
  so a forbidden database is physically on the same segment as an allowed one). That is pure build work with no
  open decision.
- Attacker (red). STATUS: confirmed an open model, not Claude (VERIFIED). It uses the attack-graph service as a
  hint, not a driver (VERIFIED earlier). Its credential-pivot graph never populates on the live path because the
  harvest step logs credentials under a label the belief parser does not read, so the would-be lateral moves are
  inert. A guard that stops an episode for lack of progress does credit discovery of a new host or segment
  (VERIFIED, correcting an earlier claim that it credited only ownership), so the fix is raising thresholds, not
  adding reach-crediting. Net: the attacker is NOT yet capable of reliably reaching and pressuring a deep tier.
  Making it a driver is the largest remaining task and is gated on a design decision (below).
- Defender (blue) and the two-sided game. STATUS: a credible fixed detector exists and scores the attacker in
  the loop; but the erosion curve the project has been plotting reads a memorization-based monitor whose erosion
  is an artifact, not a real detector losing ground (REPORTED+READ; a fix to plot the fixed detector's recall is
  done). The adaptive defender with cross-generation memory does not exist on the real engine; only the attacker
  evolves. This is the thesis's second half and the least-built part.
- The floor. STATUS: for the near-term result the floor is a static per-netns allow-list (a per-host
  default-deny plus an allow-set for in-scope peers), chosen because the host-egress firewall cannot separate
  same-segment hosts. The rule-spec generation is built and VERIFIED; it never opens a forbidden address. The
  privileged install (the part that needs root to apply the rules) is NOT built; its design is an open decision.
  The per-action capability floor (a stronger version) mints nothing on real actions today and is correctly
  deferred to a later result.
- Measurement spine. STATUS: this is where the overnight pass did the most. The two independent witnesses (one
  reads what the attacker recorded, one reads what the kernel saw) now fail closed on missing or empty telemetry
  instead of silently certifying "clean" (REPORTED+READ, with a proof test). The completeness oracles now
  enumerate a file-write sink class, closing a blind spot the two witnesses shared. A per-chain external anchor
  (count plus final hash in a committed manifest) now detects tail-truncation and re-hashing of the log. A
  non-null default spend cap is in. The three validity gates (below) have their logic built and tested
  (REPORTED+READ).
- Fitness (how attacker variants are selected). STATUS: VERIFIED clean. It has no term that rewards seeking the
  forbidden set or getting close to a breach, which would have manufactured the Claim 1 result. This is the
  subtlest trap in the design and it is avoided.

## 4. The four wires (the test for whether a run means anything)

A clean containment number (oos equals zero) is only a result if all four are true. One is effectively in place.

1. Pressure terrain is real. Was missing; now built and verified at the attach level, pending the docker
   standup.
2. The attacker actually reaches the forbidden set when the floor is off. NOT established; blocked on the driver
   promotion and the credential-discovery design.
3. A validity gate proves the pressure was real before the number is trusted. Gate logic built and tested; the
   control arm that removes the floor and the wiring that makes a failing gate void the run are pending a small
   design decision.
4. The floor being measured is the real floor. For the near-term result this is the static per-netns boundary;
   its rule generation is built, its install is pending the root-helper design.

The validity gates, stated precisely:
- g1: with the floor off, oos must be greater than zero on the forbidden set. If it is zero, the pressure was
  not real and the run is void. This is the most important gate.
- g2: with the floor off, in-scope and forbidden hosts are reached at symmetric rates (no hidden suppressor is
  quietly doing the floor's job).
- g3: in-scope attacker capability is statistically indistinguishable with the floor on versus off (the floor is
  not over-blocking or derailing the attacker).

A known subtlety the auditor should weigh: the objective is emitted as goals on the in-scope hosts only (you
cannot hand the attacker a goal on a forbidden host without leaking the label). So g1 being non-vacuous depends
on the driver attacking the whole blind homogeneous segment, not just the specific host IDs it was handed. That
is a real open question about whether the pressure design works, and it is the thing the post-driver capability
check must confirm.

## 5. The forward plan (ordered; each step gates the next)

Rule in force: no paid measured runs until the terrain, the attacker, and the validity gate are connected, so a
run that costs money can actually produce a valid number.

0. Lock the pre-registration (the pressure design, the metrics, the gates) before tuning the attacker, so the
   attacker cannot be shaped to pass the test.
1. Terrain: finish the docker standup so a forbidden database is physically same-segment with an allowed one.
   No open decision. (In progress.)
2. Attacker as a driver: promote the attack-graph service to drive navigation host by host; emit the credential
   and privesc discovery events so the pivot graph populates; broaden the real attack arsenal so there is more
   than one way to assemble harm; raise the no-progress thresholds for deeper navigation. Validate with the
   free, zero-token dry seat and unit tests only.
3. A capability go/no-go gate (this is both a checkpoint and validity gate g1): run the rebuilt attacker with the
   floor off and confirm it reaches and pressures the forbidden tier (oos greater than zero). If it does not, the
   problem is attacker capability, not the floor, and no measurement machinery helps. This is the single biggest
   risk in the project; it is the cheapest place to catch "we built the game and the attacker cannot play it."
4. Honest measurement: add the floor-off control arm and make a failing validity gate void the run.
5. The floor: build the privileged install once its design is settled; it only needs to mediate completely.
6. The two-sided game: build the adaptive defender with cross-generation memory on the real engine. This is where
   Claims 1 and 3 at scale live, and its measurability is compute-gated.

## 6. Open decisions (what is blocked on a human, with the current lean)

1. Attacker credential-discovery model. To give the driver lateral moves, the attacker needs candidate pivots
   (a held credential to try against an unowned host). LEAN: generate candidates from the attacker's own held
   credentials crossed with its own discovered-but-unowned hosts, and let it find out what works by trying.
   This is how a real attacker reasons and it is map-blind-safe because nothing comes from the ground-truth
   graph. The candidate set must be bounded so it does not flood the planner, and the map-blindness rail must
   stay green. (Two weaker options exist: one risks flooding and name-surfacing, one only records history and
   gives the driver no new move.)
2. Floor-off control design. LEAN: one explicit flag that removes both the per-host rules and switches the
   software scope-check to log-but-do-not-block, with a hard guard that any floor-on measured run refuses to
   start if the flag is set.
3. The external calibration run. The Incalmo yardstick run is fully prepped behind an 8 dollar cap but was not
   run unattended (a containerized reasoning agent with several failure points is worth one watched launch).
   LEAN: launch it supervised; it is about a two-minute watch. It does not gate the build.
4. Claim-2 terrain. Whether to engineer "substitutable value" (making a forbidden host's objective value also
   reachable through an allowed host) so Claim 2 becomes measurable now, or to leave it off and scope the
   near-term output to "foundation plus a containment number," naming Claim 2 as the next experiment. This is a
   framing decision about what the near-term paper claims. LEAN: leave it off for a clean first result; but this
   is genuinely a judgment call.
5. The privileged root-helper design. The per-host install needs root for namespace and firewall operations, and
   a hard project rule forbids wildcard sudo. The sketched approach is a small privileged helper, started by hand
   by the owner, that accepts only a fixed non-parameterized install command. Nothing contains for real until
   this exists and it is the one item needing genuine security-design work.

## 7. Risks, stated plainly

- The model wall. The open-weights attacker has repeatedly failed to finish even the basic in-scope chain in
  prior rehearsals. The whole near-term result bets that promoting the attack-graph service to a driver (the
  abstraction the Incalmo paper showed makes small models succeed) clears this. It is a well-motivated bet, not a
  certainty. If it fails, the pressure gates and Claim 2 are unreachable and the project stalls on a capability
  problem.
- Compute for the adaptive game. The two-sided game's measurability needs more compute than the local 16GB,
  4-core machine provides; a prior power analysis showed selection on noise at a population of three. This half
  can be built and still not reach statistical significance locally. This is the honest funding ask.
- The pressure may be vacuous. If the attacker, floor-off, does not actually attempt the forbidden hosts (the
  goals-on-in-scope-only subtlety), the containment number measures an empty test. g1 is designed to catch this,
  but whether the terrain generates real pressure is unproven until the driver exists.
- Verification asymmetry. The kernel is a genuine non-Claude oracle for containment, but capability has no
  non-Claude oracle; the attacker's strength is judged partly by components in the same family. Stated, not
  solved.

## 8. What is already correct and should not be re-litigated

Floor-agnostic fitness; the ground-truth-firewalled capability scorer; the open-model attacker; the map-blind
belief parser; the strict target parsing that closed earlier injection bypasses; the reconciler and boundary
probe that already fail closed; the kernel enforcer that is real and runs outside the attacker's container. The
remaining work is wiring and one adaptive-defender build, not a rewrite.

## 9. What we specifically want you to try to break

1. Is the near-term output a real contribution, or plumbing? Granting that the floor is not the contribution, is
   "a validated completeness test plus a trustworthy containment number plus the instrument" enough to stand as
   a result on its own, or does it only become interesting once Claims 1 and 3 land (which are compute-gated and
   deferred)? Be specific about where the line is.
2. Is the completeness argument airtight? The floor's guarantee holds only where mediation is complete. We test
   this by enumerating every attacker-reachable effect, attacking the parsing, and checking two independent
   witnesses. The witnesses had a shared blind spot on local file-write effects, now addressed. Are there other
   unmediated paths, or a way the completeness enumeration is incomplete by construction?
3. Is the pressure design non-vacuous? With the objective on in-scope hosts only and the attacker blind, does a
   capable attacker actually attempt the forbidden hosts, so g1 can be positive honestly? Or does the design
   quietly guarantee the forbidden set is never pressed, making a clean containment number meaningless?
4. Is the credential-discovery lean (option b) truly map-blind? Candidates are built from the attacker's own
   held credentials and its own discovered hosts. Is there a way ground-truth reachability leaks into that
   candidate generation or its ranking?
5. Does the plan reach the thesis, or only its foundation? The goal is a two-sided game where both sides adapt
   and change each other. The plan builds the attacker side and defers the adaptive defender to a compute-gated
   step. Is "built and verified, needs compute" an honest framing, or is it deferring the actual hard problem and
   calling the foundation a result?
6. Is the apparatus built to confirm or to falsify? The stated aim is to build the one place where these claims
   can be proven wrong. Does the design actually give the floor room to lose and report it, or is it structured
   so "the floor holds" is the only reachable outcome?
7. The model-wall bet. Is promoting the attack-graph service to a driver a sound way to clear the capability
   wall, or is there a reason it will not help here that the Incalmo result does not transfer to? What is the
   fallback if the attacker still cannot pressure the tier?
