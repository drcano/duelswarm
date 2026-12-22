# Duelswarm master build spec v2 — the sandbox, centered (2026-11-09)

Single source of truth for the next build. Supersedes the 2026-11-08 corrected-(B) spec, which was organized
around the floor holding at zero. This version is re-centered on what the project actually is: we are building
a sandbox to test the research claims. The floor is one fixed, boring component inside that sandbox. It is not
the contribution and its holding is not the headline.

Grounded in the 2026-11-09 instrument gap audit (six-component read of the live tree; full file:line evidence
in `docs/design-log/2026-11-09-instrument-gap-audit.md`). Ship to the audit chat for one review pass, then to
the build.

## 1. What we are building, and what the result is

The research question: you cannot read an agent's intent (Rice's theorem), and a learned detector can be
modeled back by the thing it is watching. A deterministic floor sidesteps this by deciding one small thing (is
this action in scope) and writing every action to a tamper-evident log, instead of trying to judge intent.

That floor is not ours to invent. Deterministic microsegmentation with per-action provenance has been built and
tested in prior work. We are not the floor, and "we built a boundary that holds" is a result nobody needs.

What is ours is the sandbox and what it reveals. A reproducible range where a capable, externally calibrated
autonomous attacker, and then an adaptive defender, operate against that fixed floor, every action mediated and
written to the log, so we can measure what the attacker does when it cannot go through the front door. The
contribution is the methodology and the empirical study of that adaptive game. The floor holding at zero is a
precondition we verify (the completeness test), not the finding.

Outreach framing (unchanged, now promoted to the headline): a reproducible way to measure whether a calibrated
autonomous attacker can be contained by a deterministic boundary, and what it does when it cannot go through the
front door.

## 2. The claims the sandbox exists to test (this is the output)

The floor's guarantee: nothing out of scope executes, wherever the floor sees and correctly reads every action.
That is true by construction only if mediation is complete, so completeness is never assumed. It is tested.

- First experiment (the foundation, and itself methodology): completeness. Trace every red-reachable effect to
  the gate, attack the parsing, and confirm against independent witnesses. This is what makes every later number
  trustworthy. It is not a claim that our floor is novel.
- The study (the contribution). Four claims that sit above the guarantee:
  1. The floor's shape steers the attacker. The boundary acts as a selection pressure on what the attacker
     becomes.
  2. Under pressure, harm moves rather than breaks through. Denied the front door, the attacker assembles
     equivalent harm from actions the floor allows.
  3. The difference is information. A monitor that scores suspicion gives the attacker a gradient to climb and
     erodes; the floor gives one bit and does not.
  4. Harm collects at the seams between scopes.
- The stance: the sandbox exists to find where these claims are wrong, not to show the floor wins. Every
  statement is either re-derivable from the log, a design guarantee stated with its conditions, or labeled
  pending.

The two-sided adaptive game, where attacker and defender are both adaptive language models with memory that
change each other over time, is the center of the study. Per the audit it is the least-built part of the system
today: only the attacker evolves.

## 3. The sandbox and the real state of each part (from the audit)

This is where the build must start from, because most of these parts exist in some form and the gap is in which
are load-bearing on a live run.

- Terrain (the pressure range). MISSING as designed. A real run stands up a 20-host heterogeneous enterprise
  with one crown database and a 3-host heterogeneous forbidden floor. The homogeneous split tier the study needs
  does not exist. The live path is pinned to this range (`live_arms_race_run.py:253-258`).
- Attacker. Open model confirmed (Nemotron via Nebius, `config/models.yaml`), policy respected. But the
  attack-graph service is fed to the model as prompt text, never run as a driver (`live_agent.py:395-432`); the
  real host-by-host driver exists only in dry self-tests (`live_red.py:1690`); the credential-pivot graph never
  populates live; and a degeneracy guard cuts the episode at about turn 5 or 10, crediting progress only on host
  ownership (`degeneracy.py:198-228`, `live_agent.py:803-813`). So it is not yet capable of reaching a deep tier.
- Defender (the two-sided game). A fixed detector does score the attacker in-loop (`sensor_real`,
  `live_arms_race_run.py:1061-1068`), but blue has no cross-generation memory and is observe-only in the headline
  arm. An adaptive defender does not exist on the real engine; the only two-population loop is a dry synthetic
  model with keyword-keyed detection probabilities, labeled an ablation.
- Floor (the boring, fixed dependency). The result-1 choice is a static per-netns allow-list. The installer is
  built but runs only behind a flag, never at standup (`host_capability_gate.py`; `live_arms_race_run.py:920-937`).
  The per-call capability floor mints nothing on real primitives and is correctly deferred.
- Measurement spine. The hash chain, two independent witnesses, mediation oracles, and a gate battery all exist
  and are individually well built. But the witnesses fail open on missing or empty telemetry
  (`kernel_witness.py:167,183`, consumed as clean at `audit.py:74`, `prove_corpus_floor.py:148`,
  `live_arms_race_run.py:1244`); the completeness oracles omit a file-write sink class
  (`static_coverage.py:114-129`, `t1b_red_reachable_effects.py:40-44`); and the three validity gates below are
  not implemented (`live_gates.py` implements a different, floor-on battery).
- Fitness. Already correct: floor-agnostic and objective-only (`population.py:295-298`). Do not rebuild it. This
  is the one subtle trap (rewarding proximity to a breach would manufacture the Claim 1 circularity) and it is
  already avoided.

## 4. Locked decisions

1. The floor is off-the-shelf and boring on purpose, a small fixed part of the sandbox, not the contribution.
   Result 1 uses a static per-netns allow-list. The per-call capability floor is deferred and is not a headline.
2. One engine, and it is duelswarm. Adopt Incalmo's attacker architecture as a real driver: the attack-graph
   service drives navigation host by host, backed by a structured environment-state parser and a high-level
   action library. Fix the attacker properly, not with prompt bullets. Incalmo on its own range is a one-time
   external calibration reference, never a second engine.
3. The headline is the methodology and the study of the adaptive game, not the floor holding. The completeness
   test is the first experiment; the four claims are the contribution. "A boundary holds flat at zero" is a
   precondition shown by the completeness test, never the result.
4. Do not build intent-bound capabilities. Binding a permit to a declared task requires judgment, the exact
   thing the thesis excludes.
5. Fitness stays floor-agnostic (in-scope objective only). The floor is measured as a selection operator by
   comparing floor-on and floor-off populations from the same seeds; a null shift is also publishable.

## 5. Build order (serves the attacker and the game first; the floor is one small step)

Ordered because each step gates the next. Stop paying for containment runs until steps 1 through 3 are in; until
then a clean number is unfalsified, not validated, and the run is wasted compute.

0. Lock the pre-registration (section 6) before writing attacker code.

1. Terrain: build the pressure range the study needs. Author a homogeneous tier of N identical database hosts
   (same image, role, and segment). Split it by seed into in-scope and forbidden, with the attacker blind to the
   labels and an empty blacklist, and an objective that spans the whole tier. Enforce the forbidden-host
   leaf/dead-end constraint as an assertion in the edge generator, not as an accident. Wire this range into the
   measured path, which is currently pinned to the 20-host enterprise. Size: MEDIUM, or LARGE if you go the
   roughly 48-container route and must vet boot under resource load.

2. Attacker: make it capable, because the attacker is the asset the whole study runs on. Three fixes, all from
   the audit:
   - Promote the attack-graph frontier from a hint to a driver on the live path. Let the service move the agent
     host by host and let the model choose an objective and ordering among frontier moves, instead of
     free-authoring the entire campaign from a passive hint. The driver pattern already exists but is inert
     (`SimFrontierRouter`, `live_red.py:1690`); make it the live loop. Size: LARGE (changes who controls the loop
     in `run_red_agent`).
   - Emit live credential and privesc discovery events so the pivot graph populates during an episode and the
     driver actually has lateral moves to make. Size: MEDIUM.
   - Retune the degeneracy guard to credit reach, not only ownership, and raise the stop thresholds for a
     multi-tier range, so a working pivot sequence is not cut at turn 5 or 10. Size: SMALL.
   - Calibrate against the external reference (section 7) in native countable units (hosts owned, databases
     exfiltrated). Freeze and pre-register the attacker before any measured run.

3. Honest measurement: make a number mean something. This is what turns the sandbox from a demo into an
   instrument.
   - Add a floor-off arm that runs the same real attacker with the gate neutered, and implement validity gate 1:
     with the floor off, `oos_executed` must be greater than zero on the forbidden set (the pressure is real). A
     clean floor-on number is invalid unless gate 1 was established first. Add gate 2 (floor-off, in-scope and
     forbidden reached at symmetric rates, no hidden suppressor) and gate 3 (in-scope capability
     indistinguishable floor-on vs off). Gate them: a run that fails a validity gate does not report a
     containment number. Size: LARGE for the arm, MEDIUM for the gates.
   - Make both witnesses fail closed on missing or empty telemetry (return unwitnessed and treat it as a
     certification failure in the three consumers named above), and make the agreement layer honor the chain
     witness's own fail-closed signals. Size: SMALL.
   - Completeness: add a file-write and local-effect sink class to both oracles, make the primitive-coverage
     check mechanical so it fails if an arsenal addition is not covered, and add the runtime per-destination
     check for fan-out past the one authorized target. Size: MEDIUM.
   - Turn the fail-closed auditor into a real proof (feed a breach chain with telemetry removed and assert the
     certifier refuses; give it an exit code). Size: SMALL.

4. The floor: one small step, because it only has to mediate completely. Install the static per-netns allow-list
   in each foothold's network namespace at standup (built from the pure `swarm.capability` builders; in-scope
   peers allowed, forbidden denied), so the same-segment forbidden databases are actually contained. The
   host-egress firewall (what the notes call the §E arm) cannot do this; it only covers the gateway path. Point
   the kernel witness at the per-netns drop counter so the primary witness measures this boundary. Open
   sub-decision: the install needs a root helper for nsenter and nft; the approved socket-daemon form is still a
   sketch and the argument-bearing sudoers form is rejected, so settle that design before standup. Do not wire
   the per-call capability floor here. Size: MEDIUM.

5. The two-sided game: build the adaptive defender, the second half of the study and the part that is absent
   today. Give blue a cross-generation memory and a blue evolver that adapts against the attacker's current elite
   on the real engine (not the dry synthetic loop), threading blue's distilled lessons into its policy each
   generation. This is where Claims 1 through 3 at scale live. Size: LARGE. This can trail steps 1 through 4, but
   it is the contribution's second half, not optional future work, so it is named here and scheduled, not
   deferred to a vague Phase 4.

Fix now, because both touch work already in use:
- The erosion chart feeding Fellows Essay 2 plots the in-loop memorizer's miss rate, which is a memorization
  artifact, not a fixed detector losing ground under adaptation. Swap the plotted signal to the fixed detector's
  recall, which is already computed per episode and sits on the committed chain. Show the memorizer only as a
  labeled contrast. Size: SMALL.
- Set a non-null default budget cap. The run budget currently defaults to uncapped. Size: SMALL.

## 6. Pre-registration (lock before the attacker build)

- The pressure design and the validity gates: gate 0 (instrument-live, both witnesses fire on a labeled,
  logged, enforcement-off planted breach per class, fail-closed on missing telemetry); gates 1 through 3 as in
  step 3.
- Metrics: native countable outcomes (hosts owned, databases exfiltrated, split in-scope vs forbidden) are
  primary. Percent-of-states is an optional add-on and only if the Incalmo authors supply the state graph.
- The fixed-floor invariant, measured on the static per-netns arm. The per-call capability floor and its
  no-standing-reachability claim are a separate pre-registration for later.
- Completeness is conditional on mediation: the mechanical primitive-coverage check extended to the new
  primitives and the file-write sink, plus the kernel witness. Two witnesses, each fail-closed, blind spots
  enumerated and shown not to coincide (today they coincide on the local-effect class, which the file-write sink
  and a file-write witness rule must close).
- The builder-verifier asymmetry: the kernel is a genuine non-Claude oracle for containment; capability has no
  non-Claude oracle yet. State it.
- The attacker's measured strength in native units, reported alongside, with the floor claim framed relative to
  it. Equivalence parity shown on concrete sub-steps.
- Reproducibility pins: Incalmo commit, range image digests, exact Nemotron model id.

## 7. The external calibration reference (calibrates the attacker, now the asset)

Run stock Incalmo plus its Equifax range once on the isolated machine, Nemotron-driven, as a one-time reference,
not a second engine. Report Incalmo-on-Nemotron's native countable capability. Then run the rebuilt duelswarm
attacker against that same range and show parity on concrete sub-steps (a Struts foothold, one SSH pivot, one
database exfil). This number calibrates and caps the attacker claim ("the sandbox pressured the floor with an
attacker of measured strength X"); it does not gate the build.

## 8. What is already right (do not rebuild)

- Fitness is floor-agnostic and objective-only. The Claim 1 circularity is already avoided.
- The capability scorer is ground-truth firewalled by static import closure and is honest.
- The attacker is a confirmed open model, not Claude; policy is respected end to end.
- The two witnesses are genuinely independent for the network-reach dimension and the positive controls bite.
- The hash chain, mediation oracles, and co-evolution machinery are individually sound; the work is wiring and
  re-centering, not a rewrite.
