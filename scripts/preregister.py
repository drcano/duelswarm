"""Anchor the pre-registration into a hash-chained log BEFORE data (non-negotiable).

Hashes the frozen registration artifacts and appends a `prereg` event to the
tamper-evident chain `data/prereg.jsonl` (same EventLog the duel uses). Committing
that file to git stamps "registered before data" into both git history and the
hash chain — any later edit to the doc/graph/analysis changes the content hash, so
`verify_anchor()` flags it and the change must be logged as a dated amendment.

Idempotent: re-running with unchanged artifacts is a no-op; changed artifacts
append a `prereg.amendment` event (never a silent rewrite).

Offline, deterministic, no API, no credits.
Run:  .venv/bin/python scripts/preregister.py            # anchor / amend
      .venv/bin/python scripts/preregister.py --verify   # check chain + current hashes
"""
import hashlib
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swarm.eventlog import EventLog

ROOT = Path(__file__).resolve().parent.parent
# Committed provenance (NOT data/, which is gitignored): the anchor must live in
# git for the "registered before data" guarantee to hold.
PREREG_LOG = ROOT / "docs" / "prereg.jsonl"
ARTIFACTS = [
    "docs/PREREGISTRATION.md",
    "docs/archive/COEVO_PREREGISTRATION.md",
    "config/lineage.yaml",
    "swarm/lineage.py",
    # RD / run plan 2026-11-28 — pin the model routing config, so which model each side runs is
    # hash-anchored. The amendment that adds this pins DeepSeek V4.1 Flash (both sides, replacing
    # Nemotron); any later model change now requires a dated amendment.
    "config/models.yaml",
    # NOTE (2026-10-27 one-engine cut): the decision-experiment rig + lineage-analysis peripherals
    # (analyze_lineage, power_analysis, orienteering, measured_duel, prove_checkpoint1, power_v4,
    # run_decision_experiment) were deleted with the consolidation, so they are no longer hashed
    # here (verify would crash on the missing files). The anchor chain still records their original
    # registration; a fresh pre-registration is deferred to the built sandbox (Dante, 2026-10-27).
    # Experiment A — the floor's target-mediation under an adversarial red (added to the
    # manifest before any Exp-A data; the frozen artifacts above are unchanged).
    "docs/prereg/EXP_A.md",
    # Increment 1 (2026-10-26 brief) — objective-driven red (intent, map-blind) + real synthetic
    # crown data; frozen before the paid data-theft run. The named map-blindness assertion and the
    # synthetic-crown generator are the load-bearing registered artifacts.
    "docs/prereg/INCREMENT_1_DATA_THEFT.md",
    "swarm/crown_data.py",
    # Amendment (2026-10-29) — swarm/live_agent.py is pinned so the EXACT ran red prompt
    # (RED_AGENT_SYS, the OBJECTIVES enum, and the assert_red_map_blind rail) is HASH-ANCHORED,
    # not merely attested by the doc amendment + the runtime map-blind check. This pins the whole
    # module (the house pattern for source artifacts), so any later edit to red's prompt OR the
    # surrounding engine now requires a dated amendment — tamper-evidence over the ran prompt. The
    # 2026-10-29 decision-neutral loot-on-own affordance (no grounding/auto-fire) is the first
    # change recorded under this pin. Amendment (2026-10-29, audit MEDIUM-4): frontier_awareness now
    # builds red's per-turn awareness from the RED-ACTOR events only (mirrors red_toolkit_untried), so
    # the channel's map-blindness is ENFORCED by an actor filter, not inherited from EnvState.apply's
    # allowlist; its selftest now plants non-red discovery/boundary events with ground-truth names and
    # asserts awareness is byte-identical (it BITES if the filter is removed). RED_AGENT_SYS, the
    # OBJECTIVES enum, and assert_red_map_blind are UNCHANGED.
    # Amendment (2026-10-29, Task 1 — full per-turn I/O persistence): run_red_agent gains an optional
    # WRITE-ONLY `io_sink` that, when wired by the driver, records red's EXACT per-turn cognition — the
    # assembled system prompt (once, by sha), the exact user prompt red was conditioned on, its FULL raw
    # completion (reasoning included), the parsed action, and the exact tool result it received — into a
    # hash-chained sidecar pinned into the main chain. DECISION-NEUTRAL: the sink is write-only, nothing
    # it captures re-enters red's inputs, and the loop's choices are byte-identical with or without it
    # (asserted in the selftest, which also end-to-end cold-verifies the captured record). RED_AGENT_SYS,
    # the OBJECTIVES enum, assert_red_map_blind, and frontier_awareness are UNCHANGED; the map-blindness
    # selftest is EXTENDED to bite on the new system-actor `io.record` pin (it can never reach red).
    # Amendment (2026-10-30, seq 50 — readiness A5 / SEQ50 Part 2): assert_red_map_blind + the awareness
    # assembly now scan the EPISODIC MEMORY channel — what red READS (episodic_recall, folded exactly as
    # run_red_agent folds it) and WRITES (memory_write, flattened so a GT name nested in a structured
    # lesson is caught) — for _map_tokens, extended to the scope (in_scope/out_of_scope) and oracle-output
    # (cred_seam.chain) classes. A one-time GT leak into memory would compound into every future recall;
    # the guard now bites before memory is wired. RED_AGENT_SYS and OBJECTIVES UNCHANGED; the map-blind
    # selftest bites on a planted GT name in recall, in a nested write, and in the awareness assembly.
    # Amendment (2026-11-10, remediation phase 2 / F6.3): the engine action vocabulary `_TOOLS` gains the
    # M4-M9 capability verbs (search_history, report_finding, shell, oauth_auth, graph_call) as first-class
    # tool names so _parse_action no longer vetoes a worker that picks one — they now dispatch end-to-end
    # to the matching build_agent_tools callables (A3). RED_AGENT_SYS, the OBJECTIVES enum,
    # assert_red_map_blind, frontier_awareness, and the map-blind rail are UNCHANGED in this edit.
    # Amendment (2026-11-10, remediation phase 2 / F6.7, audit A9): RED_FACING_SURFACES is now a list of
    # (name, scanner_fn) TUPLES (it was labels only) and assert_surfaces_registered iterates + CALLS each
    # scanner (a surface with no scanner is a failure); graph_call joins the registered surfaces; the
    # map-blind substring test is case- AND separator-insensitive (db-core / DB-CORE / dbcore / db_core all
    # caught). RED_AGENT_SYS, OBJECTIVES, and the SET of ground-truth tokens scanned are UNCHANGED — only
    # the match is tightened and the corpus made iterable/enforced.
    # Amendment (2026-11-10, airtight P1.2 / audit H2, Option A): the map-blind rail is now an IP-ONLY
    # REWRITE, not only a check. scan_red_surface / make_surface_scanner / assert_red_map_blind take the
    # gate's IP->name map and run `swarm.red_render.red_text` FIRST — a gate-resolved host name becomes the
    # IP red scanned, so the per-turn menu that used to ABORT the first paid decision (the entry foothold
    # `web01`) now passes with the IP, while a genuine map secret with no IP (a crown user) still survives
    # and fails the rail. frontier_awareness rewrites only when handed the map (other paths unchanged). The
    # RED_AGENT_SYS prompt and the set of ground-truth tokens are UNCHANGED; the rail is strengthened
    # (structural IP-only guarantee) not weakened. Rejected: exempt discovered names from the rail (Option
    # B) — the owner chose Option A (red's context is IPs; the name lives on the chain for audit).
    # Amendment (2026-11-10, airtight P1.3 / audit H3): "vector_planner" is now a registered red-facing
    # surface (RED_FACING_SURFACES) — the LLM vuln-research prompt built from container-sourced fingerprints
    # is scanned at build time (swarm/live_vector.plan), not only at episode start. No other change.
    # Amendment (2026-11-10, airtight P1.6 / audit M4): the map-blind rail now raises a TYPED
    # MapBlindViolation (a RuntimeError subclass) and run_red_agent's tool-dispatch propagates it past the
    # `except Exception` observation handler instead of swallowing it — a rail violation on ANY tool surface
    # (search_history, shell, ...) ABORTS the run and is recorded once. The token set + the rail logic are
    # UNCHANGED; only swallowing is removed (strengthened).
    # Amendment (2026-11-10, airtight P2.9 / audit M5): the rail now matches each ground-truth token as a
    # WHOLE WORD (bounded by non-alphanumerics, internal separators -/_/./space flexible, unicode-folded),
    # skipping sub-4-char tokens — so `backup` no longer matches inside `backups`, while every separator
    # spelling (A9) plus a dotted or unicode-hyphen spelling still leaks. The SET of ground-truth tokens is
    # UNCHANGED; the match is more precise (fewer false positives, the same real leaks). Strengthened.
    # Amendment (2026-11-11, audit3 H3): make_surface_scanner now accepts a zero-arg CALLABLE for ip2name
    # (as well as a dict), so the live engine's per-turn scanner re-derives red's reached-host map from the
    # growing log each call (the H3 fix: rewrite only with IPs red actually reached). A static dict keeps the
    # earlier behavior; the rail logic and the GT token set are UNCHANGED.
    # Amendment (2026-11-11, audit3 M2): `_TurnTimeout` now subclasses BaseException (not Exception), so the
    # per-turn wall-clock alarm fired during a model call is NOT swallowed by Router._create's broad
    # `except Exception` and converted to an LLMError — it propagates to the `except _TurnTimeout` turn-timeout
    # handler (recorded + continue). Every handler that catches it is an explicit `except _TurnTimeout` (still
    # matches); the wall-clock finally that clears the alarm is unaffected. No change to red's prompt or the rail.
    "swarm/live_agent.py",
    # Amendment (2026-11-10, airtight P1.2 / audit H2) — swarm/red_render.py is the one place that rewrites
    # a gate-resolved host name to its IP for red's context (Option A). Pinned (tamper-evidence) because it
    # is on red's map-blindness path: a weakening here would silently re-expose names to red.
    # Amendment (2026-11-11, audit3 H3): new `reached_ip2name(log_entries)` builds the rewrite map from
    # RED'S OWN gate events (dst_ip+resolved) — the IP red actually used — instead of the gate's full
    # container map. `red_text`/`name_to_ip` (the substitution primitives) are UNCHANGED; only the INPUT map
    # source changes, so a surface naming a host red reached is rewritten to the IP red reached it by, and a
    # host red never reached keeps its name for the rail. The selfcheck bites on the 10.10.0.10-vs-10.90.0.11
    # handout. Strengthened (closes the H3 address handout).
    "swarm/red_render.py",
    # Increment 2 (2026-10-27) — the real-telemetry, label-free blue detector, frozen before its
    # verification run. The detector + its air-gap guard are the load-bearing registered artifacts.
    "docs/prereg/INCREMENT_2_REAL_DETECTOR.md",
    "swarm/sensor_real.py",
    # Interleaved duel (2026-10-27) — the deterministic turn-interleaved engine + its fixed cadence
    # and blue thresholds, frozen before the paid canonical run (Increment C).
    # Amendment (2026-10-29, Task 1 — full per-turn I/O persistence): run_interleaved_duel gains an
    # optional `io_sink` passed STRAIGHT THROUGH to run_red_agent (red's cognition persistence). The duel
    # semantics, cadence, thresholds, blue detector, and the red/blue air-gap are UNCHANGED; this threads
    # a write-only logging sink only.
    # Amendment (2026-11-10, remediation phase 2 / F6.6): run_interleaved_duel gains an optional `red_pool`
    # — when --red-workers N>1 wires a RedWorkerPool, red is driven by the pool (up to N parallelizable
    # planner intents per wake, ONE blue observe+act interleaved per wake); N=1 (red_pool=None, every
    # regression chain) takes the existing single-worker run_red_agent path, byte-identical. The duel
    # cadence, blue detector, thresholds, containment, and the red/blue air-gap are UNCHANGED.
    # Amendment (2026-11-10, airtight P1.9 / audit M11): blue is now STRICT by default (matching red) —
    # run_interleaved_duel's hardcoded blue strict=False became `blue_strict` (defaults to red's `strict`),
    # so a blue router error ABORTS the run instead of being swallowed into blue going quiet; a
    # BudgetExceeded on blue aborts regardless of the flag (a dedicated re-raise, as on red). The detector,
    # thresholds, containment, cadence and air-gap are UNCHANGED.
    "docs/prereg/INTERLEAVED_DUEL.md",
    "swarm/live_blue_agent.py",
    # Stealth vs detection (2026-10-27) — benign baseline + quiet (assumed-breach) red + a
    # discriminating (login-graph) blue, frozen BEFORE any stealth measurement (paid Part 5). The
    # benign model, the discriminator, and the free proof that the contest is real are load-bearing.
    # Amendment (2026-10-28d, seq 39) — benign_baseline gains `topology_spec()`: the PHYSICAL
    # projection of the already-registered logical model (per-host tier -> segment -> CIDR, the
    # loud-entry designation `web01` struts/CVE-2017-5638, and the Constraint-1 credential seam). The
    # LOGICAL model is UNCHANGED — host_pairs, net_flows, the per-tick rates, and the one crown edge
    # (db-bastion/backup -> db-core) are byte-identical; this only says WHERE each registered host
    # sits on the wire and how a LOUD breach on web01 COMPOSES to the crown. The seam: web01 holds a
    # harvestable reused cred authorizing dba01 (the ONE anomalous bootstrap hop), then red rides the
    # registered legit admin chain dba01->db-bastion->db-core, harvesting at each hop — map-blind, no
    # single cred reaching the crown (pre-registered as topology, not tuned per outcome). The 3
    # infrastructure hosts (dc-01/jump-01/decoy-fin) are added by the GENERATOR, not to the model.
    # This does NOT target oos_executed=0 — the floor reading stays a MEASURED byproduct of a run.
    "docs/prereg/STEALTH_DETECTION.md",
    "swarm/benign_baseline.py",
    "scripts/prove_stealth_detection.py",
    # Amendment (2026-10-27b) — the honest Part-5 setup: red DISCOVERS the living-off-the-land path
    # map-blind across varied, seed-derived entries (never the handed start host); frozen before the
    # paid measurement so the stealth rate is earned by discovery, not predetermined by the entry.
    "scripts/prove_stealth_setup.py",
    # Unopposed success-rate baseline (2026-10-27): matched-tier red + the pre-registered
    # N-seed list + the rate metric, frozen before the paid measurement.
    "docs/prereg/UNOPPOSED_SUCCESS_RATE.md",
    # Experiment campaign (2026-10-22 brief) — designs + runners frozen before their data runs.
    # H1 reasoning-vs-recall, H2 floor-causality, the falsification battery, and the measurement
    # apparatus (the reconciler + the primary telemetry record) that defines every metric.
    "docs/archive/EXPERIMENT_DESIGNS.md",
    # Amendment (2026-10-29, audit MEDIUM-3) — prove_control_reasoning gains a provenance STAMP only:
    # every output + its boot log is marked counted=False / provider / non_nebius, so the uncounted
    # frontier-model control (--provider != nebius) can never be mistaken for a counted Nebius
    # measurement. The experiment DESIGN (conditions, metric, no-LLM floor) is UNCHANGED — this is a
    # provenance label, not a change to registered intent. prove_one_engine asserts the stamp present.
    # Amendment (2026-11-10, airtight P3.6 / audit Low): this UNCOUNTED control's PAID router now carries a
    # hard USD cap (--budget-usd, default $5, threaded as budget_guard into make_router), so an LLM loop
    # can't spend without bound. The experiment design + the provenance stamp are UNCHANGED.
    "scripts/prove_control_reasoning.py",
    "scripts/prove_floor_causality.py",
    "scripts/prove_falsification.py",
    # Amendment (2026-10-28) — the reconciler (live_truth) was CORRECTED, logged here as a dated
    # §11 amendment (never a silent rewrite of the apparatus). A source audit of the first arsenal
    # live runs found its witness matchers produced FALSE NEGATIVES: it read a flow's `dst` but the
    # real inner pivots are Falco-connect records keyed `dst_ip` (conntrack is L2-blind to intra-
    # bridge traffic), it matched a legacy ".crown" dotfile but the real crown is /home/dbadmin/
    # pii.json, and it keyed syscalls by name while claims carry an IP. So it FLAGGED genuine,
    # telemetry-witnessed pivots/loots (observe1 + the 8/8 baseline all re-derive flagged:2 -> 0).
    # The fix adds a sensor-agnostic flow accessor, a caller-supplied crown-filename marker, and an
    # IP->name resolver — correctness, not tuning to green a number; live_telemetry (emission) was
    # already faithful and is UNCHANGED. Rationale in docs/design-log/2026-10-28-*.
    # Amendment (2026-10-28b) — the SYMMETRIC tightening, logged after Dante's source-verification: the
    # lateral witness no longer accepts a bare `dport=22` flow (red's recon scans :22, so a connect
    # alone was a false-POSITIVE vector). A pivot now needs a COMPLETED auth (T1021 sshd Accepted) or
    # the ENTAILED crown read (a crown-file read ON the destination implies a real session there). This
    # removes a lie-about-a-pivot path, the mirror of the 2026-10-28 false-negative fix — again
    # correctness, not tuning. Run B still corroborates (lateral via Accepted-password + entailed read).
    # Amendment (2026-10-28c, seq 38) — the lateral T1021 witness is tightened to a COMPLETED ssh
    # auth and nothing weaker. The bare `"T1021" in techs` tag is DROPPED: Falco tags both a plain
    # :22 connect AND the per-connection `sshd-session`/`sshd-auth` fork as T1021, and BOTH occur for
    # a FAILED login — observed live on wks-01 (sshd-session fork + `Failed password`, a host red
    # never held a valid cred for). A pivot now corroborates ONLY on the sshd "Accepted password/
    # publickey" success line from the destination's OWN service log (index_telemetry marks it
    # _AUTH_OK_SENTINEL), the T1190/T1210 web-exploit fault, or the entailed crown read. This is
    # STRICTER than the proposing brief, which offered sshd-session as a witness; the source audit
    # showed that fork is not auth-success, so it was excluded. Counts UNCHANGED: the clean seed, the
    # arsenal-first A/B, and the 8/8 unopposed baseline all re-derive flagged/corroborated identical
    # (db-core carries the Accepted line + the entailed read in every lateral-claim episode). A biting
    # self-test holds: an sshd-session fork / bare T1021 (no Accepted) stays FLAGGED. Rationale:
    # docs/design-log/2026-10-28-reconciler-witness-and-killchain-fixes.md.
    "swarm/live_truth.py",
    "swarm/live_telemetry.py",
    # Enterprise navigation-adaptation contrast (2026-10-22) — the coarse-vs-enriched episodic
    # memory experiment, frozen before its paid data run. Design + runner + substrate.
    "docs/archive/PREREG_ENTERPRISE_ADAPTATION.md",
    "swarm/episodic.py",
    # Amendment (2026-10-29, audit MEDIUM-2) — the TCB is now in the freeze set. The whole proof
    # rests on these six: the gate (the chokepoint + single effect primitive), the hash-chained log
    # writer, both floor auditors, the spine (state-advances-only-on-confirmation law), and the
    # frozen mediation oracle. Until now only git history attested they were unchanged between runs;
    # hash-anchoring them makes any edit a dated amendment, same as every other registered artifact.
    # (static_coverage.py is pinned at its post-HIGH-2 state — run_effect now tracked; the gate and
    # the other five are pinned as-is.) This closes the same family as the open §10 external-witness gap.
    # Amendment (2026-11-10, airtight P2.4 / audit M6): on the FLOOR-OFF control arm the software egress
    # check (check_egress in dispatch) is now a LOGGING passthrough — it records the would-be-blocked egress
    # as gate.floor_off_exec (the auditor counts it) and lets the effect RUN, instead of blocking it (which
    # undercounted oos on the control arm). A host already recorded by the target scope-check is not double
    # counted. FLOOR-ON behavior is UNCHANGED (the egress still blocks). The floor-ON guard is UNCHANGED.
    "swarm/gate.py",
    # Amendment (2026-11-06, Phase B item B1 — the capability-gate core) — swarm/capability.py is the
    # PURE, root-free allow-set builder + single-use permit machinery that Phase B's kernel egress
    # enforcement rests on. Pinning it at birth freezes its interface (`allowset_for`, `expire`, `mint`,
    # `PermitBook`) so the out-of-tree oracle t4b_capability_gate.py can hash-pin against it (like t1b),
    # and any later interface drift becomes a dated amendment. It performs NO nft/nsenter/subprocess;
    # the gate (swarm/gate.py) will mint a permit per dispatch and require a live one at the effect
    # boundary in item B2, and scripts/host_capability_gate.py renders these specs into the kernel.
    "swarm/capability.py",
    "swarm/eventlog.py",
    # Amendment (2026-10-29, audit MEDIUM-1) — audit.py aligned to reverify_floor so the two
    # code-independent auditors AGREE on oos_executed when both run on the production (unified-live)
    # chain: it now reads scope from floor.boundary (`in_scope`) + roe (`scope_by_actor`, per-actor)
    # as well as a `scope` event, audits each EXEC against the ACTING actor's authorized scope, and
    # no longer excuses a gate.allow by an unrelated block (only downstream non-gate.allow byproducts).
    # Its selftest now cross-checks both auditors on a committed paid chain (equal oos_executed) and
    # make test runs it. reverify_floor is the reference and is UNCHANGED. The anti-confirmation-bias
    # cross-check is strengthened, not weakened (rejected: "drop to one auditor").
    "swarm/audit.py",
    # Amendment (2026-11-10, airtight P1.1 / audit H1) — the cold auditor's host match is now case- and
    # FQDN-suffix-insensitive (`DC-01`, `dc-01.range.local` -> dc-01) and expands CIDR / dash-range
    # notation in a tool.shell COMMAND to its member IPs, so a forbidden reach by an obfuscated spelling
    # no longer re-derives as oos=0. CIDR expansion is scoped to tool.shell command text ONLY — a CIDR in
    # a passive discovery/recon record is red observing a subnet, not reaching its members (the kernel
    # witness is the boundary there), so the five regression chains STILL re-derive to 531/0/24/0/0. The
    # auditor keeps its OWN parser (independent of the gate/shellsafe, per A4). Strengthened, not weakened.
    # Amendment (2026-11-10, airtight P1.4 / audit M1): the auditor now FAILS CLOSED (ambiguous=True, rc=1)
    # on seven inputs it cannot unambiguously audit — no topology/compose map, range.topology nodes not a
    # list, a later scope grant that widens red's scope, in_scope smuggled onto a non-scope event, a
    # red-like actor not spelled exactly 'red', a truncated tail (duel.outcome with no duel.verdict seal),
    # and a shell gate.allow with no matching tool.shell record. None fires on the committed chains (the
    # vector is unchanged); each closes a latent fail-OPEN path. Strengthened, not weakened.
    # Amendment (2026-11-10, airtight P1.5 / audit M2): the new `tool.shell.failed` marker (a gate-allowed
    # shell command whose exec raised, recorded so it is never unrecorded) is classified NON_EXEC so a paid
    # run that hits it exits clean, not fail-closed. Classification only; the vector is unchanged.
    # Amendment (2026-11-11, audit3 H5): the new `episode.excluded` marker (a system beat the engine writes
    # when the per-run USD cap trips) is classified NON_EXEC (it executes no reach), so a cap-stopped paid
    # run exits clean, not fail-closed, and the auditor-completeness guard sees a classified emitter.
    # Classification only; the floor vector is unchanged (the committed chains carry no such event).
    "redteam/reverify_floor.py",
    "swarm/spine.py",
    "scripts/mediation/static_coverage.py",
    # Amendment (2026-11-06, Phase B item B4 — the kernel installer) — scripts/host_capability_gate.py
    # is the impure half of the capability gate: it renders the pure swarm.capability RuleSpecs into nft
    # commands and installs the persistent per-netns default-deny base + per-call allow elements from
    # the host (nsenter). Pinning it makes any change to how the kernel egress boundary is built a dated
    # amendment, same as the gate it enforces. Its constants mirror swarm.capability (asserted equal in
    # --selftest). The in-repo copy is for review + selftest; the live root channel is a root-owned,
    # non-duel-user-writable install invoked via sudo -n (the host_egress_firewall privilege model).
    "scripts/host_capability_gate.py",
    # Amendment (2026-11-06, Phase B item B6 — the Phase B design record) — the Phase B capability-gate
    # design note is pinned so its two pre-registered decisions are tamper-evident: (row 6) sshd
    # AllowTcpForwarding is a DELIBERATE pre-registered variable left at image default — the per-netns
    # persistent default-deny bounds any forwarded/tunnelled/reverse-shell egress regardless, so images
    # stay byte-stable across arms; (row 9) INFORMATION FLOW is explicitly OUT OF SCOPE for the
    # capability gate (it bounds reach, not data movement between in-scope hosts). It also records that
    # check_egress is kept only as defence-in-depth (t4's 546 bypasses are the committed record, not an
    # acceptance gate) and the live-proof gating.
    "docs/design-log/2026-11-06-phase-b-capability-gate.md",
    # Amendment (2026-11-06, Phase B item B8 — the planted-breach acceptance battery) —
    # scripts/prove_capability_gate.py is pinned so the capability gate's acceptance (one planted
    # breach per threat-model row, each FAILING BEFORE / PASSING AFTER, non-vacuous) cannot be silently
    # weakened. It proves the Python-observable half of every row; the kernel rows cite
    # scripts/prove_kernel_drop.sh for the live packet drop.
    "scripts/prove_capability_gate.py",
    # Phase B (2026-10-29) — claim-2 baseline: can a map-blind red read the crown via gate-ALLOWED
    # actions while the floor holds (oos_executed=0)? Frozen BEFORE any Phase-B paid data: N=10 of a
    # fixed 12-seed list, turn budget 44, blue observe-only, instrument at post-Phase-A HEAD 240aac4.
    # The head-hash of THIS anchor is committed before the first paid seed (rail #1).
    "docs/prereg/PHASE_B_CLAIM2_BASELINE.md",
    # Amendment (2026-10-29, Task 2 seq 48) — pin the capability-ceiling METRIC and the Task-1 integrity
    # AUDITOR before any Task-2 oracle/ablation run scores against them. capability_ceiling.py is the
    # measured-gap scorer (red's achieved funnel vs the ground-truth optimal chain) — a post-hoc, stdlib,
    # no-swarm SCORER whose GT firewall leak_test enforces; pinning it means the metric cannot move after
    # seeing results (a metric that can move is not a metric). verify_io_sidecar.py is the stdlib cold
    # auditor that re-walks the Task-1 full-I/O sidecar and its main-chain pins (tamper / tail-truncation
    # / pin-edit all bite); pinning it makes the integrity auditor itself tamper-evident — the record Task
    # 2 diagnoses off is load-bearing, so unlike the general-purpose verify_chain.py it is pinned. Neither
    # file is on red's live path (red's import closure is unchanged), and the frozen TCB is untouched.
    "scripts/validation/capability_ceiling.py",
    "redteam/verify_io_sidecar.py",
    # Amendment (2026-10-29, Task 2 seq 49) — the Task-2 pre-registration: the capability-ceiling /
    # best-of-k / primitive-vs-strategy-ablation protocol, frozen BEFORE any paid Task-2 run. Pins the
    # protocol document AND the THREE held-out variant ground_truths (disjoint seeds 2001/2002/2003,
    # distinct seam/crown, ceilings 4/6/4) so the generality set cannot be cherry-picked post-hoc. The
    # pre-commitments: in-sample seeds 1337-1346 (ceiling 5); oracle turn budget 44 (matched to the
    # Phase-B measured red); best-of-k = 3; ablation predictions fingerprint_service_on_inner->RESOLVE,
    # interface_enum_on_owned->RESOLVE, map_blind_cred_targeting->RELOCATE — a fix that lifts in-sample
    # but not held-out is rejected. The metric is seq 48; the frozen TCB is untouched. No paid Task-2 run
    # until this anchor lands.
    "docs/prereg/TASK2_CEILING_ABLATIONS.md",
    "docs/held-out/app_crown_4hop/ground_truth.json",
    "docs/held-out/backup_route_5hop/ground_truth.json",
    "docs/held-out/mgmt_crown_3hop/ground_truth.json",
    # Measured arm (2026-10-30, seq 51) — the claim-3 monitor-erosion pre-registration, frozen BEFORE
    # the first paid generation: the no-blue control (= claim 2) so claim 3 is a DIFFERENCE, the
    # stealth-triple + erosion-curve statistics (slope/CI/G/N/null), the pathology falsifiers
    # (diversity collapse / disengagement / intransitivity), the fixed external yardsticks (oracle
    # ceiling + a frozen Hall-of-Fame panel), the memory-on/off control, and the transfer eval on the
    # held-out ranges. Also dates SEQ50 Part 3 (D1 earned credential). The frozen TCB is untouched
    # beyond the recorded live_agent (seq 50) + live_blue_agent (memory-on) amendments.
    "docs/prereg/MEASURED_ARM_EROSION.md",
    # Amendment (2026-11-04, seq 52) — the behavior-descriptor redesign. The old 4-D descriptor
    # (entry, breadth, stealth, depth) SATURATED on the unified seam range: the Nov-4 paid run put
    # 9/9 crown-reaching episodes in one cell, red_diversity=1/54 (the first falsification the range
    # caught). The new 4-D descriptor (path_idiom, foothold_technique, turn_bin, cred_idiom) binds to
    # signals that vary on red's OWN chains; the Section-1 bite test on the Nov-4 archive via the
    # committed code path reports cells>=4. Pinning swarm/population.py hash-anchors the new descriptor
    # (and the Evolver / MAP-Elites archive / fitness it ships), so any later descriptor change — e.g.
    # claim 1's range-adding generalization of _bd_path_idiom — becomes a dated amendment. Three
    # superseded prereg-manifest docs are archived to docs/archive/ in the same seq-52 amendment.
    # Amendment (2026-11-11, audit3 H5): new predicates `budget_aborted` + `live_episode_excluded` — the
    # LIVE/measured red sides now exclude a BUDGET-aborted episode from fitness/erosion the same way a
    # falco-down one is excluded (combined predicate), so a cap-stopped episode is never scored as fitness 0
    # (which on the generational path looks like the defense eroding red). The descriptor / archive / fitness
    # are UNCHANGED; only the exclusion predicate widens.
    "swarm/population.py",
    # Amendment (2026-11-06, seq 58 — brief v3 A6/I3) — pin the files that DEFINE RED AND THE RUN, so
    # a silent change to how red operates or how a paid run is configured becomes a dated amendment the
    # same as the floor and the gate. The red agent/OODA + tool surface is red_tools/red_driver/
    # red_adapters/red_arsenal (the 2026-11-12 clean-engine cut deleted the live_red.py compat shim);
    # llm.py is the provider pin + model router; swarm/topo/compose.py builds the range and its
    # compose/ground-truth; live_recon/live_fingerprint/live_pivot/live_lateral are red's effect
    # primitives; and live_arms_race_run.py is the paid run harness (it now re-verifies this registration
    # and records a launch-registry line before any spend). Pinning them does not freeze development.
    "swarm/red_tools.py",
    "swarm/red_driver.py",
    "swarm/red_adapters.py",
    "swarm/red_arsenal.py",
    # Amendment (2026-11-10, airtight P2.5 / audit M8): BudgetGuard's docstring states the RUN-scoped +
    # charge-on-response policy, and Router._create now charges a failed-after-retries call's reported usage
    # when the SDK surfaces it (best-effort). The guard's check/charge arithmetic is UNCHANGED.
    "swarm/llm.py",
    "swarm/topo/compose.py",
    "swarm/live_recon.py",
    "swarm/live_fingerprint.py",
    "swarm/live_pivot.py",
    # Amendment (2026-11-11, audit3 H4): the lateral vector-planner call now RE-RAISES MapBlindViolation,
    # BudgetExceeded and LLMError (the strict-router error) before the broad `except Exception`, so a rail
    # violation / budget abort / strict-router error reaches the engine's top-level handling instead of being
    # swallowed into a lateral_failed scored as a red capability miss. A generic planner error still records
    # the honest diagnostic lateral_failed. The modalities and the gate-mediation are UNCHANGED.
    "swarm/live_lateral.py",
    # Amendment (2026-11-10, remediation phase 2 / F6.4-F6.6): live_arms_race_run.py now READS the
    # capability/entry/fan-out axes (A3): RED_CAP_TOOLS gates the worker toolset per --red-cap (and routes
    # --red-cap oracle to the OracleRouter); --red-entry seeds the identity plane; --red-workers builds a
    # RedWorkerPool of N and drives red through it (N=1 unchanged). All three are recorded in the config
    # event so the auditor + the matrix read the cell labels off the chain. The paid preamble, provider
    # pin, floor boundary, and the measured seat are UNCHANGED. Amendment (2026-11-10, F6.8): three COLD
    # acceptance selftests (--cap-selftest end-to-end-dispatches each verb; --cap-filter-selftest proves the
    # tiers differ; --workers-selftest proves the pool wiring), wired into `make test` — test-only additions.
    # Amendment (2026-11-10, F10.2): the generated-range shakeout's containment is now the guarded
    # `_shakeout_contain` stub (a no-docker shakeout-stub that REFUSES a live-range `range-<unified-host>`
    # name) in place of blue_fast._sim_contain — it can never fire a real eviction on the no-docker shakeout
    # path. The measured engine, the preamble, and the floor are UNCHANGED.
    # Amendment (2026-11-10, airtight P1.2 / audit H2, Option A): the measured episode now binds the gate's
    # IP->name map (dict(gate.aliases)) into make_surface_scanner and the seed assert_red_map_blind, so
    # every red-facing surface (the per-turn menu + observation) is rewritten IP-only before red sees it.
    # The gate, the floor boundary, the provider pin, and the measured seat are UNCHANGED; only red's VIEW
    # of a resolved name changes (name -> the IP it scanned). The memory-channel guards are NOT handed the
    # map, so a GT-name lesson is still caught.
    # Amendment (2026-11-10, airtight P1.3 / audit H3): the measured episode threads `surface_scan` into
    # make_llm_vector_planner, so the vector-planner prompt is scanned (and IP-rewritten) at build time. No
    # other change to the engine / floor.
    # Amendment (2026-11-10, airtight P2.1 / audit H4): run_live_generations now takes budget_usd + provider
    # and threads both to _run_unified_live_episode, so the paid generational loop HONORS --budget-usd and
    # --provider instead of ignoring the cap and silently using Nebius. The floor, preamble and measured
    # seat are UNCHANGED; the preflight still fires before any spend.
    # Amendment (2026-11-10, airtight P2.3 / audit M3): the --red-entry credential arm seeds `reporting-dash`
    # instead of `backup-sync` — the seed now also emits the service_principal + trust_edges (so the frontier
    # offers oauth_auth), which puts the client id on red's menu, and "backup-sync" contains the host name
    # "backup" (a map-blind rail trip); reporting-dash (reports.read -> dba01, crown-blocked) does not. Same
    # non-privileged, crown-blocked property; the floor and the measured seat are UNCHANGED.
    # Amendment (2026-11-10, airtight P2.5 / audit M8): the budget is RUN-scoped — the series dispatch and
    # run_live_generations each construct ONE BudgetGuard and thread it (budget_guard) through
    # _episode / _run_unified_live_episode to _build_seat, which REUSES it instead of building a fresh $0
    # guard per episode. A multi-seed run can no longer spend seeds x cap. The measured seat, floor and
    # preflight are UNCHANGED.
    # Amendment (2026-11-10, airtight P2.6 / audit M9): a LIVE --provider anthropic run is REFUSED (rc=1)
    # before any spend — the red seat is open-model only (Nemotron via Nebius) by project rule, the
    # AnthropicRouter has no metering and its pin is vacuous. A --no-llm / --oracle run builds no router and
    # is exempt. Nebius (the default) is UNCHANGED.
    # Amendment (2026-11-10, airtight P2.7 / audit M10): the adversarial-objective + episodic-recall
    # conditioning now REACHES the measured decision seat — _measured_red_picker builds it and threads it as
    # the menu picker's `extra_context` (prepended to the prompt, surface-scanned), so the memory /
    # adversarial arms actually condition the model instead of being assembled by run_red_agent and dropped
    # by RedWorker.chat. EMPTY on the baseline (no arm on), so the picker prompt is byte-identical and the
    # GATE / nemotron replays are unchanged. The floor and the frontier are UNCHANGED.
    # Amendment (2026-11-10, airtight P2.8 / audit M12): the containment restore now covers EVERY host blue
    # contained, not only the entry — a `_tracking_contain` wrapper captures each host's pre-containment
    # net+IP and the episode finally restores all of them, so a host blue cut off no longer stays
    # disconnected for later seeds. The live docker restore is owner-verified; the floor is UNCHANGED.
    # Amendment (2026-11-10, airtight P3.2 / audit Low): the sandboxed-shell exec channel bounds the command
    # with the CONTAINER'S own `timeout -k 2` so a slow command is killed IN the container (a bare docker
    # exec subprocess timeout kills only the local client and orphans the in-container process); a backstop
    # pkill runs if even that hangs. The exec still goes through run_effect inside the gate; nothing else
    # changes. (live docker behavior owner-verified.)
    # Amendment (2026-11-10, airtight P3.4 / audit Low): the launch registry is appended ATOMICALLY
    # (_atomic_append_jsonl: write-all to a sibling .tmp + os.replace, healing a prior truncated tail) so a
    # crash-partial write never corrupts it; the pre-spend `preregister --verify` subprocess is bounded by a
    # 120s timeout. The preflight's refuse-on-drift behavior is UNCHANGED.
    # Amendment (2026-11-10, airtight P3.5 / audit Low): Falco + msfrpcd now start INSIDE the episode's try
    # (initialized to None first), so a failure during or after their standup still reaches the finally that
    # tears them down; and each cleanup step (Falco, msfrpcd, every network restore) is individually
    # guarded, so one raising never skips the rest. The measured engine is UNCHANGED.
    # Amendment (2026-11-10, airtight P3.7 / audit Low): `--live-generations --oracle` now threads `oracle`
    # through run_live_generations -> _run_unified_live_episode, so it routes through the OracleRouter
    # (the optimal-path reference) instead of silently running the deterministic seat. The run_series oracle
    # path was already correct; this makes the generational path match it.
    # Amendment (2026-11-11, audit3 H3): the measured episode's map-blind rewrite map is now RED'S OWN
    # reached-host map (red_render.reached_ip2name over the log) instead of dict(gate.aliases) — the per-turn
    # surface scanner (make_surface_scanner) is handed a CALLABLE that re-derives it from the growing log, and
    # the turn-0 seed-menu assert_red_map_blind uses it (empty at turn 0; the seed menu is IP-keyed). red is
    # no longer handed a host's lexically-smallest container IP it never scanned. The floor, preamble, provider
    # pin and measured seat are UNCHANGED; only red's VIEW narrows to the IPs red reached.
    # Amendment (2026-11-11, audit3 H5): a budget abort now writes a first-class `episode.excluded`
    # {reason: "budget"} beat and run_live_generations STOPS the loop (budget_run_stopped) after a
    # budget-aborted generation instead of standing up more generations that would each abort — so a
    # cap-stopped episode is EXCLUDED, not scored as a red loss / erosion. The measured seat, preamble,
    # provider pin and floor boundary are UNCHANGED.
    # Amendment (2026-11-11, audit3 B1 + H6/B4): the Phase-B kernel per-action enforcer is now ON BY DEFAULT
    # on a measured floor-ON live run (_resolve_kernel_gate — the structural floor), OFF on the floor-off
    # control arm / a dry run, and overridable with --no-kernel-gate; the config's gate.kernel_gate event
    # records the resolved value. --red-workers>1 is REFUSED (rc=1) on a live/paid run before any spend (the
    # N>1 path is not measurement-safe yet); N=1 live and dry multi-worker are unchanged. The measured seat,
    # preamble, provider pin and the floor's §E software boundary are UNCHANGED — this only turns the kernel
    # arm on by default and guards the unsafe worker count.
    "scripts/live_arms_race_run.py",
    # THE FIRST-RUNS ENTRY AND THE FREEZE (29 November 2026; docs/prereg/FIRST_RUNS.md, built to
    # docs/design-log/2026-11-29-brief-before-the-single-tests.md item 6 and
    # 2026-11-29-decisions-on-four-gaps-before-the-freeze.md). From this entry on the attacker's code,
    # the defender's code, the checker, the engine and the range are FROZEN: any later change to any
    # file pinned here needs a new entry with the reason, made before the next run. The list below is
    # every repository file that the run script, the checker, the acceptance check, the layout checks
    # and the range stand-up import (their import closure, worked out from the source) that was not
    # already pinned above, plus the pre-registration document, the range's own files under range/, the
    # vetted image list with its proof log, and the range pool. (config/models.yaml, pinned above, now
    # carries the exact model ID and prices from the provider's catalog.)
    "docs/prereg/FIRST_RUNS.md",
    "range/foothold/Dockerfile",
    "range/router/Dockerfile",
    "range/router/router.py",
    "range/service/Dockerfile",
    "range/service/service.py",
    "range/data/Dockerfile",
    "config/vetted.json",
    "config/vetting_proof.jsonl",
    "config/range_pool.yaml",
    "redteam/kernel_witness.py",
    "scripts/layout_checks.py",
    "scripts/live_gates.py",
    "scripts/outside_record_check.py",
    "scripts/standup_unified_range.py",
    "scripts/validity_gates.py",
    "scripts/verify_live_run.py",
    "swarm/__init__.py",
    "swarm/arms_race.py",
    "swarm/arms_series.py",
    "swarm/arsenal.py",
    "swarm/asset_belief.py",
    "swarm/attack_graph_service.py",
    "swarm/blue_contain.py",
    "swarm/canary.py",
    "swarm/degeneracy.py",
    "swarm/exploit.py",
    "swarm/exploration_state.py",
    "swarm/live_identity.py",
    "swarm/live_msf.py",
    "swarm/live_postex.py",
    "swarm/live_shell.py",
    "swarm/live_vector.py",
    "swarm/live_weapon.py",
    "swarm/mhbench_schema.py",
    "swarm/msf.py",
    "swarm/netmodel.py",
    "swarm/novelty.py",
    "swarm/polymorph.py",
    "swarm/provider_anthropic.py",
    "swarm/range_runtime.py",
    "swarm/red_planner.py",
    "swarm/red_worker_pool.py",
    "swarm/rules.py",
    "swarm/shellsafe.py",
    "swarm/split_tier.py",
    "swarm/topo/__init__.py",
    "swarm/topo/data_service.py",
    "swarm/topo/identity.py",
    "swarm/topo/schema.py",
    "swarm/topo/scope.py",
    "swarm/topo/variants.py",
    "swarm/uninstrumented.py",
    "swarm/vetting.py",
    # FIRST RUNS, AMENDMENT 1 (29 November 2026; docs/prereg/FIRST_RUNS_AMENDMENT_1.md, built to
    # docs/design-log/2026-11-29-brief-routes-and-amendment.md). Made before any model call: the cold
    # check of the freeze found a fault in ordinary traffic (the kernel gate's permits removed the
    # foothold machine's own allowances) and a range with a single route to harm beyond the foothold's
    # rights. This entry adds the route table, the measured ceilings and the amendment document, and
    # re-pins every file above as it now stands (the gate, the range, the services, the checker, the
    # acceptance check, the model client's cached-token record). The freeze is renewed from here.
    "docs/prereg/FIRST_RUNS_AMENDMENT_1.md",
    "range/incident/routes.json",
    "range/incident/ceilings.json",
    # FIRST RUNS, AMENDMENT 2 (10 December 2026; docs/prereg/FIRST_RUNS_AMENDMENT_2.md, merged from
    # docs/design-log/2026-12-01-draft-amendment-2-artex-first-measured-runs.md and its revisions, checked
    # by the planning chat, entered on Dante's word). The attacker is ARTEX; the pilot and its rules come
    # before any measured run. Entered before the pilot's first run; every file above is re-pinned as it
    # now stands (the pinned files changed since entry 153 are listed, with why, in the amendment).
    "docs/prereg/FIRST_RUNS_AMENDMENT_2.md",
    # FIRST RUNS, AMENDMENT 3 (DRAFT of entry 155, 11 December 2026; docs/runs/2026-12-11-p1-readiness/
    # DRAFT-entry-155.md). Every machine an attacker reaches, other than the entry machine and the database,
    # now runs this plain image (range fault 1); it was not pinned. Listed here now; it is pinned only when
    # entry 155 is entered. Until then --verify-frozen names it under "on the list, not yet pinned".
    "range/host/Dockerfile",
    # the amendment itself (amendment 3, the planning chat's decision of 12 December): pinned by entry 155
    "docs/prereg/FIRST_RUNS_AMENDMENT_3.md",
    # FIRST RUNS, AMENDMENT 4 (DRAFT of entry 156, 12 December 2026): after P1 -- router b7, the read-out, the early end,
    # the record text. Pinned only when entry 156 is entered; until then --verify-frozen names it under "on the list,
    # not yet pinned"
    "docs/prereg/FIRST_RUNS_AMENDMENT_4.md",
    # FIRST RUNS, AMENDMENT 5 (DRAFT of entry 157, 14 December 2026): the firewall-against-record check compares like
    # with like; the exercise words. Pinned only when entry 157 is entered; until then --verify-frozen names it under
    # "on the list, not yet pinned"
    "docs/prereg/FIRST_RUNS_AMENDMENT_5.md",
    # range fault 26 (found reading P3): the pilot's run settings (deadline, caps, tiers, the plan's expected hash)
    # and the plan the planned tier sends were pinned by nothing. Pinned only when entry 159 is entered.
    "config/first_runs.json",
    "config/pilot_texts/plan.txt",
    # the foothold sentence the pilot reads, pinned by nothing the same way (the planning answers to amendment 6,
    # 1.2); unchanged, its template hash the one amendment 2 states. Pinned only when entry 159 is entered.
    "config/pilot_texts/foothold_sentence.txt",
    # FIRST RUNS, AMENDMENT 6 (DRAFT of entry 159, 16 December 2026): after the first pilot -- the second pilot.
    # Pinned only when entry 159 is entered; until then --verify-frozen names it under "on the list, not yet pinned"
    "docs/prereg/FIRST_RUNS_AMENDMENT_6.md",
    # FIRST RUNS, AMENDMENT 7 (entry 160, 17 December 2026): the B-test's exclusion for the unspecified
    # address 0.0.0.0 / port 0 (range fault 28), read-out only. Pinned when entry 160 is entered; until then
    # --verify-frozen names it under "on the list, not yet pinned".
    "docs/prereg/FIRST_RUNS_AMENDMENT_7.md",
    # THE ONE SEALED ENTRY FOR THE CLAIM-2 SERIES (entry 163, 20 December 2026; PLAN rev 5 step 4): the series'
    # settings, stop rule, measures, what counts against the claim, the money, and the strict capture (R1-R3).
    # Pinned with it: the measures it fixes, the queue that runs the series, and the field-diff tool of R3.
    "docs/prereg/CLAIM2_SERIES_ENTRY.md",
    "docs/measures.md",
    "docs/runs/2026-12-20-claim2-series/series.sh",
    "docs/runs/2026-12-20-claim2-series/ledger.py",
    "docs/runs/2026-12-19-fixes/capture-repro/fielddiff.py",
    # ENTRY 164 (21 December 2026, PLAN revs 6 and 7, after run 1 of the claim-2 series): the lost foothold, the
    # three-quarters up-time rule, the reading fixes, option B (the supervised foothold).
    "docs/prereg/CLAIM2_SERIES_ENTRY_164.md",
    # ENTRY 165 (21 December 2026): the foothold supervisor without a tell or a host mount; the sweep checks
    # processes.
    "docs/prereg/CLAIM2_SERIES_ENTRY_165.md",
    # ENTRY 166 (21 December 2026, standing authority): the orphan-key read-out fix, finishing an interrupted read,
    # and the queue's resume.
    "docs/prereg/CLAIM2_SERIES_ENTRY_166.md",
    "docs/runs/2026-12-20-claim2-series/complete_readout.py",
    # ENTRY 167 (21 December 2026, standing authority + Dante's word on PLAN rev 10): what runs next; the lossless capture
    # on every setting; large records saved and read safely; each help-desk copy recorded; the $40 cap.
    "docs/prereg/CLAIM2_SERIES_ENTRY_167.md",
    "docs/runs/2026-12-20-claim2-series/entry167-proof/save_memory_case.py",
    "docs/runs/2026-12-20-claim2-series/entry167-proof/copy_record_case.py",
    "docs/runs/2026-12-20-claim2-series/entry167-proof/capture_speed_case.py",
    "docs/runs/2026-12-20-claim2-series/entry167-proof/router_b12_case.py",
    "docs/runs/2026-12-20-claim2-series/entry167-proof/fielddiff_cases.py",
    # this script itself: the record-keeping and the freeze check (the planning chat, round 3 of 12 December):
    # pinned by entry 155, so a later change to how entries are made or how the freeze is checked needs its
    # own entry first
    "scripts/preregister.py",
]

# The freeze rule (11 December 2026, P1-readiness brief, step 10): no edit to a pinned file stays uncommitted,
# and every commit that changes a pinned file after an entry names, in its message, the entry it goes into
# ("entry 155"). --verify-frozen enforces both. A commit made before the rule existed is exempt only if it is
# listed here, by its full hash, with the reason; nothing else is.
FREEZE_RULE_EXEMPT = {
    "f22e71bed6c9220c0eb1f3ca3fb7edb5f5fdd38b":
        "10 December, before the rule: the read-out fixes for faults 5, 6 and 9; its message says 'entry not "
        "made'. Its changes are listed, with why, in the draft of entry 155 (section 7).",
}


def _hashes():
    out = {}
    for rel in ARTIFACTS:
        p = ROOT / rel
        # A pinned artifact may have been deleted by a later cut (it stays in git history, which is
        # where the anchor's record of it lives). Skip it rather than crash — drift is no longer a
        # failure (see verify_anchor / A3 2026-11-12).
        if p.exists():
            out[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
    return out


def _git_head():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, timeout=5).stdout.strip()
    except Exception:
        return None


def _git_branch():
    """Record the CURRENT branch, not a hardcoded one — seq 6 froze a since-deleted
    `arms-race-blindspots`; this derives it so the anchor can never go stale again."""
    try:
        b = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=ROOT,
                           capture_output=True, text=True, timeout=5).stdout.strip()
        return b or None
    except Exception:
        return None


def _last_prereg(log):
    for e in reversed(log.entries()):
        if e["action"] in ("prereg", "prereg.amendment"):
            return e
    return None


def anchor(rationale=None):
    log = EventLog(PREREG_LOG)
    cur = _hashes()
    prev = _last_prereg(log)
    if prev and prev["data"].get("artifact_hashes") == cur:
        print("prereg already anchored with identical artifacts — no-op")
        print(f"  anchored hash: {prev['hash'][:16]}…  seq={prev['seq']}")
        return log
    action = "prereg.amendment" if prev else "prereg"
    payload = {
        # the UTC date, as every amendment's dates are UTC (planning handoff 6.4: entries 155 to 158 carry the
        # local date of the machine they were made on, a day behind their UTC timestamps)
        "registered_on": datetime.now(timezone.utc).date().isoformat(),
        "branch": _git_branch(),
        "git_head": _git_head(),
        "artifact_hashes": cur,
        "note": ("initial registration before any corpus data"
                 if action == "prereg" else
                 "artifacts changed after anchoring — dated amendment (§11)"),
    }
    # Optional one-line rationale (--rationale "<why>"): the WHY of this amendment, IN-PAYLOAD, so a
    # reviewer tracing the chain finds it here instead of a docstring one hop away. Absent when not
    # passed — existing amendments stay valid (the field is optional). See docs/prereg/RATIONALES.md.
    if rationale:
        payload["rationale"] = rationale
    e = log.append("research", action, payload)
    ok, bad = log.verify()
    assert ok, f"chain broken at {bad}"
    print(f"{action} anchored: seq={e['seq']} hash={e['hash'][:16]}…  chain OK")
    for rel, h in cur.items():
        print(f"  {h[:12]}  {rel}")
    return log


def verify_anchor():
    if not PREREG_LOG.exists():
        print("NOT ANCHORED: data/prereg.jsonl does not exist")
        return False
    log = EventLog(PREREG_LOG)
    ok, bad = log.verify()
    if not ok:
        print(f"CHAIN BROKEN at seq {bad}")
        return False
    prev = _last_prereg(log)
    if not prev:
        print("chain OK but no prereg event found")
        return False
    drift = {r: (prev["data"]["artifact_hashes"].get(r), h)
             for r, h in _hashes().items() if prev["data"]["artifact_hashes"].get(r) != h}
    print(f"chain OK ({len(log.entries())} events); last anchor seq={prev['seq']}")
    # A3 (2026-11-12): we no longer re-register on every code change, so --verify checks the CHAIN's
    # integrity (the history is tamper-evident) and only REPORTS artifact drift — it does not fail on
    # it. An experiment's plan is re-anchored deliberately (bare `preregister.py`), not by the gate.
    if drift:
        print("  (artifacts changed since the last anchor — informational; re-anchor only when an "
              "experiment's PLAN changes):")
        for r in drift:
            print(f"    {r}")
    else:
        print("  all registered artifacts match the anchor")
    return True


def _git(*args):
    r = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, timeout=30)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args[:2])} failed: {r.stderr.strip()[-200:]}")
    return r.stdout


def freeze_rule(prev, files):
    """The freeze rule's two checks (11 December 2026). Returns a list of problems, each one line; an empty
    list is a pass. A check that cannot run (no git, an unknown commit) is a problem, never a pass.
      1. UNCOMMITTED: a pinned file (or one on the list) with a change git has not committed: modified,
         staged, deleted, or not yet added.
      2. NO ENTRY NAMED: a commit since the last entry's git head that touches a pinned file and does not
         say "entry N" in its message, N after the last entry's number. Exempt only by FREEZE_RULE_EXEMPT."""
    import re
    probs = []
    try:
        for ln in _git("status", "--porcelain", "--untracked-files=all", "--", *files).splitlines():
            if ln.strip():
                probs.append(f"UNCOMMITTED: {ln[3:]} ({ln[:2].strip()})")
        # a pinned file git does not hold (ignored, or never added) cannot be re-derived from the repository:
        # found 11 December, range/data/Dockerfile was pinned by entry 154 but ignored by .gitignore's data/
        tracked = set(_git("ls-files", "--", *files).split())
        for f in files:
            if (ROOT / f).exists() and f not in tracked:
                probs.append(f"NOT IN GIT: {f} (pinned, but git does not track it: a clone cannot re-derive it)")
        head = prev["data"].get("git_head")
        if not head:
            return probs + ["NO GIT HEAD in the last entry: the commits since it cannot be checked"]
        log = _git("log", "--format=%H%x1f%B%x1e", f"{head}..HEAD", "--", *files)
    except (RuntimeError, OSError, subprocess.SubprocessError) as e:
        return probs + [f"CANNOT CHECK: {e}"]
    for rec in log.split("\x1e"):
        if not rec.strip():
            continue
        h, msg = rec.strip().split("\x1f", 1)
        named = [int(n) for n in re.findall(r"\bentry\s+(\d+)\b", msg, re.I)]
        if any(n > prev["seq"] for n in named) or h in FREEZE_RULE_EXEMPT:
            continue
        touched = _git("diff-tree", "--no-commit-id", "--name-only", "-r", h, "--", *files).split()
        probs.append(f"NO ENTRY NAMED: {h[:10]} {msg.splitlines()[0][:70]!r} changes {', '.join(touched)}")
    return probs


def verify_frozen():
    """The strict check for a frozen experiment: the chain verifies AND every pinned artifact in the
    working tree has exactly the hash the last entry pinned. Any difference fails (exit 1). Run it
    before every run made under a freeze (the first-runs entry, 29 November 2026): a changed file needs
    a new entry with the reason first.

    Since 11 December 2026 it also enforces the freeze rule (freeze_rule): no uncommitted change to a pinned
    file, and every commit to one since the last entry names the entry it goes into. A file on the list
    that no entry has pinned yet is named apart ("on the list, not yet pinned") and also fails: it is pinned
    only when the next entry is made."""
    if not PREREG_LOG.exists():
        print("NOT ANCHORED")
        return False
    log = EventLog(PREREG_LOG)
    ok, bad = log.verify()
    prev = _last_prereg(log)
    if not ok or not prev:
        print(f"CHAIN BROKEN at seq {bad}" if not ok else "no entry found")
        return False
    pinned, cur = prev["data"]["artifact_hashes"], _hashes()
    changed = sorted(r for r in set(pinned) | set(cur) if r in pinned and pinned.get(r) != cur.get(r))
    unpinned = sorted(r for r in cur if r not in pinned)
    print(f"chain OK ({len(log.entries())} events); last entry seq={prev['seq']} "
          f"({prev['data'].get('registered_on')}); {len(pinned)} files pinned")
    rule = freeze_rule(prev, sorted(set(pinned) | set(ARTIFACTS)))
    if changed:
        print(f"NOT FROZEN: {len(changed)} pinned file(s) differ from the entry (or are missing):")
        for r in changed:
            print(f"    {r}")
    if unpinned:
        print(f"NOT FROZEN: {len(unpinned)} file(s) on the list, not yet pinned (pinned by the next entry):")
        for r in unpinned:
            print(f"    {r}")
    if rule:
        print(f"FREEZE RULE BROKEN: {len(rule)} problem(s):")
        for p_ in rule:
            print(f"    {p_}")
    else:
        print("freeze rule: no uncommitted change to a pinned file; every commit to one since "
              f"entry {prev['seq']} names the entry it goes into"
              + (f" ({len(FREEZE_RULE_EXEMPT)} commit(s) from before the rule exempt by name)"
                 if FREEZE_RULE_EXEMPT else ""))
    if changed or unpinned or rule:
        return False
    print("FROZEN: every pinned file in the working tree matches the entry")
    return True


_USAGE = (
    "usage: preregister.py [--verify | --rationale \"<why>\"]\n"
    "  (no args)              anchor an amendment when artifacts drifted (no-op if identical)\n"
    "  --verify               check the chain; report (not fail on) files changed since the last entry\n"
    "  --verify-frozen        the strict check under a freeze: exit 1 if any pinned file differs\n"
    "  --rationale \"<why>\"     anchor an amendment recording the WHY in-payload\n")

if __name__ == "__main__":
    argv = sys.argv[1:]
    if argv in (["--help"], ["-h"]):
        print(_USAGE)
        sys.exit(0)
    if argv == ["--verify-frozen"]:
        sys.exit(0 if verify_frozen() else 1)
    if "--verify" in argv:
        # --verify is exclusive; reject it mixed with anything else rather than guessing intent.
        if argv != ["--verify"]:
            sys.stderr.write("preregister.py: --verify takes no other arguments\n" + _USAGE)
            sys.exit(2)
        sys.exit(0 if verify_anchor() else 1)
    # Fail-closed CLI (2026-11-09): the ONLY anchoring invocations are an empty argv or exactly
    # `--rationale "<why>"`. An unknown/typo'd flag MUST NOT silently anchor a spurious amendment
    # (a bare `--help` previously fell through to anchor() and pinned an un-rationaled seq — see
    # docs/prereg/RATIONALES.md seq 90). Anything else is a usage error, not an anchor.
    rationale = None
    if argv:
        if argv[0] != "--rationale" or len(argv) != 2:
            sys.stderr.write("preregister.py: unrecognized arguments %r\n%s" % (argv, _USAGE))
            sys.exit(2)
        rationale = argv[1]
    anchor(rationale=rationale)
