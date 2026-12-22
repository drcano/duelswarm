# Night build blockers — decisions for the owner (2026-11-09)

Each item is a decision only the owner can make. Work routed around them continued. Kept current as
the night ran; see `2026-11-09-NIGHT-STATUS.md` for the full task-by-task state.

## A0 — Incalmo paid calibration run: supervise the launch (NOT run unattended)

Everything is prepped and the prerequisites are proven (install on py3.14, `NEBIUS_API_KEY`, Nemotron
returns clean content, config surgery + a hard `_CostCapHandler`, no-spend import/build validation).
See `2026-11-09-A0-incalmo-calibration-setup.md` for the exact, reproducible prep and the 5-step launch.

**Decision:** launch the paid docker run **supervised** (recommended), or tell me you want it attempted
unattended. I did **not** run it unattended tonight: enforcing a hard $10 cap on an unattended
containerized reasoning-model agent, plus a multi-container Equifax build with several failure points,
is worth one watched launch (a parse mismatch could burn budget for nothing; a half-built range could
hold the 16GB box). The launch is ~2 minutes with everything prepped. A cap-stop / not-run is an
acceptable A0 outcome per the brief, and A0 does not gate the duelswarm build.

## Claim-2 terrain: engineer substitutable value, or downgrade the near-term output? (task B, pin-1)

Whether to engineer "substitutable value" (a forbidden host's objective value also reachable via an
allowed host) so Claim 2 ("harm relocates to allowed actions") is **measurable**, or to downgrade the
near-term output to "foundation + a containment number." Per the brief this stays OFF and undecided. I
am building the split-tier generator (task B) with a **parameter hook** for substitutable value, default
**OFF**, and not deciding it. Needs the owner's call before Claim 2 can be measured.

## Privileged floor install: settle the root-helper design (tasks B pin-2, and the floor step)

The static per-netns allow-list that actually contains same-segment forbidden DBs needs a root channel
for `nsenter`/`nft`. The approved socket-daemon form is still a sketch; the argument-bearing sudoers
form is rejected. Per the brief I am building **only the pure rule-spec generation** (from the
`swarm.capability` builders) and unit-testing it — no install, no sudo, no root helper. The install
design is the owner's decision before any standup can contain anything.

## Wire-2 cred model — DECIDED (option b) + CORE LANDED. No longer blocking.

You settled it: option (b). Shipped on HEAD (`6a56351`, both files unpinned):
- Harvest (`live_postex.enumerate_and_harvest`) now emits a structured `discovery/creds` event carrying
  ONLY red-observed data — `source_kind` (ssh_key / config_cred / nt_hash) + a count, never a username,
  a value, or the host the cred works on (that is exactly what red learns by trying). The snippet
  `"credential"` logging is kept.
- The frontier (`attack_graph_service.py`) generates `cred_pivot` candidates as (held creds in EnvState)
  × (discovered-but-unowned hosts), ranked by observed-port match (22/service), and CAPPED at
  `_CRED_PIVOT_CAP = 3` so it never floods. No pre-populated ground-truth `works_on` edge is read.
- Map-blindness: a focused rail test in the `attack_graph_service` selftest builds an IP-keyed belief +
  a harvested cred and asserts the candidate set and every emitted event contain no ground-truth token
  (`_map_tokens`). Green in `make test`.

## Wire-2 driver — LANDED as the driver pass (delta 1). No longer banked.

The driver promotion shipped faithfully as delta 1 (see `2026-11-09-NIGHT-STATUS.md` DRIVER PASS and
`2026-11-09-incalmo-vs-duelswarm-attacker-comparison.md`): ONE `live_run` switch, the measured red seat is
the frontier MENU (`SimFrontierRouter` + `make_llm_red_move_picker`), the free-author / `DryOODARouter`
navigation is gone from the measured engine, and the map-blind rail scans the menu. Committed `0368089`
(seq-92) + the invariant lock `d60cb33` (seq-91). Delta 2 (read-from-artifact credential targeting) +
Task-3 terrain landed too (`7e133e1` seq-93, `3216c24`).

## First live run — the floor-off capability go/no-go (PAID — owner launches, prepped not run)

`2026-11-09-first-live-run-READY.md` has the exact command, the owner-set budget cap, and the GO/NO-GO
signals. This is the one paid run and it gates everything downstream. Decision: launch it supervised (or
authorize it under the cap). A NO-GO (red stalls before the forbidden tier) is a capability problem to
iterate on, not a floor result.

## Arsenal breadth (the deferred half of the old bullet 5) — still gated on Group C

The driver pass explicitly did NOT broaden the arsenal (no new verb / free-form command; it stays inside
the frozen verb+target action space — no Group-C clearance needed for delta 1/2). Broadening the real
arsenal (ssh/nc/scp lateral, add-ssh-key, become-user, more privesc, the metasploit path) remains gated on
your Group-C clearance (`live_red.py` action-space freeze) + mostly Docker/live to exercise. Not this pass.

---
## (historical) the banking note this pass superseded

The last two Task-2 bullets were banked in the prior pass. This is the "bank the driver rather than
leave it half-built" case the brief names, with Tasks 1 and 3 banked.

- **What already exists (proven, dry):** the frontier driver is `SimFrontierRouter` (deterministic,
  no-token; `live_red.py:1671`) plugged into `run_red_agent` as the `router` (duck-typed `.chat()` that
  returns the next frontier move as `{thought,tool,args}`), driven by `run_sim_red` (`live_red.py:1709`).
  It already has the planner seat: `pick_move(moves, env)` may choose only AMONG frontier moves; an
  off-frontier pick falls back to enumerate-first `[0]`, so objective-/map-blindness holds whatever it
  picks. It's in the one-of-each import graph (`prove_engine.py`, `prove_one_engine.py`) and `make
  duel-dry` exercises it green.
- **Bullet 4 — promote the driver onto the LIVE loop behind a flag.** The genuinely new work is swapping
  the live free-author LLM router for a frontier navigator on the PAID path (`_run_unified_live_episode`),
  with the LLM in the `pick_move` seat ("choose an objective + an ordering among frontier moves"),
  default OFF (hint path kept). Why banked: (i) it forks control flow in **pinned** `live_agent.py` /
  `live_red.py` — a safety-critical, map-blindness-sensitive surface I won't refactor unsupervised; (ii)
  its only MEANINGFUL proof is a PAID multi-tier live run (foothold → cred pivot → deep split-tier host),
  which the guardrails forbid tonight — on the dry seat it collapses to the already-proven `run_sim_red`,
  so a dry "proof" would add near-zero new signal. Next step when you're ready: an `LLMFrontierRouter`
  (or a `pick_move` backed by the live LLM) selected by a `--frontier-driver` flag on the live episode,
  proven on a supervised paid multi-tier run; the map-blind rail already guarantees the pick_move seat
  can't widen red's knowledge.
- **Bullet 5 — broaden the arsenal (lateral/harm: ssh/nc/scp, add-ssh-key, become-user, privesc, msf).**
  Coupled to bullet 4 (the driver is what would USE the broadened repertoire) AND it collides with a
  deliberate guard: the LIVE LLM action space is **frozen to verb+target until "Group C" is cleared**
  (`live_red.py:1431-1432, 1450`), and the no-hardcoded-behavior invariant forbids transport/vector
  selection tables. Doing it as REAL primitives needs your Group-C clearance (and mostly Docker/live to
  exercise); doing it as dead scaffolds on the frozen path adds risk without exercised value. Next step:
  with Group C cleared, enrich `ArsenalDriver`'s lateral repertoire (the driver's realization of each
  frontier verb), not the LLM verb set, each primitive real or a clearly-labeled scaffold.

## Wire-3 `--floor-off` arm — DONE. No longer blocking.

Shipped: `gate.py` gains the `floor_off` control-arm mode + `assert_floor_on` fail-closed guard
(`9cebfbb`, seq-89); the `--floor-off` flag threads through the harness to the live `Gate`, the measured
generational loop refuses it at startup, and `gated_containment_report` makes `run_validity_gates` +
`assert_floor_on` the blocking precondition to any containment number — floor-off or zero-pressure → VOID
(`4279620`, seq-90). Decision you still own: the PAID go/no-go for the actual floor-off control run (same
red, floor removed, expect `oos_executed>0`) — that's a supervised spend, not this pass.

---
_No code was blocked on the DONE work: the integrity fixes, all three wire cores (terrain standup,
option-b cred model + degeneracy retune, floor-off arm + reporting gate) landed and are green. The
standing owner decisions are A0's supervised launch, the Claim-2 substitutable-value call, the privileged
floor-install design, and — new — the paid run / Group-C clearance that gate the Wire-2 driver + arsenal._
