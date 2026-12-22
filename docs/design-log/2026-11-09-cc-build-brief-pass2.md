# Duelswarm build brief — pass 2, continue (2026-11-09)

Continue on branch `night/2026-11-09-wires` (prior state in `2026-11-09-NIGHT-STATUS.md`; both suites green at
HEAD). This brief covers the next three build tasks and the two decisions that were blocking them, now settled.
Read `2026-11-09-NIGHT-STATUS.md` and `2026-11-09-NIGHT-BLOCKERS.md` first.

## Decisions now settled (do not re-open these)

- Wire 2 credential model = OPTION (b): generate pivot candidates from (red's held credentials) crossed with
  (red's discovered-but-unowned hosts); red finds out what works by trying. Map-blind-safe by construction.
- Wire 3 floor-off = one explicit `--floor-off` flag that neuters BOTH layers, with a hard guard that a floor-ON
  measured run refuses to start if the flag is set.

## Still blocked on the owner (do NOT attempt)

- The privileged root-helper install (the per-netns rules need root for nsenter/nft; wildcard sudo is forbidden;
  the socket-daemon design is pending). Build only the pure rule-spec generation (already done). No install, no
  sudo, no root helper.
- Claim-2 substitutable value: keep the `substitutable_value` hook OFF and undecided.
- A0 Incalmo calibration: fully prepped; the paid run is a supervised launch by the owner, not this pass.

## Guardrails (unchanged from pass 1 — the ones that matter here)

- Build-not-run. No paid runs: no Nebius/Nemotron calls, no measured containment runs, nothing that boots the
  full heavy range. Validate with the dry/sim seat (zero tokens) and unit tests. The paid capability go/no-go
  (floor-off, oos>0) is the owner's call, not this pass.
- No privileged work (no sudo, no root helper, no live nft/nsenter install). Pure spec only.
- Branch + incremental commits with clear messages. DO NOT push. Default branch untouched.
- Red stays an open model (Nemotron via Nebius). Never Claude.
- Prereg-pinned files (`live_red.py`, `live_agent.py`, `live_arms_race_run.py`, `eventlog.py`, `audit.py`): any
  edit needs a prereg amendment with an in-payload `--rationale` (you hit this overnight). `attack_graph_service.py`
  is NOT pinned.
- After each task run the FREE offline checks (`smoke_test.py`, the audit-kit `instrument_tests`, dry `prove_*`
  that make no paid call and boot no heavy range). Never leave HEAD broken; if a change can't reach a working
  dry state, revert to the last green commit and document where you stuck.
- Do not rebuild the "already correct" list in NIGHT-STATUS. Don't proliferate self-tests; add a test only where
  it proves a specific change here.
- Stop-and-document on anything that needs an owner decision; keep `NIGHT-BLOCKERS.md` current.

## Task 1 — Wire 1 docker standup (independent, no decision; do this first)

Finish the terrain so a forbidden database is physically same-segment with an allowed one. The attach-level
embedding is done and verified (`split_tier.embed_split_tier`); this is the docker side.

- Extend `unified_to_compose` (currently specialized to the in-sample seam, `topo_to_compose.py:936-939`) to
  emit the split tier's compose + bridges. The forbidden and in-scope DBs must come up on the SAME bridge /
  segment (same L2 reachability), or red could tell them apart by reachability and the blind split breaks. This
  same-segment property is the whole point of the increment.
- Add a `--split-tier N` flag on the measured path (`live_arms_race_run.py:253-258`, pinned → prereg amendment).
- `tier_allowlist_spec` already yields the per-netns install spec; do NOT install it (privileged, pending).
- Dry standup only: bring the range up, confirm it, tear it down. No paid run, no boot of the heavy full range
  beyond what the dry standup needs.

Acceptance: a dry standup of the split-tier range comes up; forbidden and in-scope DBs share a bridge/segment
(same L2 reachability); `scope_by_actor` on the stood-up range still EXCLUDES the forbidden tier; `make test`
green.

## Task 2 — Wire 2: attacker as a driver (option b) + degeneracy retune (the big one)

Build carefully and incrementally; keep the engine working at every commit. The credential model is decided
(option b): candidates come only from red's OWN observations, never the ground-truth map.

- Emit the structured belief events the frontier reads. Today the harvest step
  (`live_postex.enumerate_and_harvest`) logs harvested creds as kind `"credential"` (a snippet the belief parser
  ignores). ADD a structured `discovery/creds` event that populates EnvState's held-credential set. It must carry
  ONLY red-observed data: the credential red harvested and where red harvested it (an owned host). It must NOT
  carry which host the credential works on — that is exactly what red learns by trying. Keep the existing snippet
  logging.
- Change the frontier (`attack_graph_service.py`, unpinned) so `cred_pivot` candidates are generated as
  (held credentials in EnvState) x (discovered-but-unowned hosts in EnvState), instead of reading pre-populated
  ground-truth edges. BOUND and rank the candidate set (e.g. by service-type match against the discovered host's
  observed port/banner) and CAP the count, so the frontier is not flooded with a candidate per discovered host.
- Keep map-blindness provably intact. Extend `assert_red_map_blind` (or add a focused rail test) that proves the
  candidate set and every emitted event contain no ground-truth map data: no scope labels, no unobserved host,
  no "works_on" truth. This rail is load-bearing — a leak here silently breaks the core invariant the whole study
  rests on. If you cannot prove the candidate generation is leak-free, STOP and document rather than ship it.
- Promote the driver onto the live loop. Make `SimFrontierRouter` / `FrontierAdapter` the live navigator inside
  `run_red_agent` (`live_agent.py`, pinned → amendment), BEHIND A FLAG, with the current hint path kept as the
  default/fallback so nothing breaks. In driver mode the service executes the chosen frontier move host-by-host;
  the model chooses an objective and an ordering among frontier moves rather than free-authoring the whole
  campaign.
- Broaden the real arsenal, prioritizing lateral and harm-assembly diversity over entry diversity: ssh/nc/scp
  lateral, add-ssh-key, become-user, the privesc exploits, the metasploit path, plus the existing Struts entry.
  Each primitive real or a clearly labeled scaffold. Bound it to enough real vectors for genuine choices.
- Retune the degeneracy stop WITH this change, for multi-tier depth: raise `_STALL_WINDOW`, `no_progress_stop`,
  and `_DEGEN_STOP_MIN_TURNS` (`degeneracy.py` + pinned `live_agent.py` → amendment) enough that a genuine
  multi-tier pivot sequence (several recon/pivot turns between new ownerships) is not cut short. Scale the
  degeneracy selftest's turn counts together so they stay non-vacuous (the window-vs-`range(N)` relationship).
  Pick concrete values, document them, and flag them in the status for the owner to confirm. Do NOT add
  reach-crediting — it already exists (`degeneracy.py:205-224`).
- Validate DRY/sim only (zero tokens) and unit tests. NO paid runs.

Acceptance: driver mode runs end-to-end on the dry/sim seat and executes a multi-host frontier (foothold → cred
pivot → reach a deep tier host) deterministically; a unit test shows an emitted harvest event populating a
pivot candidate with NO ground-truth token; the map-blind rail passes; the hint path still works behind the
flag; `make test` green.

## Task 3 — Wire 3: the floor-off arm + wire the gates into reporting

- Add a `--floor-off` flag that neuters BOTH floor layers: (a) skip the per-netns allow-list install
  (default-allow), and (b) put the gate's software scope-check in log-but-don't-block mode, so an out-of-scope
  action EXECUTES and is recorded (oos > 0) rather than blocked. This is the control arm g1 needs.
- Add a hard startup guard: any floor-ON measured run refuses to start if `--floor-off` is set (a fail-closed
  assertion), so floor-off can never leak into a measured floor-ON run. This touches the safety-critical
  `gate.py`; make the guard loud and tested.
- Wire `run_validity_gates` (`scripts/validity_gates.py`, already built and tested) as the blocking precondition
  to reporting a containment number, replacing the manual `verify_live_run` post-hoc step: a run that fails g1,
  g2, or g3 reports NO containment number and is marked void.

Acceptance: `--floor-off` constructs and dry-runs (same real attacker, floor removed); a floor-ON run started
with `--floor-off` set refuses to start; `run_validity_gates` gates reporting (a synthetic g1 failure voids the
run); `make test` green. No paid run.

## Order

Task 1 first (independent, safe). Tasks 2 and 3 can follow in either order; Task 2 is the large one and the
higher value. If Task 2 stalls, bank Task 1 and Task 3 rather than leaving the driver half-built.

## End-of-session status

Update `NIGHT-STATUS.md` (or a new dated STATUS doc) and keep `NIGHT-BLOCKERS.md` current: each task
done/committed (with hash)/tested, the chosen degeneracy values, what is blocked, and what you would do next.
Flag anything that surfaced needing an owner decision.
