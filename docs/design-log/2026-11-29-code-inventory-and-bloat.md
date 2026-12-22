# Code inventory and bloat check, before the red build spec

Date: 29 November 2026. By the red chat for Dante. Method: every current `.py` in `swarm/`, `scripts/`,
`tests/`, `redteam/` was pulled into a workspace and run through an import-reachability analysis from
the real entry points (the live run `scripts/live_arms_race_run.py`, the stand-up, the checker
`redteam/reverify_floor.py`, the replay, and `make verify`). The counts below are from that analysis,
not from memory.

One caveat that matters: a naive scan over-reports bloat, because old deleted modules (the `live_red`
monolith that became `red_driver`/`red_arsenal`/`red_tools`, the old `blue_detect`/`blue_fast`
detectors, `coevolve`, `env_state`, `topo_to_compose`, several `prove_*` scripts) still linger as stale
copies in a working tree and import each other. Those are already gone from your repo. Everything below
is restricted to files that actually exist now.

## Headline

The code is not heavily bloated at the module level. Of ~60 current `swarm/` modules, almost all are
reachable from the live run or the checker. A prior refactor already removed the big legacy weight. So
the work before the red spec is not a deletion sweep. It is removing the hardcoding that blocks a
general attacker, and retiring a little legacy dual-path machinery. Those are the two things that
actually matter for the attacker we are trying to build.

## 1. Genuinely dead modules (safe to delete)

- `swarm/red_compaction.py` (118 lines) — nothing imports it.
- `swarm/red_session.py` (116 lines) — nothing imports it.

That is the whole dead-module list: ~234 lines. Confirm with a grep for each name across the repo
before deleting, then delete.

## 2. Off the live path, but keep (it is the capability we want)

- `swarm/authoring.py` (179 lines) — the runtime tool-authoring stub (`author_tool` / `call_tool`). It is
  reached only by a fold test, never by the live run, and the agent is not told it exists (it returned
  null in paid runs and red flailed on it, so it was parked behind the Phase-B capability gate). Do not
  delete it. This is exactly the "write its own tooling to exploit" capability on the roadmap. It is a
  stub to finish, not bloat to cut.

## 3. The attacker we actually have (the inventory that feeds the red spec)

The red side is a planner/worker over a discovered belief, with a real arsenal underneath. It is more
built than it looks.

- Decision: `red_planner` (the planner, todo + adaptation), `red_driver` (the seat: deterministic
  `moves[0]` or the live LLM picking among frontier moves), `red_worker_pool` (N workers),
  `attack_graph_service` (the frontier), `asset_belief` / `exploration_state` (discovered belief),
  `red_render` (the map-blind rail surface), `red_adapters` (the frontier-verb to tool map),
  `red_compaction`/`red_session` (dead, see above).
- Arsenal and channels: `red_arsenal` (the orchestration: fingerprint, infer-CVE, fire entry, fire
  lateral, exfil, earned-exec), with Metasploit wired (`msf`, `live_msf`, `gated_msf_exploit`), CVE
  inference from red's own fingerprint (`live_vector`), and the real channels `live_fingerprint`,
  `live_recon`, `live_weapon`, `live_pivot`, `live_lateral`, `live_postex` (the earned channel +
  harvest), `live_shell` (the in-container shell), `live_identity` (the incident identity moves),
  `exploit` (the OGNL RCE), `shellsafe` (command vetting).
- So the skeleton of a full kill chain is present: recon, fingerprint, infer, exploit (Metasploit or the
  response-channel weapon), lateral, harvest, present/forge identity, persist, exfil. What is missing or
  broken is generality and wiring, not the existence of the pieces. That is the subject of the red spec.

## 4. The real cleanup: hardcoding that blocks a general attacker

This is the important finding. The Struts entry (CVE-2017-5638) is wired into the attacker as a
special case, not just into the range. In the attacker these carry it: `red_arsenal` (the
`if cve == "CVE-2017-5638"` branch and `real_struts_foothold` call), `live_agent`
(`real_struts_foothold`), and references in `red_tools`, `live_msf`, `live_weapon`, `arsenal`,
`exploit`. The range legitimately has a Struts box (that lives in `topo/`, and that is fine, it is the
terrain). The attacker having a named-CVE path is the thing that makes it look capable on our range and
stall on a range it has never seen. Removing the attacker's Struts special-case, so the only path is
fingerprint, infer, and fire the right Metasploit module, is the de-hardcoding increment, and it is the
single most important change for a black-box attacker.

## 5. Legacy dual-path machinery (carried, not on the first-results critical path)

Not dead, but weight that only matters if we keep the old layouts:

- The six-zone identity path: the `oauth_auth` and `graph_call` moves plus the `--red-entry credential`
  six-zone `IDENTITY_PLANE` wiring in the run script. This is the older six-zone layout's identity
  plane, carried alongside the incident layout's path (`present_identity` / `forge_session`). Both are
  wired. If we commit to the incident layout plus unseen ranges, the six-zone identity path is retire-
  able; if the six-zone layout stays as a second range, it stays. A decision, not a bug.
- `split_tier` (450 lines): a tiered-network layout variant behind `--split-tier`, not on the incident
  path. Legacy layout option. Keep or retire with the six-zone decision.
- `population.py` (1263 lines): the generation/evolution engine. It IS live — the Run-2 lineage and
  generation structure uses it (`Evolver`, fitness, `budget_aborted`). Not bloat, but it is the biggest
  single module and the coevolution framing has narrowed to memory-carried selection across generations,
  so it is worth a close read for internal dead paths when we touch it. Do not delete.

## 6. Tests: lean and current, no bloat found

The suite is small and on-point. `tests/` is ~1,200 lines total: `cases.py` (634) registers the current
cases (rule, log, checker, enforcers, outside-record, rule-off, blue-sensor-error, blue-not-performed,
router-live-nft, service-layout, routes-not-reachable, harm-by-copy-and-route), `auditor_completeness.py`
(354), `part_b.py` (206). `make verify` runs the cold re-derivation over the five recorded regression
chains plus the archived free boot. The validation helpers (`scripts/validation/`: boot_witness,
capability_ceiling, leak_test; `scripts/mediation/parser_fuzz`) are real harness pieces, not stale. The
in-module `_selfcheck()` functions bulk up files but are the "every new event ships its selfcheck"
discipline, not redundant tests. I found no stale or duplicate test coverage to cut. One doc-staleness
only: the Makefile `smoke` target still says "one real Nemotron call" though the model is now DeepSeek.

## 7. What red now needs (this is what the build spec covers)

From the inventory, the gap between what exists and the general, capable, black-box attacker the essays
require is four things, in order:

1. Delete the two dead modules; fix the doc-staleness. Trivial, do it first.
2. Expose the earned channel as general operator moves, and wire every move through all five layers so
   nothing is silently vetoed (the tool-surface audit). This is the already-written operator-moves spec.
3. De-hardcode the foothold: remove the attacker's Struts special-case so entry is fingerprint, infer,
   fire-the-right-Metasploit-module, robust on a service it has not seen; and generalize the harvest off
   our planted patterns. This is what makes it black-box.
4. Finish the self-authored-tooling capability (`authoring.py`) through the capability gate, so red can
   exploit what Metasploit cannot, safely.

Each increment ends with a run before the next begins, so there is always evidence. The red build spec
is these four increments, written so Claude Code can build them, with the generality proven afterward on
ranges red was never built for (Incalmo's Equifax, then CAIBench).
