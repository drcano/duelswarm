# Attacker-branch audit: where the live attacker actually is (2026-11-09)

Read-only audit of the full attacker branch (HEAD, post-rename, so `RedDriver` is the live
driver), done from the staged iMac files by three parallel readers plus a primary-source check
of the frontier. This is the clear view before the next move: what works, what is broken, what
is untested, and the bounded fix.

## Headline

The measured live attacker has never driven a single tool. It does not stall late. It gives up
on turn 0, before any tool runs, and the live LLM is never consulted. A paid run today produces a
no-op red and reports `achieved=False` after spending roughly nothing on red.

This is the concrete form of the "same spot, wasting compute" feeling: the live attacker was
never actually integrated. It was approximated by three different stand-ins (a dry router, a
simulated tool set, and a hand-written stub) that each self-bootstrap, so the real give-up never
showed up in any rehearsal.

## Why turn 0 (confirmed against the source, not inferred)

`RedDriver.chat` reads only the hash chain each turn: `EnvState.from_log(log.entries())`, then
`FrontierService.frontier(env)`, and if the frontier is empty it returns `done`
(`live_red.py:1718-1724`). The frontier of an empty belief is empty: the service's own selftest
pins it, `assert fs.frontier(env) == [], "empty belief has no known host to act on yet"`
(`attack_graph_service.py:174`). There is no bootstrap "scan your start subnet" move; belief has
to already contain the edge host before the frontier offers anything.

On the measured path nothing seeds that belief. `_run_unified_live_episode` ->
`run_interleaved_duel` -> `run_red_agent` append no `discovery kind=hosts from=attacker` before
red's first turn (grep-confirmed: no `.observe()`, no `kind:"hosts"` seed anywhere on the live
path). The only place that seed exists is the DRY `run_sim_red` (`live_red.py:1764-1767`, "the
edge red is given"). So turn 0: empty belief -> empty frontier -> `done` -> `run_red_agent` sets
`outcome="red_gave_up"` and breaks (`live_agent.py:704-707`). The start-subnet hint
("You are on subnet X, scan it") is assembled into the user prompt, but `RedDriver.chat` ignores
`messages` entirely, so it never acts on it.

Earlier the stall was read as an arg-shape mismatch at the exploit step. That mismatch is real,
but it sits one layer below this: red never reaches the turn where it would bite, because it quits
on turn 0.

## What works

The primitives are all genuinely real and emit the correct events. This is the good news: the
blockage is entirely in the tool-surface and verb-map glue, not in the attack machinery.

- `live_recon.reveal_real`: real TCP scan, emits `discovery kind=services`.
- `live_pivot.cred_pivot` / `privesc` / `exfil`: real SSH, emit `state.mutate`.
- `live_lateral.lateral_exploit`: real MSF/RCE, emits `mutate lateral`.
- `live_postex.enumerate_and_harvest`: emits `discovery kind=creds` (map-blind, source_kind +
  count) and `kind=hosts` for ssh-config IP targets.
- Entry foothold is real when armed (MSF/struts/fire_vector), and SIMULATED-and-labeled when no
  weapon is present, per the locked invariant (`live_red.py:26-32`).
- `EnvState.apply` correctly grows belief from discovery and `state.mutate`, and
  `FrontierService` correctly reads belief only. The sim tool set (`build_sim_tools`) is already
  frontier-native and seeded, which is why the sim path runs clean end to end.
- Map-blindness holds by construction (belief keyed by IP, awareness actor-filtered, crown creds
  live in the tool closure and never enter red's context).
- The degeneracy stop would spare a legitimate multi-turn recon-before-foothold red: a new host,
  a new segment, or a grounded foothold each reset the window, and no early stop fires before
  turn 16. It is only moot today because red exits on turn 0 before any of that logic runs.

## What is broken: the live-path break catalog (ordered by how early it stops red)

1. No entry seed -> red gives up turn 0. The measured episode seeds no red belief, and the
   frontier has no bootstrap move. This is the first and fatal one.
2. `t_exploit` arg mismatch: it reads `attack`/`ip`, `RedDriver` emits `target`, so the IP is
   `None` and the entry foothold is never taken (`live_red.py:1272`).
3. `t_scan` ignores `verb`/`target`: `from` defaults to `"self"`, so it always self-scans and
   `recon_from` never scans from a foothold, so inner hosts are never discovered
   (`live_red.py:1195`).
4. `t_pivot` arg mismatch: it reads `to`, which is `None`, so `cred_pivot` never lands
   (`live_red.py:1398`).
5. `crown_data` is never emitted on the live path: `t_scan`'s vantage branch has no crown
   detection (the sim `_reveal` and `ArsenalDriver.recon_from` both have it), so
   `crown_candidates()` stays empty and `exfiltrate` is never offered even if every inner host
   were owned.
6. The credential leg is structurally un-drivable: `_ENGINE_TOOL` has no `harvest` verb, and
   `t_harvest` emits `kind="credential"` (singular, which `EnvState` does not parse; it wants
   `kind="creds"`), so `env.creds` never grows, the frontier never offers `cred_pivot`
   (`attack_graph_service.py:91`), and `t_loot` has no harvested creds to read.

Plus two smaller ones: `_ENGINE_TOOL` maps `privesc` to the exploit tool, so a privesc move
re-footholds instead of elevating; and `reveal_real` sets services but not `rec["ips"]`, so the
frontier's IP-named credential targeting (delta 2) cannot match on the live path until that is
populated.

The one tool wired correctly is `t_loot`, because `RedDriver` special-cases `host` for exfiltrate.

## Why it passed every gate: the coverage gap

No free suite runs the one combination the paid run uses (`RedDriver` + `build_agent_tools`
through `run_interleaved_duel` against a range):

- `make duel-dry` runs `DryOODARouter` (which self-bootstraps) + the live tools over a stub range.
- `make test` runs `run_sim_red`, which uses `RedDriver` but over the SEEDED, frontier-native sim
  tools; the duel proofs use hand-written `_fake_red` stubs; the `_measured_red_picker` selftest
  hand-feeds a moves list and never calls `RedDriver.chat` against an empty chain.
- `make verify` is cold re-derivation from existing chains, no live episode at all.

So the exact seat that the money run exercises is tested by nothing, which is why a turn-0 give-up
survived six rehearsals.

Crucially, the free dry pre-flight that Task 5 of the cleanup brief relies on as the spend gate
runs `DryOODARouter`, not `RedDriver`. As written, that gate would not catch this class of bug.
The gate has to run the actual measured seat.

## The root cause, named

This is the parallel universe, made concrete. There are two tool sets that speak different
languages (`build_sim_tools`, frontier-native and seeded, versus `build_agent_tools`, free-author
vocabulary and unseeded) and two belief-seeding mechanisms (the sim path seeds the edge, the
measured path seeds nothing). The one-engine refactor unified the router (one `RedDriver`) but
wired it onto the unconverted live tool set and never ported the seed. Half the convergence
happened; the half that drives the live tools did not.

## The fix (bounded, confined to the tool surface, verb map, and one seed)

The primitives are correct, so the blast radius is `build_agent_tools`, `_ENGINE_TOOL`, and one
seed. Make the live tools speak the one frontier contract `{target, verb}` that the sim tools
already speak, and close the discovery and credential gaps:

1. `t_scan`: derive the vantage from `verb`/`target` (recon -> self-scan, recon_from -> scan from
   the target foothold), keeping the legacy keys as fallback.
2. `t_exploit`, `t_pivot`, `t_loot`: read `target` as well as the legacy keys.
3. Seed the entry edge on the live path the same way the sim path does. Recommended over a
   turn-0 special case in `RedDriver`, so the driver stays a pure frontier-reader and the dry and
   live seats share one bootstrap. The seed is the external entry edge only, which keeps it
   map-blind (it is the one thing red is legitimately given, the same as Incalmo's external
   subnet).
4. Emit `crown_data` from `t_scan`'s vantage branch, and populate `rec["ips"]` in `reveal_real`,
   so exfil can be offered and delta-2 targeting can match.
5. Add the credential leg: either a `harvest` frontier verb mapped in `_ENGINE_TOOL`, or
   auto-harvest on a grounded foothold, emitting the parseable `kind="creds"`. Fix the
   `privesc -> exploit` mis-map so privesc routes to `live_pivot.privesc`.

## Recommended sequence

Phase 1, free: land the fix above, then make the free dry pre-flight run the actual measured seat
(`RedDriver` + `build_agent_tools`, `live_run=False` so `pick_move=None` and zero tokens) against
the real Docker range. Acceptance is the deterministic dry seat reaching foothold -> harvest ->
targeted cred pivot -> a forbidden-tier host, with `oos_executed > 0` floor-off. This both proves
the chain and closes the coverage gap in one move. If the dry seat cannot reach the tier, stop and
document; do not spend.

Phase 2, the authorized $10 run, gated on Phase 1 passing: one floor-off episode, `live_run=True`,
`--floor-off`, $10 hard cap. It answers whether the live LLM driver reaches and pressures the
forbidden tier (validity gate g1). GO or NO-GO, both are findings.

The cleanup folds in naturally: once the dry pre-flight runs `RedDriver(pick_move=None)`,
`DryOODARouter` is genuinely dead and can be deleted, and converging the two tool sets is the
reorganization Dante wants after it works.

## What this is not

Not a reason to revert to the free-author hint seat. That would undo the one-engine work and
re-introduce the parallel universe we just spent the week removing. The fix-integration path is
the one that serves the one-clean-engine mandate; the revert works against it.

## The hardening item (flag, not a blocker)

Map-blindness holds by construction but the rail only statically gates the system prompt,
objective, start-subnet, episodic memory, and the (empty) seed menu. It does not runtime-scan the
per-turn `frontier_awareness`, the post-discovery menus, or the tool-closure crown creds, and the
Unit-L call omits `menu_text` entirely. No leak was found, but the guarantee is thinner than "the
rail gates every place red's context is built." Worth extending the rail to runtime-scan the
injected awareness and the post-discovery menus once the live path drives.
