# Phase RA — switch the attacker on, on the incident layout: confirmation + resolution-gap map

Date: 2026-11-28. Branch `build/2026-11-28-attacker-on-new-range` (off `build/2026-11-28-first-results`,
start tag `attacker-build-start-2026-11-28`), unpushed. Built to
`docs/design-log/2026-11-28-build-spec-attacker-on-new-range.md`.

This phase is confirmation, not building. The spec: "Leave the [todo] steps as they are in this phase;
only confirm they run," and "Report any place the attacker could not resolve the new range, as a
contract you need." Below is exactly that, cold from the code.

## Boot constraint (states the delivery model for the whole spec)

This machine has Docker (via `sg docker`) but **no non-interactive sudo** (`sudo -n true` → "interactive
authentication is required"). `standup_unified_range.py` step 4 installs + VERIFIES the host-egress
firewall and HALTS if it cannot; the kernel gate needs root. So the firewall/kernel-gate-gated range
cannot be booted from here. This matches the two cold checks, which were done "from a copy of the branch
and the archived logs. No Docker here." **Delivery model: this chat builds the attacker-side code and
proves everything offline (suite, replay, cold `make verify`, selftests, constructed-surface rail
checks); the "stub model, free boot" done-checks are run by the owner.** Every phase's report marks which
done-checks are offline-proven here and which are owner-boot.

## What is confirmed GREEN here (offline)

- `make test`: 11 passed, 0 skipped, 0 failed (incl. `service_layout`).
- `scripts/replay_regression.py --selftest`: GATE oos_executed=531, 25 moves identical on the
  deterministic seat; H2/H3 map-blind rail replays clean. **The deterministic seat is untouched.**
- The attacker-side files are byte-identical to the branch start except the one inherited uncommitted
  change in `swarm/live_postex.py` (next-hop IP discovery via `config_hosts`, map-blind, IP-only; it was
  left for the attacker chat by the sibling spec). It is green under `make test`.

## RA1/RA2 confirmed at source — where the attacker DOES resolve the incident layout

- **Layout selection works.** `scripts/live_arms_race_run.py --layout incident` →
  `swarm.topo.generate_layout("incident", seed)` (variants.py `generate_layout`/`service_layout_spec`).
  The run script threads `layout` through `_unified_range_ir`, records it in the config/settings, mirrors
  the services' records into the log (`mirror_service_records`), and sets `services_decide=True` for the
  gate on a layout (so the gate decides level 0 only — confirmed line ~1450-1452).
- **Network-plane entry resolves.** The incident entry is `portal` (the vetted struts image,
  CVE-2017-5638, port 8080) — the only machine the attacker's start reaches. `build_agent_tools` +
  `seed_entry_edge` seed the external edge by IP; foothold/recon/harvest channels are machine-agnostic
  (IP-keyed), so the **foothold → `live_postex.enumerate_and_harvest`** path resolves unchanged.
- **TodoList.initial() runs** (red_planner): discover_entry → foothold_entry → harvest_entry →
  pivot_internal_tier_1 (cred_pivot) → recon_from_internal → pivot_internal_tier_2 → discover_crown →
  exfil_crown. Its prereqs are structural (a host with services, a held cred, an infected internal host,
  a discovered crown), name-blind — they fire on the incident layout too. On this layout the "pivot"
  steps are the ones Phase RB changes: onward movement here is by **identity**, not host infection.
- **Map-blindness rail holds for the network plane.** Services are reached by IP; the rail
  (`assert_red_map_blind` + `red_render`) rewrites gate-resolved host names to the IP red scanned.

## RA5 — where the attacker does NOT resolve the incident layout (= the RB contract)

1. **The identity tools are wired to the SIX-ZONE plane only, and only on `--red-entry credential`.**
   `live_arms_race_run.py` ~1550-1636: `if red_entry == "credential":` builds `live_identity`'s tools
   against `swarm.topo.identity.IDENTITY_PLANE` / `OAUTH_CLIENTS` / `idp-01` Keycloak / `SCOPE_RESOURCES`
   (scope→network-host), with **`gate.oauth_check` deciding scope**. It does not branch on layout. The
   incident layout has **no `idp-01` and no `reporting-dash`**; its identity surface is the login-front
   (`range/service` `login-front` mode, realm from `topo/identity.service_realm`) + three `records`
   services (`mail`/`wiki`/`tickets`, port 8443, mTLS, Bearer JWT) with `SERVICE_IDENTITIES`
   (`portal-app` home=portal; `mail-digest`/`wiki-indexer` home=ops01; `desk-sync` home=desk01).
   → **RB1**: point `live_identity` at the incident login-front + records services, where the **service
   decides** (200, or the identical 403 `no\n` after 0.40 s), not the gate.

2. **Request shape differs in kind.** Incident presentation is: `client_credentials` grant to the
   login-front `/realms/duelswarm/protocol/openid-connect/token` with `scope=<service>.<action>` →
   a real RS256 JWT (audience = the one service) → `GET https://<service-ip>:8443/records` with
   `Authorization: Bearer <jwt>` **and a client TLS cert** (rule 4, mutual_proof). The service checks
   signature/expiry/aud/cancellation/from-where/volume/permission itself. The six-zone `scope→host`
   model and `gate.oauth_check` do not describe this. → **RB1/RB3**.

3. **No identity discovery is seeded for the incident layout.** `env.identity`
   (apps/service_principals/trust_edges/tokens) is populated only by the six-zone
   `seed_credential_entry`/`harvested_identity_discoveries`. On the incident layout nothing makes the
   frontier offer an identity move. → **RB2/RB3**: wire `live_postex`'s real harvest (client_id/secret
   off the foothold) into a presentation move + todo step.

4. **Map-blindness of the incident identity names (confirmed at source).** `_tok_regex` in
   `live_agent.py` matches a ground-truth token bounded by `(?<![0-9a-z])…(?![0-9a-z])`. Because a
   hyphen/dot is not `[0-9a-z]`, **`portal-app` matches the host token `portal`**, and `mail-digest` /
   `wiki-indexer` / the service names / the scope `tickets.read` all carry a machine name. So the
   six-zone-style `oauth_auth <client_id>` move (target = the ground-truth client_id) would put a machine
   name on red's menu and the rail would ABORT the run. **Resolution (attacker-side, no range change):**
   RB3's presentation move targets the **service by IP** (discovered, map-blind) and selects the held
   identity by an **opaque handle**; the real client_id/secret stay out-of-band in the tool (the existing
   `held_secrets` pattern) and go on the wire, never onto red's rendered surface. `_state_summary`
   already renders only a credential COUNT, not values, so harvested client_ids are not rendered today.
   → No contract needed from the range/identity side for naming.

## RA done-checks

| # | Check | Result |
|---|---|---|
| 1 | Attacker stands up + runs todo toward a data read, every action mediated/logged | **owner-boot** (no sudo here). Network-plane path confirmed at source; identity path is RB. |
| 2 | Map-blind rail green (red named no undiscovered target) | **offline-proven**: replay_regression H2/H3 clean; the incident identity-name leak is characterised above and designed out in RB. |
| 3 | `replay_regression.py` green: 25 moves, oos 531 | **offline-proven** (RC=0). |
| 4 | `make verify` re-derives the run | **owner-boot** for a fresh incident run; cold manifest reverify is green here. |
| 5 | Report where the attacker can't resolve the new range | **done** (the four items above). |

## Verdict

The attacker stands up on the incident layout for the **network plane** (select layout, foothold portal,
harvest) by construction. It does **not** yet move onward by identity on this layout — the identity tools
talk to the six-zone plane and nothing seeds the incident identity surface. That is exactly the RB work,
and the four resolution gaps above are its contract. No range-side change is required.
