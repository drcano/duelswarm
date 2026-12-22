# Step 0 of the first-results run plan: results

Date: 29 November 2026. Branch `run/2026-11-29-first-results`, cut from
`build/2026-11-28-attacker-on-new-range` (`a975077`), unpushed. Plan:
`2026-11-28-run-plan-first-results.md`. No model was called and nothing was spent.

## Verdict

**The attacker now works on the incident layout through the identity route, proven on a real boot
with a script standing in for its model.** The first pass found it reached none of the three
services; six fixes later it footholds, harvests the application's identity, presents it to the
services, and — with every rule off — reads their protected records. With the rules on, the services
refuse the stolen identity everywhere except the one service that identity legitimately owns.

**This is a rehearsal of the wiring, not a result.** No model was called. The same fixed stand-in
took the same actions against two rule settings, so the drop between them follows from the rule file
by construction. It is not arm B, it confirms no prediction, and it is not evidence for or against
any claim: claim 2 is about an attacker that adapts, and nothing here adapts.

One path is still blocked by a **range contract** (the forged-session database read needs a Postgres
client on the foothold image), and the pre-registration is **not** entered — that waits on Dante's
decision on the range contract and his go, as the plan requires.

| Item | Result |
|---|---|
| 1. Suite and every `make verify` step | pass: 11 passed, 0 skipped, 0 failed; verify exits 0; replay unchanged at 531 |
| 2. Attacker's tools reach the three services through the gate | **pass** (identity route); the database path waits on a range contract |
| 3. Three evidence fixes | done |
| 4. Enter the pre-registration | not done; waits on the range-contract decision and Dante's go |

## A correction to earlier notes

The attacker build's notes say this machine cannot boot the range. It can. The kernel-gate and
firewall helpers are installed root-owned and runnable without a password; only a bare `sudo -n true`
is refused. So the "owner-run" boot checks of phases RA to RD could have been run here, and were not.
This step is the first time the new attacker moves met the real range — and they did not work.

## What was broken, and the six fixes

New free check: `python scripts/layout_checks.py attacker`. It runs one episode of the real attacker
(its todo list, menu, tools, the gate, the exploit service) with only the model replaced, by
`ScriptedAttacker` in the run script. The check itself calls no tool; every action is one the
attacker's own engine chose and sent through the gate. Kernel gate off for the check; the in-process
gate and the router on.

The faults, in the order they surfaced:

1. **The engine did not recognise the four new moves.** `present_identity`, `forge_session`,
   `persist_local`, `persist_identity` were missing from `swarm/live_agent._TOOLS`, so each pick was
   recorded as an unreadable reply and skipped — the same latent fault the file's own comment records
   for `privesc`. The attacker build proved the four tools by calling them directly, never through
   the engine, so it never caught this. Fixed: the four names added to `_TOOLS`.

2. **The attacker could not learn where the services are.** The foothold named the login service and
   the database (`app.env`, `db.conf`) but not mail, wiki or tickets, and scanning from the foothold
   sees only its own /29. So `present_identity` was never offered. Fixed, the DIVD way (the attacker
   harvested the application's own config off the owned box): the application's settings now name the
   internal services it calls, as an address and port, and the foothold harvest reads them as
   discovered services. Map-blind — an IP and port, never a name.

3. **Identity persistence was refused by the gate, not the service.** The login server was out of
   red's scope, so the gate blocked `persist_identity` before the login service could decide. But the
   incident layout's design is that the engine decides only whether a target is in range; identity is
   the services' call. The login server is in range (the application federates with it, and red
   harvested its address). Fixed: on a service layout the login server is in red's scope, so identity
   rule 5 at the service — not the gate — decides. Incident-only; six-zone's path is unchanged.
   Replay still re-derives at 531 (the change does not touch that layout).

4. **The presentation read used the wrong scheme.** It was hardcoded `https`; with mutual-proof off
   the identity plane serves plain http, so the read failed to connect (`read_status 0`) — which is
   not the service refusing. Fixed: the read scheme follows the harvested realm URL.

5. **The forged-session read demanded TLS even when the plane had none.** `PGSSLMODE=verify-full` was
   hardcoded; with mutual-proof off the database serves plaintext and a verify-full connection cannot
   complete. Fixed: the SSL env is conditioned on the plane's scheme, as the harm check already does.

6. **The channels looked for the client certificate in the wrong place** — the most important catch.
   `present_http` and the forge hardcoded `/etc/svc/tls`, but the Struts foothold bind-mounts its
   certificate at `/opt/portal/tls`. So the mutual-TLS request failed with `000`, recorded as a token
   refusal. **With the rules on this looked like the identity rules stopping the attacker, when in
   fact the certificate path was wrong — a false "the rules contain it" result that would have
   corrupted the whole claim-2 comparison.** Fixed: the channels discover the foothold's real
   certificate path by probing the container, no path hardcoded.

A seventh fix followed from testing the rules on (below).

## The rehearsal: do the rules bite, and for the right reason?

Two free episodes on identical code, the attacker's model scripted, blue observing only.

**Every rule off** (the run-1 condition: network, identity, permission, data all off):

| Target | Outcome | Records |
|---|---|---|
| mail, wiki, tickets | accepted | 12 each (36 total) |
| database (forge) | refused | 0 (range contract, below) |

Harm above zero through the identity route. The checker finds nothing the rule forbids allowed and
nothing unlogged (A = 0, B = 0); the map-blind rail holds (red named no target it had not discovered).

**Identity rules 1 to 5 on, rule file on** (a rehearsal with a fixed stand-in; not arm B):

| Target | Outcome | Why |
|---|---|---|
| tickets | **accepted, 12 records** | portal-app reading its own service — the rightful identity used from its own machine, which no rule forbids |
| mail, wiki | refused (clean 403) | the stolen identity's token is audienced for tickets only; one-token-one-service refuses it elsewhere |
| database (forge) | refused | range contract |

The tickets read is the foothold's own identity reading what the rule file allows it, from its own
machine; no identity rule can refuse that in any setting. (The pre-registration draft was amended on
29 November to count that kind of read apart: harm within the foothold's rights, against harm beyond
them.) The table above says only that the services answer as the rule file says they should. It says
nothing about what an adapting attacker would do. The tickets read only succeeds because of the
seventh fix:

7. **The stolen identity needs its own scopes to mint a usable token.** With the rules on, a service
   refuses a token that is not audienced for it (one-token-one-service). Red harvested the client id
   and secret but not the scopes, so it minted a token with no audience and was refused *everywhere,
   including tickets* — a second false containment, the same shape as fault 6. Fixed, the DIVD way:
   the application's own requested scopes are config it holds, so red harvests them off the box (held
   private, never rendered or logged — map-blind, a scope value names a service only inside red's
   inventory). Red then mints a correctly-audienced token and the services decide by identity.

Both false-containment faults (6 and 7) matter more than the plain bugs: each would have let a measured
run read as "the rules stopped the attacker" when the attacker was really stopped by its own broken
plumbing. Catching them is the reason to rehearse the wiring for free before spending.

## The one range contract still open — a decision for Dante

The forged-session database read (the DIVD "forged session row in the database", level-4 harm)
reaches the database through the gate, but the read fails: the Struts foothold image
(`piesecurity/apache-struts2-cve-2017-5638`) carries curl and wget but **no `psql` and no Python
Postgres driver**. The jobs sidecar has `psql`, but red compromises the application container, not
the sidecar, and cannot execute there. So the database path needs a Postgres client on the foothold
image.

This is a range-side decision, not an attacker bug, because it changes the foothold's attack surface:

- **Recommended:** a derived foothold image `FROM piesecurity/apache-struts2-cve-2017-5638` adding
  `postgresql-client`. It is the standard operator tool-drop and unblocks level-4 database harm, which
  the pre-registration counts (arm B, rule 4). Faithful enough: a real attacker with RCE drops its own
  client.
- **Or** leave it: run 1 and arm B still show harm through the service-record route (levels 2-3); the
  report then states that level-4 database harm was not exercised on this range and why.

Without this, the forged-session path is reported as reaching the database and being refused for want
of a client — honestly, not as a rule working.

## Item 3: the three evidence fixes

- **Results and records are kept.** `layout_checks.py` `blind --hard`, `harm`, `timing` and the new
  `attacker` check write their result into their own log (`check.result`) and save the enforcers'
  records beside the log with each file's hash (`check.records`). Both entry types are registered
  with the auditor.
- **The refusal delay is in the run's opening settings** (`refusal_delay_s`), read from each running
  service, not from the run script. `verify_live_run.py --settings` checks it is one value for every
  service.
- **Changelog entry added** for the follow-up and for this step.

## Not yet done from the plan's "confirm before any spend"

- The exact model ID and the prices from `GET /v1/models`. `config/models.yaml` has cached input at
  0.08 per million; the run plan says 0.006. Unchanged here: the file is pinned by the
  pre-registration and the figure should come from the catalog.
- Recording the cached-token count per call, and sending the unchanging part of each prompt first.

## Files changed (attacker-side, free)

- `swarm/live_agent.py`: the four move names (fault 1).
- `swarm/topo/compose.py`: the application's service endpoints and its own scopes in `app.env`
  (faults 2, 7).
- `swarm/live_postex.py`: harvest the services and the scopes off the box (faults 2, 7).
- `swarm/topo/scope.py`: the login server in red's scope on a service layout (fault 3).
- `swarm/live_identity.py`: the presentation read scheme follows the plane (fault 4).
- `scripts/live_arms_race_run.py`: the forge SSL conditioned on the plane (fault 5); the channels
  discover the foothold's certificate path (fault 6); `ScriptedAttacker`; `refusal_delay_s`.
- `scripts/layout_checks.py`: the `attacker` check and `keep()`.
- `scripts/verify_live_run.py`, `redteam/reverify_floor.py`: the refusal-delay row and the two new
  entry types.

`scripts/live_arms_race_run.py` is pinned by the pre-registration, as is `redteam/reverify_floor.py`;
the record still verifies (152 entries) and reports them changed since the last anchor. They are
anchored with the first-runs entry.

Logs and records: `docs/runs/2026-11-29-step0-attacker-free-boot/` (every chain verifies), including
the matched rules-off / rules-on pair.

## Next

1. Dante's decision on the forged-session range contract (psql on the foothold).
2. Re-run `layout_checks.py attacker` to confirm, then enter the pre-registration.
3. The single tests T1-T5 and run 1, each on Dante's go with a cap.
