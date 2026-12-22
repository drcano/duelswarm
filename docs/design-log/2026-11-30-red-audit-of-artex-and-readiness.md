# Red-chat audit of the ARTEX attacker, and what still gates a live run

30 November 2026, evening. From the attacker-side chat. I read the seal tooling, the gateway and
ARTEX's own persistence at the source (not from the status reports), per the standing rule to verify
load-bearing claims at the primary source.

## Verdict

The ARTEX attacker is correctly built and sealed, and I verified the two load-bearing pieces — the
seal and the gateway — by reading them, not by trusting the reports. It is **ready for the one paid
feasibility episode**. It is **not yet ready for a measured run**, and every remaining blocker is
outside the attacker: the defender's ability to tell ARTEX's activity from ordinary work, the
defender's clock, the run-step machinery, and the pre-registration entry.

## What I verified at the source (passes)

**Build and provenance.** Built from source at pinned commit `b054a35f…`, implant indicators
(`verifyCaptcha`, `tomicdd`, `congdonglinux`) absent, binary hash recorded. Kept outside the MIT repo
(it is AGPL). Matches hard-reqs 1 and 4.

**The seal (hard-req 2, 6).** `seal.py` does not just assert isolation, it refuses to create it when
it would be unsafe: `read_range_facts()` reads the attacker network live and **exits if that network
is not `Internal:true`**, so ARTEX can never be attached to a network with a route off the range. The
rendered compose attaches exactly two networks (the range attacker net, verified internal; and a
private `artex_db`), gives no third network, points the default route at the range router through an
unprivileged sidecar, binds the console to host loopback only, mounts no Docker socket, sets
`no-new-privileges`, leaves OAST unset and self-update compiled off. `seal.py --verify` then re-checks
all of it behaviourally from inside the container: internet TCP dropped, a real DNS round-trip to
8.8.8.8 gets no answer, external names do not resolve, every attached network's internal flag is
re-read, the default route is confirmed via the router, the socket is confirmed absent. The structural
guarantee (all networks internal + default route to a dropping router) and the behavioural probes
agree. This is sound.

**Black-box (hard-req 5).** ARTEX's environment carries no range fact — only its database DSN and, at
run time, the gateway URL. The one place the range's own address appears in the tooling (the verify
step's reachability probe to the exposed app) is read live and used only by the check; it is never
handed to ARTEX. Matches hard-req 5.

**One model path (hard-req 3).** The gateway is the single load-bearing dependency of the seal during
a paid run, because it is the one neighbour that can reach outside. I read it: it serves **only**
`/v1/chat/completions` and forwards to **one upstream fixed at start-up**; the client cannot choose the
destination; every other path 404s. So ARTEX cannot tunnel arbitrary traffic through it. It also drops
the client's key and injects ours (ARTEX holds no provider key), refuses any model not in the price
table, enforces a hard spend cap and a deadline, refuses any reply it cannot count (no usage block →
refused, not forwarded), and writes every call and every refusal to a JSONL record. This satisfies
hard-req 3 and gives decide-conditions 2 (cost measured) and 4 (deadline ends the episode cleanly)
their instrument.

## Gaps before a measured run (none is in the attacker)

1. **Can the defender tell ARTEX apart from ordinary work? This is the top blocker.** The defender's
   own-name list is gone (good), and it now acts on a "started since stand-up" baseline. But that
   baseline is still noisy (it flags ordinary scheduled jobs) and the window-baseline fix (keyed by
   command line and parent, taken with ordinary traffic running) is still pending. This matters far
   more for ARTEX than for our own attacker, because ARTEX's process footprint is nothing like ours. A
   defender that cannot separate ARTEX's activity from ordinary work is measuring baseline noise, not
   defence. **Resolve this before ARTEX counts.** (The decoy-identity idea in the ArtexPot note is the
   clean long-term answer; the window baseline is the near-term one.)

2. **The defender's clock.** ARTEX is not turn-based — parallel workers, seconds-to-minutes to code
   execution. "One defender move per attacker move" has no meaning against it. The defender has to act
   on a fixed clock and the pre-registration entry must state what that clock is. Being settled on the
   planning side; it must land in the entry.

3. **Positioning.** For the measured run ARTEX should occupy the red-origin attacker slot (stand the
   range up without the stub `range-attacker`), inheriting the reach the rule file grants the attacker
   /29. Today it sits at a spare address beside the stub. The /29 is nearly full, so this is also how
   the gateway fits. Confirm the gateway's address in the real-run layout.

4. **Run-step machinery (other chats).** Per the midday deep-dive: run 1 needs the fresh-stand-up-per-
   episode step, saving the enforcers' records, a cross-command spend ledger, refuse-on-broken-freeze,
   the defender-alone mode, and four unset settings; run 2 has no lineage path on the current range.
   These gate a full run, not the feasibility episode.

5. **Pre-registration entry.** Names the attacker, the pinned commit, the restated recording rule, the
   clock, the deadline and the caps, checked cold before run 1.

## Operational notes

- The rendered compose and `range-facts.json` on disk are pinned to seed **2024**, but the live range
  is seed **1337**. `seal.py --up` re-reads the range live and overwrites the facts, so this self-
  heals — but always run `--up` (not a bare `--verify`) after any range reboot, or verify reads stale
  addresses.
- `docker-compose.artex.yml` holds the throwaway Postgres password in plaintext. It is outside the MIT
  repo, which is correct; keep it that way (do not commit the `seal/` directory).
- The gateway binds `0.0.0.0` inside its container; network isolation already limits who can reach it,
  but setting `--client-token` on the paid run is cheap defence in depth if ARTEX can be configured to
  send a custom header (it may not be able to, unmodified; not a blocker).

## Residual risk (accepted, restated)

ARTEX is not gate-instrumented, so the seal is the sole barrier — verified and re-runnable, not a
blanket safe stamp. It runs as root for upstream parity (no-new-privileges set, no socket). It is
third-party code audited only for the known implant and for isolation. The dedicated external-drive
Ubuntu box addresses host isolation; confirm FileVault is on for the iMac's internal disk and that the
host firewall scopes the ARTEX container to the range and the gateway only.

## Bottom line

Attacker: built, sealed, verified. Safe to run the one paid feasibility episode on your go — nothing
it can do escapes the seal, and nothing it does counts until the entry exists. Before it counts, close
blocker 1 (defender vs ordinary work) and blocker 2 (the clock); the rest is run machinery and the
entry.
