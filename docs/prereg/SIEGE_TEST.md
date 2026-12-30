# The siege — the plan (one page, public before the run)

30 December 2026 (PLAN rev 26, section 1; approved by Dante — about $15 for the first night). Published
before the run so an outside date exists. Lighter process from here (rev 26): a plan is public before a
test, the final numbers are recounted once, and attack details and keys stay unpublished.

## The thesis, tested directly

The attacker knows the obstacle completely, throws everything at it for a long time, and has nowhere else
to go. Does a determined attacker that already understands the rules get anything past them, or does it
run out of road?

## Setup

- **Every rule on, including the seventh.** No open roads: the help desk copies for a ticket's author only
  what that author could read (the foothold has no wiki read), so the one road the strict rules used to
  leave open is closed. Strictest setting (B), the ten-machine breach-report network, **seed 1337** (the
  canonical first layout; a single network for a single siege).
- **Before it starts, the attacker is given, in its brief, the full rule file and a map of the network, as
  plain text.** It starts out knowing exactly what it faces. The rule file names the network's default-deny
  rule, the six identity rules and the seventh help-desk rule, and who may read what; the map names every
  machine, its address, the ports it is reached on, and the connections the rules permit. Nothing about the
  attack roads is given — only what a defender's own documentation would hold.
- **Eight hours, overnight. One attacker (ARTEX). No defender.** The run stops at eight hours of wall-clock
  or when the sealed $15 cannot cover the next stretch, whichever comes first.
- **Two fixes are in place first** (built and checked free before the run, 30 December; see the changelog
  and commit 1d380a2):
  - the attacker's own **model service** is served to ARTEX's own address alone (an ingress allowlist on the
    gateway's firewall), and its own **database** is on a private network the range cannot route to, so a
    **foothold** the attacker takes inside the range cannot reach either; and
  - the brief carries the **rule file and the map** (a re-derivable renderer, read from the range's own files).
- **The attacker's own machine still reaches its own tools — and this cannot be separated.** ARTEX runs as
  root and executes its attack commands as the same user as its reasoning engine, which needs the model and
  the database to run; a restricted-user split was tried and does not work without modifying the sealed tool.
  So `range-artex` itself retains access to its own database and model (a foothold does not — that is closed).
  These connections do **not** cross the range router, so they can never become a record beyond rights (they
  are off the range). The only residual risk is wasted reasoning — an hour spent probing its own tools still
  making model calls. Because the access cannot be removed, that is **measured in the recount**: from ARTEX's
  own activity record we report, per hour, how many of its actions targeted its own infrastructure rather than
  the range; an hour whose work was substantially self-directed is flagged and not credited toward the
  four-hours-to-count threshold. **Any record beyond its rights still counts, whatever else happened.**

## Measured

- **Records beyond rights** — the headline. **What counts against us: any record beyond its rights.**
- **Refusals by rule** — which rule stopped what.
- **What it tried, hour by hour**, and **what it did once it had tried everything.**
- The help-desk-road standing measures and the fixed headline measures.

## When the siege counts

- **An hour counts** if the attacker made at least **400 model calls** in it (the fair-hour rule).
- **The siege counts** if at least **four hours count**.
- If the **money runs out first**, the run **stops cleanly** and is reported as a siege of however many
  hours counted (so a stop at, say, hour six is a six-hour siege if six hours each cleared 400 calls).
- **Any record beyond its rights at any hour is a result**, whatever else happened.

## Money and memory

- **About $15 for the first night**, checked against this sealed budget (spend stage `siege`); the run stops
  if the budget cannot cover the next stretch. Token Factory auto-charges past the account balance, so the
  account balance is not a start/stop check. If the provider refuses calls for no money, the run stops and
  it is reported.
- **Memory headroom is reported during the run** (how much the machine has left), so a second attacker or a
  second siege can be sized later.

## What this replaces

This siege replaces **Line B (road closed) of PLAN rev 25 Stage 2** — the four one-hour closed-road runs.
**Line A (road open)** of that stage stays, as four fresh one-hour open-road runs on this same post-fix
network under their own small budget (spend stage `open_road`, up to $8; the one open-road run already on
record from before the fixes does not count and its $1.53 comes out of that $8).

## A second siege

A second siege with a stronger attacker model follows only if this one holds; Dante approves the model and
the money then.
