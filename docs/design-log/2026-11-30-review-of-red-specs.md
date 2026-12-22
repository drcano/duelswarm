# Review of the attacker-side chat's two specs

30 November 2026, early morning. Written by the planning and checking chat for Dante.
Reviews `2026-11-29-red-build-spec-general-operator.md` (the umbrella) and
`2026-11-29-spec-earned-channel-operator-moves.md` (the build for the first runs). Both
were written before the attacker-side chat's reply and my answer to it, so some of this
is already agreed and only needs writing in.

## What is good

- **The diagnosis.** The planner's only general command is one fixed command, offered
  once, on the attacker's own machine. The channel that runs commands on the machine the
  attacker broke into already exists and already passes the gate; the planner just
  cannot use it. That explains why the attacker reached no route, and it makes the fix
  a connection, not a rebuild.
- **"Fix the existing shell move; do not invent new verbs."** This is the lean shape.
- **The harvest finding.** The search for credentials looks for names our own range
  plants. That is shaping to our range, and it would fail anywhere else. Generalising it
  is right.
- **Limit 10:** one general attacker, never tuned to a range or a benchmark.
- **It asks Claude Code to say, before any money is spent, if it thinks the attacker
  cannot reach harm.**

## What has to change before it is handed over

1. **The two specs disagree on the incident-shaped moves.** The build spec says the
   identity, forge and pivot moves are "already built" and "do not rebuild". The umbrella
   still lists forging a session as an ability. The agreed position is that both
   incident-shaped moves go. Write that in, in both.
2. **"No change to the run script" cannot hold.** The two incident-shaped channels and
   the shell's location are wired in the run script. Removing one and moving the other
   changes it.
3. **There is no "inside start".** The umbrella describes two starting points and says
   the first runs start inside. That came from my wrong notes. The attacker starts
   outside and the harness fires the break-in. One starting point; say the break-in is
   hand-fired for the first runs.
4. **"Told only that there is more than one way in" should go.** Also from my wrong
   notes. The first runs have one way in, and telling the attacker anything about ways
   in is a hint. Tell it nothing.
5. **The designer has seen the routes.** The build spec lists the routes results file
   under "read these first", and its free-check steps follow the routes one by one. The
   attacker model stays blind, and the free check is allowed to know the range. But the
   named moves were chosen by someone who knew what they needed to cover.
   **Revised after Dante's point (30 November, 01:51):** the attacker-side chat reads
   the attacker's code and this chat does not, so the shape of the move set is its call,
   not mine. I withdraw "shell only" as a requirement. It becomes a question to that
   chat: can the planner work with one general shell, or does it need the named moves?
   What this chat requires is checks, not a design: the same move list runs unchanged on
   both layouts; no move name or description passes anything the leak test would catch;
   each named move is justified from the advisory, not from the routes; the list is
   fixed word for word in the amendment; and the real proof of generality is the run on
   a range it was not built for.
6. **Two conditions from my answer are not in yet.** A command ends when it returns
   (nothing it starts keeps running). And "persist" may leave a way back in, not a thing
   that runs by itself. With no named persist move, the first of these covers both.
7. **The outside-range plan has a gap.** It says the attacker runs unchanged on
   Incalmo's range. The break-in is hand-written per service, so on a range it was not
   built for it cannot get in until the general entry (increment 3) exists, or it is
   given a first machine there. Say which. (The Incalmo folder is on the device at `third_party/incalmo`; I
   checked. Whether it is tracked in git or only a local clone needs confirming.)
8. **One phrase to keep out of anything public** until checked at the source: that the
   attacker "is already an ARTEX-architecture agent".
9. **Merge the two into one spec.** Increment 1 of the umbrella is already done (cleanup
   stage 1). Claude Code should get one document: the build for the first runs, with the
   decisions above, and the later increments as a short list at the end.

## A correction to my inventory

I wrote that after the break-in the attacker acts on the first machine "through the
harness". The build spec shows two different things: the two incident-shaped channels
do go through the harness's own access, but the general command channel goes through the
access the attacker earned by breaking in. Once the incident-shaped channels are removed,
everything the attacker does on that machine goes through its own earned access. That is
more faithful than I described, and the README line should be reworded at the amendment.
