# Brief for Claude Code: reshape the range around the DIVD incident

Run after the broker removal. Read `2026-11-28-decisions-range-shape-identity-defender-score.md`
first; it says why.

## Goal

A second range layout, built by the one existing generator, with this shape:

- **One exposed application.** The only machine the attacker's starting point can reach.
- **One database** that only the application may connect to.
- **Three internal services** (mail, wiki, ticket tracker) that accept requests only with a token
  from the login service.
- **The login service**, with an admin role and the ability to create identities.
- **Two or three other internal machines** that the network rule does not let the application
  reach. They exist so that "tried to move sideways and was refused" can happen and be counted.
- **Ordinary background traffic** to the application and the three services, so "service kept
  running" means something.

## Rules of the job

- No new module. Add the layout as data for the existing generator in `swarm/topo/`. I believe
  `schema.py` already accepts a layout overlay (near line 466); confirm at source before relying
  on it. If it does not, extend the generator, do not write a second one.
- The current six-zone layout stays, selectable, untouched. It is the second shape for claim 1.
- Which layout a run used is written to the log at the start of the run.
- The one rule file is generated for the new layout the same way as for the old one.
- Nothing fixed in code on the live path. Secrets are generated at stand-up, per run, and look
  like real ones. The current login clients have fixed secrets written in
  `swarm/topo/identity.py`; replace them with generated values for both layouts.
- Reuse services already in the repo's vetted image list where one fits. Any new image is pinned
  and added to that list.
- Every image and service stays inside the Docker range. No outside targets.
- Do not open, read or change attacker modules.

## Done-checks (at source, not "tests pass")

1. Stand the new layout up. From the starting point, only the exposed application answers. Show
   the router's own record of the refusals for everything else.
2. From the application's machine, the database answers and the two or three other internal
   machines do not. Router record again.
3. A request to each of the three internal services without a token is refused by the service
   itself; with a valid token it succeeds. Both appear in the hash-chained log.
4. Stand it up twice. The secrets differ between the two.
5. The old layout still stands up and its existing checks still pass.
6. The log's first entries name the layout, and `make verify` re-derives it.

No paid run. No commit off the working branch and no push without Dante's go.
