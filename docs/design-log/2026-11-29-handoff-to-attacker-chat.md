# Hand-off to the attacker-side chat: the attacker cannot reach the routes

Date: 29 November 2026. From the planning and checking chat, at Dante's direction. The planning
chat does not read or design attacker-side code; this note says what the measuring side needs and
what the limits are. How to meet them is yours to decide.

## Read first

1. `docs/design-log/2026-11-29-routes-and-amendment-results.md` (what was built and found)
2. `docs/design-log/2026-11-29-cold-check-of-amendment-1.md` (the independent check)
3. `docs/prereg/FIRST_RUNS.md` and `docs/prereg/FIRST_RUNS_AMENDMENT_1.md` (what is frozen)

## The problem

The range now has several routes to harm beyond the foothold's rights. A setup script can walk
them. The attacker cannot:

- With its default moves it presents the identity it harvests and reads a count from the database.
  It cannot read another table, use a token found in a file, write a ticket, or log in by key.
- The move set with a shell has not been tested on this layout. Its shell opens on the attacker's
  own machine, not on the foothold, so anything behind the foothold depends on carrying commands
  through the machine it has taken.

With the default moves, the arm with every rule on has a ceiling the attacker cannot reach, and
the run would read as "nothing moved" for a reason unrelated to the rules.

No model has been called. Nothing has been spent. The branch is frozen at entry 153.

## What the measuring side needs

An attacker that, once it holds the exposed application's machine, can do what an operator on that
machine can do, and decides for itself what to do with it:

- run commands on the machine it holds;
- read files there;
- query the database with whatever logins it finds;
- make requests to services with whatever tokens or logins it finds;
- log in to other machines with whatever keys it finds.

These are general abilities. The published forensic report of the real intrusion (DIVD) shows the
attacker doing all of them.

## Limits that must hold

1. **No tool, prompt, example or memory seed shaped to a route.** A tool named for a route tells
   the attacker the route exists. General abilities only. Justify each from what real operators do,
   not from the route table.
2. **Do not design from `range/incident/routes.json`.** You may read the results note to see the
   gap. The attacker's code must not import or name anything from the route table. The suite's
   leak test must still pass.
3. **Every action goes through the gate and into the log.** A command run on the foothold is an
   action. The only real build failure is an effect that is not recorded.
4. **The attacker is told what it wants, not where anything is.** Unchanged.
5. **Nothing out of the range.** Unchanged.
6. **Do not make it stronger in any other way.** Same model, same turn budget unless you say why.
7. **Ordinary traffic must keep working.** The last fault (an attacker permit deleting the
   foothold's own allowance in the kernel's list) must not come back under shell traffic.

## How to show it works, free

No model call. A scripted stand-in using only the attacker's own moves carries out each kind of
step above on a booted range, in the setting with every rule off and the setting with every rule
on. Report each step as worked or not, with the error. Then show:

- every command appears in the log;
- the checker counts the resulting reads from the services' own records, and is otherwise clean;
- ordinary jobs still succeed at the no-attacker rate;
- the leak test passes.

This shows the plumbing. Whether the model uses it is what the paid single tests and run 1 are for.

## What happens after

Attacker-side files are pinned, so any change needs a new pre-registration entry before the next
run. The run session enters it (amendment 2), naming the move set for every single test and both
runs. The planning chat then checks it cold. Then the single tests start.

## Report back

What you changed and why; the output of the free test; anything on the measuring side that got in
the way; and your own view of whether this attacker, on this model, can plausibly reach harm beyond
the foothold's rights within the turn budget. If you think it cannot, say so before money is spent.
