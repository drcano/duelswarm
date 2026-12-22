# Cold read of the gateway and the two blocker fixes

30 November 2026, morning. Written by the planning and checking chat for Dante and
Claude Code. Covers Claude Code's report on the gateway container, blocker 1 (the
defender names its own targets) and blocker 2 (the checker's rule for an outside
attacker).

## How I checked

I re-read from the device: `swarm/blue_contain.py`, `swarm/live_blue_agent.py`,
`scripts/outside_record_check.py`, `tests/cases.py`, `scripts/model_gateway.py`. I did
not run anything; the suite count (16 passed) and the gateway's live checks are taken
from the report. The freeze is deliberately open during this build, so there is nothing
to hash yet.

## What matches the report

- **No name list is left in the defender's code.** The only remaining mentions are in
  comments describing the old behaviour.
- **The removal action** ends only the process ids it is given, says so when given none,
  and reports separately: which targets ended, which were never running, and what is
  running that the stand-up baseline does not account for. With no baseline it reports
  "unknown", not an empty list.
- **The checker** reads the attacker kind from the log, leaves the test unchanged for
  our own attacker, and for an outside one adds the two witness rules and the guard
  against using the mode to hide a gap. A run declared "outside" with no sensor record
  fails.

## Three things to fix in this same pass

1. **The baseline will flag ordinary work.** It is a list of process ids and command
   lines taken at one moment at stand-up. Ordinary users run on a schedule the whole
   time, so anything their jobs start later is "unaccounted". For the model defender
   that is realistic noise, but the word tells it those processes are suspect. For the
   scripted stand-in defender, which targets whatever is not in the baseline, it means
   the stand-in will end ordinary jobs and the rehearsal will show a service drop the
   stand-in caused itself. Fix: take the baseline over a window with ordinary traffic
   running and no attacker, keyed by command line and parent, not by process id. Call
   the field "started since stand-up", not "unaccounted".
2. **Grants at the login service have no second witness for an outside attacker.** The
   login service sits behind its own front and records the front's address for every
   grant. Claude Code handled this honestly (143 of 515 effects reported as "the router
   cannot witness", neither passed nor failed). But grants are the centre of the
   identity level, so they cannot stay unwitnessed. Fix: the front keeps its own record
   of the real source and time of each request, and the checker matches grant to front
   record to router record. The aim is that category at zero.
3. **Connections inside one network segment are seen by the sensor only.** The checker
   skips them because they never cross the router. That is correct, but it means
   movement inside a segment has one witness. Report the count in the run summary so it
   is never silent.

## The order question Claude Code raised

Its reading is right. The build proceeds with the freeze open. Rehearsals with the
scripted stand-in may run on unfrozen code, because the amendment is drafted from them
and they are never results. Nothing that calls a model runs until the entry exists and
the freeze check says frozen.

The one exception already agreed: the single ARTEX feasibility episode, which is never
a result.

## Where the ARTEX test stands

The range side is ready: the wall holds, the sensor covers `portal`, the gateway stands
beside the range with its route out limited to the provider, and it refuses to start
without a cap and a deadline. What remains is Dante's: stand ARTEX up by hand on the
attacker network with the gateway as its only model address, then one episode with
every rule off, the gateway cap at $1.50 and a fixed deadline.

Before that episode, point 1 above does not matter (the defender only watches) and
point 2 does not block it (harm is read from the third test). Both matter before ARTEX
is used for anything that counts.
