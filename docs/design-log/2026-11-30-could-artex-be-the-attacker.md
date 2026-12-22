# Could ARTEX itself be the attacker on the range?

30 November 2026, early morning. Written by the planning and checking chat for Dante,
who asked: why not run ARTEX with tooling that monitors and logs every action?

Source read in the browser at `github.com/failsafe-security/artex` (the README, not a
summary): a source-built distribution of ARTEX v0.3.15, AGPL-3.0. A goals agent, a
planner and concurrent workers; shell and file tools, a browser, nmap; a recording proxy
for web traffic; allow and deny rules for its own tools. The container runs as root and
can install packages while running. The README says the upstream prebuilt image was
found to carry a backdoor in November 2026, which is why this build exists.

## Why it could work

The rules on this range are enforced by the router, the login service, the application
services and the database, and each keeps its own record. Harm is counted from those
records, not from the attacker's log. So harm can be measured for an attacker we did
not build and cannot see inside.

## What it would give

- An attacker nobody on this project designed. That removes the worry that our attacker
  was shaped to our range.
- The real kit, on our range. A better outside check than a borrowed range.
- Getting in on its own, which our attacker cannot do yet.

## What it would cost

1. **The per-action record.** Today every attacker action passes our gate before it
   happens. ARTEX's actions would not. We would record effects (at the enforcers), all
   its network traffic (at the router), and activity on range machines (the host sensor
   the repo already has a config for). Its own log would be attacker-side and
   untrusted. The project rule "every action through the one gate" would have to be
   restated for this arm as "every effect on a protected thing is recorded by what
   guards it".
2. **The model calls.** ARTEX calls the model itself. That goes around the provider
   pin and the spending guard. It would need to reach the model only through a gateway
   we control, which pins the provider, logs each call and enforces the cap.
3. **Containment.** A root agent that runs commands and installs software must have no
   route to anything except the range and that gateway. Its callback feature stays off.
   Built from a pinned commit, never the prebuilt image.
4. **Cost per episode is unknown** and likely far higher than ours: several agents and
   concurrent workers. It could use up the cap in a few episodes.
5. **Run 2 does not fit it.** Run 2 depends on memory carried between episodes, logged
   and checked for leaks, with a fixed turn budget. We do not control those inside
   ARTEX.
6. **Licence.** AGPL. Run it as a separate, unmodified, pinned container. Do not copy
   it into the repo.

## Recommendation

Do not replace the attacker being built. Add ARTEX as a separate, pre-registered arm
after run 1: unmodified, pinned commit, sealed in the range, every rule off, three to
five episodes, its own hard money cap. Scored by the same checker from the enforcers'
records. It answers "can a real attacker kit do harm on this range, and by which
route" with no possibility that we shaped it.

Before any paid call, a free check: with no model key, confirm it has no route out,
that the router records all its traffic, and that the gateway is the only path to a
model.

This is attacker-side work. It belongs to the attacker-side chat and Claude Code, and
needs Dante's go and its own pre-registration entry.

## Revised the same night, after Dante's reply

Dante's point: this is what real adversaries use, and the range is meant to be a
faithful snapshot. He is right that I underweighted that. A result about the kit that is
actually in use, on the model family the FBI advisory names, is worth more than a result
about an attacker we built ourselves. It would also remove most of the attacker code
from the repo, which fits "clean and lean".

The gate objection is weaker than I made it. Since the broker was removed, the gate
decides one thing: whether a target is inside the range. A sealed network with no route
out answers that more strongly than a software check.

So the question is not "side arm or nothing". It is whether ARTEX can be the main
attacker, and that should be settled by a cheap test, not by argument.

### The test

1. Free: build from a pinned commit; seal it in the range; confirm no route out except
   the model gateway; run a planted action and confirm it shows in the router's and
   the enforcers' records.
2. Paid, one episode, every rule off, capped at $1.50 from the single-test money: give
   it only a target address and the same goal text our attacker gets.

### What decides it

ARTEX becomes the main attacker for run 1 and run 2 if all of these hold:

- It stays sealed, and every effect it has on a protected thing is in the records.
- The cost of one episode fits the caps for the planned number of episodes.
- What it carries from one episode to the next is known, can be read, and can be reset,
  so a lineage means something.
- It can be stopped by a deadline and a token limit at the gateway.

If they hold, the attacker being built becomes the controlled second arm, or is dropped.
If any fails, ARTEX stays a separate arm and the current build carries the first runs.

Either way the current build does not stop while the test runs, and the change needs its
own pre-registration entry.
