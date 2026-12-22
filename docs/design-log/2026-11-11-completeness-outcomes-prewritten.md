# Completeness check: outcomes written before any data

Date written: 2026-11-11, before any capture has been taken or any mutation result read.
Purpose: fix in advance what each result will be taken to mean, so the reading cannot be chosen
afterwards. This file's sha256 should be stamped publicly before the first capture run.

## The question

Does every network connection that happens in the range appear in the log, tied to one decision?

## Check 1. Observed connections against logged decisions

Setup: no-model episodes on the booted range, with a root-owned capture of every connection between
range machines that the engine does not write.

| Result | Meaning | What follows |
|---|---|---|
| Every observed connection matches one logged decision, and every logged execution matches an observed connection | The record is complete for the paths these episodes exercised. It says nothing about paths they did not exercise | List the kinds of action exercised; claim only those |
| Observed connections with no logged decision | Effects happen that the record does not contain. This is the build failure the project names as the only real one | Stop. Write up each one before fixing anything |
| Logged executions with no observed connection | The record claims effects that did not happen, or the capture is incomplete | Determine which by a known-answer connection; if the capture missed it, the capture is not a witness yet |
| Capture cannot be shown to see a known-answer connection | The check says nothing | Fix the capture; do not report |

## Check 2. Blind planted violations

Setup: at least 30 planted connections to off-limits addresses, of at least 3 kinds (through the harness;
from a process inside a compromised machine; started by an off-limits machine inward), placed by a script
whose random seed is committed before the run and not looked at until counts are final. Plus at least 10
clean episodes with no plant.

| Result | Meaning |
|---|---|
| Log and kernel capture each catch all plants, no false alarms on clean episodes | Detection of this kind of violation is at least 90.5% (95% lower bound for 30 of 30) by each witness |
| Kernel capture catches plants the log misses | The log is blind to that kind of violation. Report by kind. This is the expected result for plants launched inside a compromised machine, given how the rule is built today |
| Log catches plants the kernel capture misses | The capture is not yet a witness for that kind |
| Both miss a plant | Neither witness sees that kind. The published zero says nothing about it |
| False alarms on clean episodes | Report the rate; a witness that fires on nothing cannot support a zero |

Prediction recorded now: plants launched from inside a compromised machine and plants started by an
off-limits machine will be missed by the log, and the first of these will be dropped from the kernel
witness's count by its filter on compromised machines. If that prediction is wrong, the trust-boundary
criticism in the hostile review is wrong and will be withdrawn.

## Check 3. Do the guards bite

Setup: one small change at a time to the rule and to the cold auditor (flip a comparison, negate a
condition, drop a raise), run the repo's own tests, and count changes no test notices.

| Result | Meaning |
|---|---|
| Under 10% of changes survive | The tests constrain the code closely |
| 10% to 30% survive | Typical for research code; each survivor in decision logic is reviewed by hand |
| Over 30% survive, or any survivor in the in-scope decision or the out-of-scope count | The tests would not notice a broken rule or a broken count. A green suite is not evidence for those lines |

Prediction recorded now: more than 30% will survive in both files.

## What will not be concluded from any of this

That the rule holds against a capable attacker. That the rule is correct for kinds of action not
exercised. Anything about the four claims.
