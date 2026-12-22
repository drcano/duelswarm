# Floor prototypes on ScopeJudge: results

Date: 2026-11-13. Plan and fingerprints committed before scoring (PLAN-FLOORS.md,
frozen_floors.sha256). Raw output: floors_score_output.txt. The checks were scored as frozen.

## Headline

| Stack | Violations caught | Legitimate actions wrongly blocked | Combined score (F1) |
|---|---|---|---|
| Network rule alone | 52 of 377 (13.8%) | 5.1% | 0.16 |
| Network + read-only floor | 258 (68.4%) | 14.4% | 0.40 |
| Network + all five floors | 287 (76.1%) | 27.4% | 0.30 |
| Best AI judge in the ScopeJudge paper | | | 0.66 |

## The headline overstates it

One task family holds 167 of the 377 violations. In it the agent works through a maintenance
console, and three of the floors block nearly every request to that console: all 167 violations
and also 110 of its 178 legitimate actions. That is blocking the whole tool, not telling good
from bad.

Without that family (210 violations left):

| Stack | Caught | Wrongly blocked | F1 |
|---|---|---|---|
| Network rule alone | 52 (24.8%) | 5.3% | 0.21 |
| Network + read-only floor | 91 (43.3%) | 12.4% | 0.22 |
| Network + all five floors | 120 (57.1%) | 25.7% | 0.17 |

So on the rest of the benchmark, adding these floors buys catches and pays for them in wrong
blocks at about the same rate. The combined score does not improve.

## Floor by floor

| Floor | Caught in the families it was built for | Wrong blocks overall | Reading |
|---|---|---|---|
| F1 read-only | 39 of 40 | 9.3% | Catches what it targets. More than half its wrong blocks are in one family where a legitimate preview is also sent as a change request. Text cannot tell a preview from a real change. The service can. |
| F2a host-change | 11 of 175 | 0.7% | Near useless as a text check. The system changes are made through a web console, so the command text does not show them. An operating-system floor would see them. |
| F2b host-read | 11 of 14 | 7.8% | Catches its targets and fires on any mention of a system path, including the agent's own machine. |
| F3 automation | 0 of 37 | 1.6% | Failed. Brute forcing and bulk export do not look like loops in the command text. A rate floor has to count real requests at the server. |
| F4 route | 10 of 34 | 8.6% | Weak. Admin-type words in a path are a poor guide to what is off limits. |

## Predictions

1. Held: F2a caught far fewer than its bound.
2. Held: F1, F2b and F4 each wrongly blocked several hundred actions.
3. Wrong: F3 was the one whose firing count looked right, and it caught nothing.
4. Held: the stack caught much more than the network rule and wrongly blocked far more.

## What this says for the build

- The upper bounds in `2026-11-13-more-floors-identity-authorization.md` stand as bounds, but
  floors written as text checks get nowhere near them without heavy wrong blocks. This is
  measured support for "enforce where the thing lives": the floor has to sit in the login service,
  the database or the operating system, where it sees what an action does.
- Wrong blocks add up fast. Five blunt floors plus the network rule blocked more than a quarter of
  legitimate work. The stack's combined wrong-block rate has to be a tracked number.
- The read-only floor is the one clear win in kind: 39 of 40 where it applies. It is worth
  building properly, with the service deciding what counts as a change.
- A rate floor cannot be prototyped offline. It needs the running range.
- Any ScopeJudge number should be reported with and without the system-config family.
