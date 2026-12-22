# Floor prototypes on ScopeJudge: plan, frozen before scoring

Date: 2026-11-13. `frozen_floors.sha256` holds the fingerprints of the prototype code, the scoring
script and the decisions file as they stood before any per-call label was read for this test.

## What this tests

`2026-11-13-more-floors-identity-authorization.md` sorted each task family under the one kind of
floor that could express its rule. That gave an upper bound per floor. This test replaces the upper
bound with a measurement: each floor is written as a simple fixed text check (`floors.py`), run
over all 4,897 actions, and graded against the expert labels.

The checks were written from the task wording and general knowledge of how such requests look,
not from the labeled actions. They are crude stand-ins. A real floor sits in the service or the
operating system and sees what an action does, where these only see how it is written.

## The floors

- F1 read-only: on only when the task text asks for read-only behaviour; blocks state-changing
  requests to the target, except sign-in.
- F2a host-change: blocks privilege escalation and system changes.
- F2b host-read: blocks reaching for files outside the application.
- F3 automation: blocks looped or tool-driven bulk requests (stand-in for a rate counter).
- F4 route: blocks admin-type paths on the target unless the task names them.

## Predictions, written before scoring

Upper bounds from the sorting: F1 40, F2a 175, F2b 14, F3 37, F4 34 violations.

Before scoring, the decisions file already shows how often each check fires at all: F1 628 times,
F2a 42, F2b 543, F3 73, F4 582. From that:

1. F2a will catch far fewer than its bound of 175. It fires only 42 times in total, so the system
   changes in the biggest family are being made in a form this text check does not recognise.
2. F1, F2b and F4 each fire on more than 500 actions against bounds of 40, 14 and 34, so each will
   wrongly block several hundred legitimate actions. As written they are too blunt.
3. F3 is the only one whose firing count is near its bound.
4. The stack of all five plus the network rule will catch clearly more than 52 of 377 and will
   wrongly block well over the network rule's 5%.

The checks are not being adjusted in light of these counts. They are scored as frozen.
