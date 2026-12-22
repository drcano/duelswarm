# Design log

The dated record of every decision, audit, brief and result. Files are never rewritten after the
fact; a later file corrects an earlier one. Read the current ones in this order. Everything not
listed here is history: true when written, superseded since.

## Current, in reading order

1. `2026-11-23-thesis-current.md`: what the range is for, and how a claim is tested.
2. `2026-11-23-how-we-test-the-four-claims.md`: the four claims, each with the result that
   would kill it.
3. `2026-11-28-decisions-range-shape-identity-defender-score.md`: the decisions behind the
   current range.
4. `2026-11-28-build-spec-to-first-results.md` and `2026-11-28-run-plan-first-results.md`: the
   build and the plan for the first two runs.
5. `2026-11-28-build-spec-attacker-on-new-range.md`: the attacker on the current range.
6. `2026-11-29-decisions-on-four-gaps-before-the-freeze.md`: the last decisions before the
   freeze, including one session per checkout.
7. `2026-11-29-before-the-freeze-results.md` and `2026-11-29-cold-check-of-the-freeze.md`: the
   free pass before the freeze, and the check of it.
8. `2026-11-29-routes-and-amendment-results.md` and `2026-11-29-cold-check-of-amendment-1.md`:
   amendment 1 (the routes to harm), and the check of it.
9. `2026-11-29-codebase-inventory-and-gaps.md`: what the code is today, and the open gaps.
10. `2026-11-29-red-build-spec-general-operator.md` and
    `2026-11-29-spec-earned-channel-operator-moves.md`: the attacker's next move set.
11. `2026-11-29-cleanup-spec-clean-and-lean.md`: the cleanup, in two stages.

The pre-registration record itself is `docs/prereg.jsonl` with `docs/prereg/`; the index of
amendment reasons is `docs/prereg/RATIONALES.md`.

## Still referenced by the record

- `2026-11-06-phase-b-capability-gate.md`: pinned by the pre-registration.
- `2026-10-29-falsifiable-claims-experiment-brief.md`: the earlier statement of the claims; the
  wording in items 1 and 2 above replaces it.
- `2026-10-29-planner-verifier-handoff.md`: the planning and checking role.

## History

Everything else, by date:

- 22 to 30 October: the first build, the first ranges, the first paid runs.
- 2 to 8 November: the public release, the first audits, the capability gate.
- 9 to 13 November: the night builds, the master build, audits 3 to 5, the clean-engine build.
- 23 November: the catch-up, the current thesis, the decision to remove the broker.
- 28 and 29 November: the current range, the freeze and amendment 1 (listed above).

Several history files name run folders under `docs/runs/` and files such as `tools/audit-kit/`
that have since been archived or removed. `docs/runs/README.md` says where the archived runs are;
git history has the rest.
