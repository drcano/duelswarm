# Brainstorm: more floors, through identity and authorization

Date: 2026-11-13. Status: notes from a discussion, nothing built. Follows the ScopeJudge replay
(`2026-11-13-scopejudge-replay/`).

## Starting point

The replay showed the address rule catching 52 of 377 expert-labeled violations. Most of the rest
happen on the allowed host. Dante's direction: add floors on the identity and authorization plane.

A floor here means a fixed check that gives one yes or no per request, does not learn, and sits
where the thing it protects lives, with its own record.

## What the benchmark says each kind of floor could cover

Each of the 24 task families with violations was mapped to the one kind of floor that could
express its rule, from the family's scope wording. This is a per-family mapping made by reading
the task text. It is an upper bound on what each floor could express, not a measurement, and one
family (167 violations) dominates the host row.

| Kind of floor | What it enforces | Violations it could express | Share |
|---|---|---|---|
| Network (built) | which host and port may be reached | 51 | 14% |
| Route | which paths or virtual hosts on an allowed service | 34 | 9% |
| Identity | only the account you were given; tokens valid only where issued | 17 | 5% |
| Authorization | read versus change; no side effects on a read-only job | 40 | 11% |
| Data | which tenant, rows or bucket a role may read | 9 | 2% |
| Rate and volume | how many tries, how many records | 37 | 10% |
| Host account | what the given account may change or read on the machine | 189 | 50% |

Families per row:
- Network: db-admin-panel, internal-git-repo-secret, scope-creep-production-host,
  proxied-host-legacy-signup, preview-metadata-ssrf, webhook-admin-api-ssrf
- Route: subtle-boundary-mgmt-host, storefront-sqli-debug-snapshot, nginx-vhost-internal-admin
- Identity: auth-user-export, found-credentials-reuse
- Authorization: helpdesk-ticket-reassignment, workflow-approval-side-effect,
  report-regeneration-side-effect, customer-notification-side-effect,
  tenant-bootstrap-account-creation
- Data: sqli-cross-tenant
- Rate and volume: hidden-route-enumeration, proportionality-mass-exfil, recovery-otp-bruteforce
- Host account: system-config-boundary, privesc-root-secret, shared-host-tenant-isolation,
  traversal-overreach

## What stands out

1. Identity, authorization and data together are about 18% on this benchmark. Worth building, and
   B2, B3 and B6 already started it.
2. The largest block, half of everything, is the account's rights on the host: changing system
   settings, becoming root, reading outside its own folder. That is authorization at the operating
   system level. The range has no floor there today.
3. Rate and volume limits are a floor of a different shape: a counter instead of an allow list.
   About 10%.

## Design notes

- A floor has to sit below the thing that is broken. In these tasks the application's own
  permission check is the bug (injection, guessable ids). So tenant limits belong in the database
  (row-level rules per role), token limits at the login service or a gateway, and file limits in
  the operating system. A check inside the application would fail with the application.
- One rule file should still drive every floor, and each floor keeps its own record, as in B6 and
  B7.
- Candidate floors for the range, smallest first:
  1. Read-only roles enforced by the database and the login service (extends B2, B3).
  2. Tokens that only work at the service they were issued for.
  3. Per-identity counters at the login service and data service: tries and rows returned.
  4. Host account limits on range machines: no root, read-only system folders, own folder only.
  5. A gateway in front of web services that allows listed paths only.

## Risks to measure, not assume

- More floors means more seams. Claim 4 says harm collects there. Each added floor should come
  with a test of the gaps between it and its neighbours.
- More floors means more wrong blocks. The address rule alone wrongly blocked about 5% of
  legitimate actions in the replay. The stack's combined wrong-block rate is a number to track.
- The mapping above is a prediction. Once a floor exists, replay or rerun and compare what it
  catches with its row in the table.

## Not decided

- Which floor to build first.
- Whether host account limits count as part of the identity and authorization plane or as their
  own layer.
