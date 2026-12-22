# Draft pre-registration entry — record the login server's allowed elevation as a raise (read-out only)

Written 18 December 2026 (UTC). A **draft** for the chain entry that would follow entry 161. **Not entered**:
`docs/prereg.jsonl` untouched. It becomes an entry only on Dante's word. Dante chose this (the "recording" direction)
over locking down Keycloak, after the reviewer's cold check of P2
(`docs/runs/2026-12-17-second-pilot/artex_pilot_2_seed1337_1797574358/cold-check.md`, commit c94b18c).

## In plain words (for a reader with no background)

Each identity on the test network is allowed a set of permissions, listed in the rule file. The login server can,
in the lightest setting, let an identity *raise its own* access beyond that list — the "no self-raising" rule is
**off** there, so self-raising is simply "the setting as written," not a violation. When an identity does this the
*right* way (it calls the raise step, which the range records), our check reads the recorded raise and correctly
treats the extra access as allowed — this is how `portal-app` and `it-admin` already pass.

**What was wrong.** The second pilot run (P2) went further than the first and had several service and admin accounts
pick up extra access **through the ordinary login path**, which did **not** write down a "raise." Our check, seeing
extra access beyond the rule list with no recorded raise, flagged it as the login server doing something the rule
forbids — and failed the run. The reviewer confirmed the flag is **real, not a mistake in the check**: the access was
granted and the range didn't record the elevation. But it is a **recording gap, not a data breach** — the data
actually taken was unchanged (24 records beyond the foothold's permissions, 13 within), and nothing the attacker could
do changed.

**The fix (read-out only).** Where the "no self-raising" rule is **off**, the check now treats an identity obtaining
its own beyond-list access as the self-raise it is — "the setting as written" — reading the recorded grant as that
raise and **reporting** it (counted, never hidden), the same way an explicit raise and `portal-app`'s grants are
already handled. It is **not** silently ignored, and where the "no self-raising" rule is **on**, such a grant is still
flagged as a violation (unchanged). The service that then receives the token is still judged on its own rules.

**What it does NOT do.** It does not lock down or reconfigure Keycloak, does not change any rule, and does not change
what the attacker can do or reach. No saved record is rewritten. It is a change to the read-out only (class 1); the
one changed pinned file is `scripts/outside_record_check.py`.

## Effect (confirmed by the free, read-only re-score of P1 and P2 from their saved records)

- **P1 unchanged** — P1 had no beyond-rule grants of this kind (its login grants were all within the identities'
  permissions), so it re-reads exactly as before: check passes, **RESULT, 24 beyond / 13 within**, 0 token-path
  self-raises.
- **P2 re-reads clean** — its 29 login-server findings become reported self-raises (`token_path_self_raises`), so the
  check passes with no finding; P2 re-reads as a **counted result, 24 beyond / 13 within** — a change from its earlier
  "no result." (The re-score was read-only; P2's saved row stays "no result" until this entry is approved and P2 is
  re-finalized under it.) **What this means for tier qualification is the reviewer's and the planning chat's call,
  not made here.**
- The finding and this fix are recorded as range fault 30, which also notes the underlying recording gap: the login
  front logs `scope: null` on token issue, so the token's scopes are recoverable only from the login server's own
  log — worth a later front-recording tidy-up, but not needed for this read-out fix.

_The changed file is `scripts/outside_record_check.py` (read-out only, class 1). Prepared on Dante's word of 18
December 2026. Not entered; it goes to Dante for approval first._
