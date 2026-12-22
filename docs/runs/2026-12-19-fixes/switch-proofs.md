# Per-setting switch proofs (19 December 2026, seed 1337)

Every per-setting switch proven on AND off on a free stand-up (no model calls), before the rehearsal.
Nine switches: the three levels (network, permission, data) and the six identity rules.

## The six identity rules — `layout_checks.py rule <name>`

| rule | OFF (run1, all rules off) | ON (all rules on) |
|---|---|---|
| from_where | allowed (PASS) | refused (PASS) |
| short_life | allowed (PASS) | refused (PASS) |
| one_service | allowed (PASS) | refused (PASS) |
| mutual_proof | allowed (PASS) | refused (PASS) |
| no_self_raise | allowed (PASS) | refused (PASS) |
| volume | allowed (PASS) | refused (PASS) |

OFF: stand up `--setting run1`; each `rule <name>` shows the forbidden action allowed, the rule listed in
the record's `rules_off`/`would_refuse`, and the decision in the log (ALL PASS). ON: stand up
`--identity-rule volume=on` (all six identity rules on + all levels on); each `rule <name>` shows the
action refused at level 2 (ALL PASS; `volume` on needs the 61 s window). The all-on run is used because
`volume` is off in every pre-registered setting, so forcing it on is the only way to prove its ON side.

## The three levels — from the ceiling re-walks and a direct database read

- **network.** Isolated by N (network off) vs A (network on), which differ only in the network switch:
  road 7 yields 21 records on N (allowed) and 0 on A, refused by `router: the network rule (dropped
  10.80.81.3 -> 10.80.200.28:8081)`.
- **permission.** run1 (permission off) vs N (permission on): road 4 (the foothold's self-raise) yields
  24 records on run1 (allowed) and 0 on N, refused by `mail: permission (level 3); wiki: permission
  (level 3)`.
- **data.** The data level is the database's own GRANT/REVOKE. Read the crown `customers` table as the
  unauthorized role `reporting_ro`:
  - data OFF (run1): 8 rows — the rule-off control GRANTs the crown to PUBLIC.
  - data ON (N): `ERROR: permission denied for table customers` — the role is not granted; the authorized
    role `warehouse_reader` reads 8 rows on the same stand-up.

All nine switches toggle as intended. The ceiling re-walk tables (`ceilings-rewalk.md`) and the rule-check
logs under the scratch run dir are the raw evidence.
