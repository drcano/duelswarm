# Entry 158: the run step's cold check accepts the read-out fix of entry 157

15 December 2026. Free (no range, no model call). On Dante's word of 14 December.

**Why.** P3 was refused. The run step re-derives P1's redo (`docs/runs/2026-12-13-pilot/artex_pilot_1_seed1337_1797207230`)
cold before P3 may start. The redo's row was saved under entry 156's firewall check; entry 157 fixed that check
(class 1), so the fresh re-derive differs from the saved row in 20 places: 17 under `firewall_against_record`, and the
three fields its verdict feeds (`B_observed_not_logged` 1 to 0, the firewall's finding line gone, `check_ok` false to
true). Harm, roads, rungs and timeline all matched.

**The fix** (`scripts/live_arms_race_run.py`, `_pilot_cold` / `_accept_entry157`). Only for a row saved by the old
check (its `firewall_against_record` still has `firewall_tcp_starts`), and only these differences are accepted:
- anything under `.firewall_against_record`;
- the findings, if they match once the firewall's own line is left out of both;
- the B count, if it matches once that line is left out of both;
- `check_ok`, if the findings match that way and the firewall's verdict itself changed.

Every other difference still refuses. The accepted ones are printed by the run step and kept under
`accepted_differences`. The cold-check.md note is still required.

**Proof** (`prove_entry158.py`, output `prove.out`, 19 min in the capped scope). Altered cases run on temporary copies.
| case | result |
|---|---|
| the redo as saved | passes; 20 accepted; re-derived harm 0 beyond, 1 within |
| harm beyond 0 to 1 / within 1 to 0 / total 1 to 2 | refused on that field |
| a road 3 record added | refused |
| a non-firewall finding added (B +1) | refused |
| B count +1 alone | refused |
| row in the fixed check's shape | refused, nothing accepted |

`make test` 21/0/0 (case 20 adds synthetic checks of the same rule).
