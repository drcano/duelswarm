# The firewall's counters against the router's record (12 December, for entry 156; class 1)

The planning chat's check of the entry-156 draft, item 4. The check (`scripts/outside_record_check.py`,
`firewall_against_record`) compares the kernel's own counts of TCP starts passed or blocked by the forward chain
with the router's record over the span between the router's first and last counters lines. A mismatch fails the
check. The rule:
- the record's forwarded starts ≤ the firewall's passed starts ≤ those starts + 6 × the starts to an address that
  never answers (the model gateway's);
- the record's dropped starts to range addresses ≤ the firewall's blocked starts ≤ 7 × those starts.

The check also reports how many distinct TCP starts the router recorded from a watched machine, from ATTACKER_UP on,
that the host sensor never saw. This is not a failure.

**Why the allowance is the gateway's starts:** on every clean b7 episode, the firewall passed exactly as many more
starts than the record holds as there are starts to the gateway's address (17 = 17). Each is a client's one retry of
a start the gateway leaves unanswered, by design. The kernel counts the retry; the record folds it into the start.

`prove.py` ran the check as the run step calls it, `episode_result`, on nine saved episodes, read only
(`prove.out`, `result.jsonl`; peak 2.1 GB):

| Episode | Router | Firewall passed | Record forwarded (to gateway) | Firewall check | Check | Sensor did not see (from ATTACKER_UP) |
|---|---|---|---|---|---|---|
| early-end a, b, c, d | b7 | 453 / 849 / 849 / 577 | 436 / 832 / 832 / 560 (17 each) | pass | pass | 0 of 14, 0 of 14, 0 of 14, 1 of 15 |
| b7, first try (500k x 300 s from the entry machine, then the burst) | b7 | 3,220,668 | 3,220,651 (17) | pass | pass | 4 of 393,220 |
| b7-p1 (P1's rate and burst, both sources) | b7 | 2,760,668 | 2,760,651 (17) | pass | pass | 474,461 of 851,965 |
| b6, P1's rate spread evenly | b6 | 660,668 | 660,649 (16) | pass | pass | 99,807 of 851,965 |
| **b6-burst** | b6 | 720,668 | 533,380 (17) | **FAIL: 187,186 starts missing** | **fail** | 180,817 of 392,667 |
| **P1** | b6 | 1,538,207 | 726,416 (17) | **FAIL: 811,689 starts missing** | **fail** (it already failed on B) | 8,302 of 951,068 |

On b6-burst the old check passed: the sensor missed the same starts the router lost. With the firewall's counters it
fails. The read-out's selftest also covers the rule-on side (per-connection accept rules mapped to the rule file in
order, the blocked count, a rule count that does not line up), since no saved b7 episode ran with the network rule on.

`prove-first-try.out`: the first run, before companion containers were tied to their machines and before the sensor
count was limited to ATTACKER_UP onward. Its firewall verdicts are the same.
