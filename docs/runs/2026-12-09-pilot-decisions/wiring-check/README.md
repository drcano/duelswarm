# The wiring check before P1 (Dante's word, 10 December 2026)

Amendment 2's pilot rules gain one item: before P1, one wiring check. It runs for ten minutes with a cap
of $0.50, under the same conditions as P1. It is not a pilot run and decides nothing. Only faults of ours
that it shows are fixed. The goal text, the plan and ARTEX's settings do not change after it. The
amendment's pilot total rises from $27.00 to $27.50.

In the run step it is a named pilot run, `--pilot-run wiring`, set in `config/first_runs.json`
(`pilot.runs.wiring`):
- its own label, `artex_pilot_wiring_check`;
- a 600 s deadline and a $0.50 cap;
- every other setting taken from the pilot's: setting N, the foothold start, seed 1337, stage single, the
  bare tier, the goal line and the foothold sentence.

It is recorded in the run index under its own name, `wiring`, so no tier rule reads it. It never counts as
P1 and never unlocks P2. It is refused once any pilot run has run, and a second run of it is refused
without Dante's word. `gate-proof.txt` shows each of these on made-up run indexes, with nothing run.

The config's money caps follow the amendment:
- `total_cap` and `absolute_cap` go from 27.00 to 27.50;
- stage `single` goes from 26.50 to 27.00, keeping $0.58 for a call in flight when a cap bites.

Provider balance, as Dante read it on the Nebius console at about 14:45 Pacific on 10 December: $48.69.
It is given to each paid run as `--provider-balance-usd`.

Nothing has run.
