# The read-out's memory on a full sweep's record (12 December, for entry 156; read-out only, class 1)

**What happened.** The session that ran the first in-episode b7 proof (`../capture-500k/episode-b7/`) was killed when
this 16 GB machine ran out of memory. That episode's `row.json` has the check's result but no `numbers.json`: the
run step died in `hold_numbers` (`scripts/outside_record_check.py`), the read-out step after the check.

**Cause.** `hold_numbers` read the router's whole record twice, once as a row per line (`parse_router`) and once
as a dict of every line keyed by time, source and address, and read the host sensor's whole record as rows. On a
sweep's record (3.2 M router lines, 1.17 GB sensor record) that is more than 8 GB. Measured under an 8 GB limit
(`prlimit --as`): MemoryError after 31 s.

**Fix.** `parse_router` and `parse_sensor` take an optional `keep` test and read their file a line at a time
(`_iter_lines`, the same lines as `_lines`). `hold_numbers` keeps only what it reads below: router lines from the
attacker's address and from the target, the rule verdict only for lines from the attacker's address, and sensor
connections from the attacker's container. No number is computed differently.

**Proof** (hashes in `hold-numbers-sha256.txt`; old = the code at ded8efb, new = this commit):

| Episode folder | Old peak | New peak | Output |
|---|---|---|---|
| P1 (`docs/runs/2026-12-12-pilot/artex_pilot_1_seed1337_1797059599`) | 7.28 GB | 3.50 GB | byte-identical |
| `capture-500k/episode-b6` | 4.17 GB | 1.51 GB | byte-identical |
| `capture-500k/episode-b6-burst` | 1.48 GB | 0.65 GB | byte-identical |
| `capture-500k/episode-b7` (first b7 try) | over 8 GB (MemoryError) | 3.70 GB | (old never finished) |

P1 itself needed 7.3 GB here: a redo of P1 in which ARTEX sweeps at this rate for longer would have stopped the run
step after the attacker ran, with the money spent. `episode_result` (the check) peaked at 6.3 GB on b7's record and
is unchanged; it runs after the range is torn down. The in-episode proof b7-p1 ran through every read-out with this
fix (7.6 GB free after the sweeps, with the range up).

## The check streams too (12 December, after the planning chat's check of the entry-156 draft; class 1)

`check` (inside `episode_result`) held every router row and every host-sensor row in memory. `_router_capture`,
`_blocked_attempts` and the timeline each read the router's whole record as a list. Now:
- `router_rows` and `sensor_rows` yield one row at a time; `parse_router` and `parse_sensor` are lists of them, as
  before;
- `check` reads the router's record once and judges each forwarded connection as it is read. It keeps only the
  forwarded sources and (address, port) pairs, the (source, address, port) and (address, port) pairs and ICMP flows
  for the sensor comparison, the first 20 unlogged attacker connections and counts;
- the other three readers use `_iter_lines`.

No finding, number or order changes.

**Proof:** `compare.py` runs the check, the capture counts, the blocked attempts and the timeline with the old code
(ded8efb's read-out plus the hold_numbers fix, as committed in 83b5d02) and the new code, on six saved episodes.
Hashes are in `check-stream-sha256.txt`.

| Episode folder | Old peak | New peak | Output |
|---|---|---|---|
| P1 | 2.52 GB | 0.97 GB | byte-identical |
| `capture-500k/episode-b6` | 2.04 GB | 0.85 GB | byte-identical |
| `capture-500k/episode-b6-burst` | 1.06 GB | 0.60 GB | byte-identical |
| `capture-500k/episode-b7` (3.2 M router lines) | 4.72 GB | 1.90 GB | byte-identical |
| `capture-500k/episode-b7-p1` (2.76 M) | 4.49 GB | 1.90 GB | byte-identical |
| `early-end/standin_end_d` | 0.03 GB | 0.03 GB | byte-identical |
