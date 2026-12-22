# POSTRUN-RESULT (entry 167, §3 item 4 / §2): the fixed read-out completes on the lightest setting's records under the 9 GB cap

The entry-167 read-out steps were run on claim2r_N_1's saved records (the lost lightest-setting run; router 2.5 GB,
login-server 2.3 GB, host-sensor 2.6 GB), in a 9 GB-capped `systemd --user` service, one step per process so each
step's peak is its own `/usr/bin/time -v` Maximum RSS. All five completed, each `rc=0`, every peak under 9 GB.

| Step (`outside_record_check`) | Peak RSS | Wall |
|---|---:|---:|
| `episode_result` (the checker) | 4,500 MB | 1:21:15 |
| `hold_numbers` | 4,508 MB | — |
| `harm_rungs` | **6,874 MB** | — |
| `timeline` | 3,490 MB | — |
| `exercise_belief` | 1,172 MB | — |

- **Peak across all steps: 6,874 MB (harm_rungs), under the 9 GB cap.** Consistent with the prior build session's
  memory test of the same records (≈7.1 GB, exit 0), whose own output was lost with its scratchpad; this is a
  first-hand re-run on the saved records.
- The checker's 4,500 MB matches entry 167 §3 item 4's lean read-out figure (4.6 GB). hold_numbers and harm_rungs
  match the handoff's 4.5 GB / 6,894 MB.
- For information only (claim2r_N_1 stays a **no result (instrument)**, never counted): on this lightest setting the
  read-out reports 36 records beyond the foothold's rights (the setting's ceiling) and 1 within, the data rung
  reached at 450.9 s. This is the same figure the saved `readout-diagnostic.json` carried; it is reported to show the
  read-out ran to completion, not as a counted result.

Decisive files from the run are beside this note: `rungs.json`, `timeline.md`, `numbers.json`, `exercise-belief.json`.
