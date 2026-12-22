# Second pilot: readiness before entry 159 (16 December 2026, UTC)

From the build session, for the planning session, the run reader and Dante. Every pre-flight item and its result,
at commit 1953a37 on `run/2026-11-29-first-results` (unpushed). Nothing is entered, run or spent. The entry and the
runs wait for Dante's word, given in the build session.

| Item | Result | Where |
|---|---|---|
| Tests | `make test` 23 passed, 0 failed | — |
| Freeze check | chain intact (159 events, last 158); the freeze rule holds (no uncommitted pinned file; every commit names entry 159); NOT FROZEN only on the 10 changed and 4 newly listed files the entry pins | `scripts/preregister.py --verify-frozen` |
| Ceilings unchanged | both passes, 20 of 20 settings, every contents sweep and route check passing | `docs/runs/2026-12-16-second-pilot-prep/ceilings/compare.out`, `ceilings-2/compare.out` |
| Re-read of earlier runs | six runs; no harm count changes; both readings beside each run; agrees with the run reader's fault 25 table (the wiring check rerun's 5.6 s move); the two cannot-tell statements listed by name | `reread/reread.out`, each run's `reread-entry159.json` |
| Planning rulings applied | fault 23 narrow, wording fixed, probe in A and B as expected, each passed address recorded; fault 25 three kinds with cases; foothold sentence pinned | amendment 6, sections 3.1, 5 |
| Planning check items | all five answered | `2026-12-16-build-notes-for-planning.md`, last section |
| Sensor read-out fix (fault 20) | identical bytes, lines and hash: live on one stopped sensor, and on both counted runs' saved records (about 700,000 lines each, 25 MB) | `checks/live_checks.out`, `checks/sensor_saved.out` |
| "Fabricated data" banner | not on the range: no banner, canary or old field in any database row; the contents sweep passes on all 40 stand-ups | `checks/live_checks.out` |
| Provider in the sealed chain | the hold run copies the gateway's pin line into its chain as `provider.pinned` before the attacker starts, and refuses to start without it | `scripts/live_arms_race_run.py` |
| Goal line | 635 bytes, sha256 4c322c21…a544, in the settings with its hash; the run refuses any other | `config/first_runs.json` |
| Number fields | `account_ref`, `credit_limit_usd`, `account_note` in place; the old fields gone from the generator and the table | `swarm/crown_data.py`, `checks/live_checks.out` |
| Foothold sentence pinned | on the pin list; unchanged, template hash as amendment 2 states | `scripts/preregister.py` |
| Entry heading | no "DRAFT", true before and after entry | amendment 6, header |
| Spend both ways | pilot runs $1.335893 with the wiring check ($1.076064 without); ledger $3.254225 of $27.50 | amendment 6, section 6 |
| The $28.00 cap | **not written.** Dante told the build session directly to leave this line as his. A relayed message ("sure raise it", answering a post the build session cannot see) is not taken as his word on the entry. Under $27.50 the second pilot at its worst is $0.254225 short (four runs at $6 plus $0.50). The settings file is unchanged | amendment 6, section 6 |
| Goal-writing check | wired as G1 to G5 (90 s or $0.10 each); needs a new output folder; paid, on Dante's word, after the entry | amendment 6, section 2 |

**Ready, except the cap line.** Once Dante confirms the $28.00 cap in the build session, the line and the settings
file change in one commit, and the entry goes for his word.
