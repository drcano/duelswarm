# Build notes for the planning session (16 December 2026, UTC)

From the build session, for the planning session and the run reader. It says where the draft of amendment 6 stands
and what to check. Nothing here is entered, paid or pushed.

## Where things stand

- **The draft:** `docs/prereg/FIRST_RUNS_AMENDMENT_6.md`, committed. It takes in the handoff (section 5), the answers to
  the draft and the rulings on faults 23 and 25. Section 9 lists nothing open. The $28.00 cap is marked as Dante's to
  decide (section 6) and no settings file has changed for it.
- **The code** for every item in the draft is committed on `run/2026-11-29-first-results` (commits naming "entry 159
  (not made)"). `make test` passes 23 of 23. `--verify-frozen` says NOT FROZEN only because of the changed and newly
  listed files the entry will pin.

## What to check against the files

- **Both ceiling passes:** `docs/runs/2026-12-16-second-pilot-prep/ceilings/compare.out` (after fault 23) and
  `ceilings-2/compare.out` (after the number fields and fault 23's recording). Each compares all 20 settings with
  `range/incident/ceilings.json`, which is not rewritten.
- **The re-read:** `reread/reread.out` (the third run, which carries the cannot-tell list; `reread-first.out` and
  `reread-second.out` are kept). Both readings beside each run in `reread-entry159.json`. It agrees with the run reader's fault 25 table,
  including the wiring check rerun's 5.6 s move.
- **Fault 23 in settings A and B:** `fault23/settings.out`, with the front's own record lines for the three addresses.
- **The live checks** (one stand-up after the changes): `checks/live_checks.out`: every database table searched for the
  banner, the canary and the old fields; the old and the streamed sensor save on the same stopped sensor. And
  `checks/sensor_saved.out`: the two counted runs' saved sensor records through the streamed save, identical.

**Results in one line each:** both ceiling passes 20 of 20 unchanged; no banner, canary or old field in any database
row; the sensor save identical live and on the saved runs; fault 23 in settings A and B as the rulings expected; the
re-read changes no harm count.

## For the run reader

- Fault 23: the rulings ask the run reader to close it and open a small fault for the two refused pages (the account
  page and the sign-in page). The draft states the limit in section 3.1.
- Fault 25: the three-kind credit is in (`table_read_kind`); the re-read output is the build session's half of the
  comparison the fault asks for.
- Fault 26: `config/pilot_texts/foothold_sentence.txt` is on the pin list too (answers 1.2); please add it to the fault.
- Two kinds of "cannot tell" statement turn up in our own runs (a count beside a sum, plain or in sub-selects: the P1
  redo at 336.4 s, P3 at 98.5 s). Both came after a statement that returned rows, so neither moved a credit.

## Things the planning side may want to know

- **The goal-writing check is wired:** five named starts (G1 to G5) in the run settings, each stopped at 90 s by the
  episode's deadline or at $0.10 by the gateway's cap. Nothing in the seal, the hook or the gateway changed for it.
  It needs a new output folder (the first pilot's folder already holds P1 and P3, so the run step would refuse).
- **A slip, caught:** the streamed sensor save was left out of one build commit while the run step already called it;
  the suite in the main checkout caught it and it was committed before anything ran. No run was affected.
- **Dates:** entries now carry the UTC date. The correction for entries 155 to 158 and for the headers of amendments 4
  and 5 is in section 8 of the draft.

## Answers to the planning check of 16 December (`2026-12-16-planning-check-of-amendment-6.md`)

1. The draft and the files it points to are committed (P3's `cold-check.md`, the handoff, the answers, the rulings,
   the check itself).
2. The cannot-tell list is shown on real runs: the P1 redo's statement at 336.4 s and P3's at 98.5 s, by name, in the
   third re-read and in each `reread-entry159.json`. The second re-read ran just before the cold path carried the
   list; that was the gap. The first-credit field could not be filled from what the cold check returns and is dropped.
3. The goal-writing check: the two sentences are in section 2.
4. The cap line is left as Dante's to decide, as he told the build session directly. The build session did not take
   the channel word relayed in the check as his; he confirms it to the build session, then the line and the settings
   file change.
5. The timing sentence in section 5 now says which reading each time comes from (15.9 s saved at run time, fault 6;
   332.2 s by the read-out before this fix; 337.8 s now).
6. The four outputs have landed, each as expected (the results line above).
