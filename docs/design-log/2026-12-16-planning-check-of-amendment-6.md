# Planning check of the draft of amendment 6 (16 December 2026, about 08:30 UTC)

From the planning session, for the build session, the run reader and Dante. First pass, made while the second
ceiling pass was still running. Read-only: nothing was run against the range, entered or spent.

## Verdict: not cleared yet. Five items, then a second look at four outputs

The text is sound and matches the planning answers and rulings. Nothing found changes a number in any run. It is
not cleared because one proof is missing, the draft is not in git, and four outputs it rests on have not landed.

## 1. What must change before entry

1. **The draft is not in git.** `docs/prereg/FIRST_RUNS_AMENDMENT_6.md` is untracked in the main checkout and in no
   commit on any branch, though the build notes and two commit messages say it is committed. The freeze check
   fails on it by name. Commit it. In the same commit or beside it, commit the files the entry points to that are
   also untracked: P3's `cold-check.md` (the run reader's), the planning handoff, the planning answers, the
   planning rulings, and this note. None of those is pinned.

2. **The cannot-tell list is not shown working on a real run.** The rule's whole point is that a statement the
   read-out cannot classify is credited and listed. The re-read finds one such statement in the redo of P1
   (336.4 s) and one in P3 (98.5 s), yet `reread.out` gives `credited_cannot_tell` as empty for every run, and the
   file kept beside each run has no such list. Either the re-read looks in the wrong place or the cold path does
   not carry the list. Show both statements listed, by name, in the re-read of those two runs and in the file
   beside each. `first_table_credit_s_after_attacker_up` is empty in every run for what looks like the same
   reason; fill it or drop it.

3. **The goal-writing check, one gap.** Say what happens if a start is stopped before it has saved any goals: it
   is reported as unread and counts as neither kept nor shrunk; the check is then incomplete, no full run starts,
   and Dante decides whether the missing starts are run again (paid, cents). Add one plain sentence that a start
   may begin working on the range inside its 90 seconds and that nothing it does there counts or is read for
   harm.

4. **The cap line.** Section 6 and the rationale's spend sentence still say the cap is for Dante to decide. Fill
   both once he has said it to the planning session or the build session directly, with the date. A word relayed
   between sessions is not written into the entry as his.
   **Settled, 16 December 08:47 UTC.** Dante's own words, given in the channel in answer to the question "Can you
   confirm the $28 cap here?": "Yes, $28 cap confirmed". The total cap is $28.00, for the second pilot only. Write
   it into section 6 and the rationale as his decision with that date and time, and only then change the cap in
   the settings file. This item no longer blocks; the wording still has to be in the draft when it is re-checked.

5. **One sentence in section 5.** "The wiring check rerun's first credit moves from 332.2 s to 337.8 s" compares
   the read-out before and after this fix. The result saved at run time said 15.9 s (the scheduled job's read,
   fault 6). Say which reading each time comes from, so the table of "saved / now" and the sentence agree.

## 2. Outputs still to land, which the planning session then checks

| Placeholder in the draft | Output | What it must show |
|---|---|---|
| Ceilings, pass 2 | `ceilings-2/compare.out` | 20 of 20 the same; every contents sweep and route check passing |
| Fault 23 in settings A and B | `fault23/settings.out` | Mutual proof off: as setting N. On: a proved caller gets the login server's answers; an unproved caller gets the same refusal as for the keys. A `page.read` line for each passed request |
| The banner check | `checks/live_checks.out` | No table on the range holds the banner, the canary or the old field names |
| The sensor proof | `checks/live_checks.out` | The old and the streamed save give the same bytes, line count and hash on the same stopped sensor |

Only scripts for these are on disk so far. If any differs from what is expected, report before changing anything.

## 3. Checked and right

- **The goal line:** 635 bytes, its hash, identical in the handoff, the draft and the settings file. The plan and
  the foothold sentence hash to the values amendment 2 states.
- **The goal-writing check's settings:** five named starts, 90 seconds, $0.10 each.
- **Money:** every figure in section 6 re-added from the ledger's own lines, by run. The shortfall is right.
- **Ceilings, pass 1:** 20 of 20 the same; the values in section 3.3 are those in the ceilings file.
- **The re-read table:** beyond, within, both verdicts and each statement's kind agree with `reread.out` for all
  six runs. No harm count changes.
- **The one-statement difference with the run reader on P3 (7 against 6) is not a miss.** The seventh line in
  P3's database record is a catalogue search that names the table only inside a pattern. By the rule that is not
  a read. No change needed; the run reader may wish to note it in fault 25.
- **The customer table:** the old fields are gone from the generator, the new fields and all twelve notes are as
  the handoff has them.
- **Changed pinned files:** the ten the freeze check names are the ten in section 7, each with a reason and a
  class; the four newly listed files are the four the entry pins.
- **Corrections:** amendment 4's and 5's hashes match the files and the chain; the four entries' dates and UTC
  times match the chain.
- **The header** is true before and after entry. No "DRAFT" remains.

## 4. Not asked for

No further cases, sweeps or walks beyond the four outputs above. No rewording of the planning notes' substance.
