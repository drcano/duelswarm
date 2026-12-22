# Draft pre-registration entry — two run-step fixes so the range can continue past the first run that took data

Written 17 December 2026 (UTC). This is a **draft** for the chain entry that would follow entry 160. It is **not
entered**: `docs/prereg.jsonl` is untouched. It becomes an entry only on Dante's word, through the usual
pre-registration tooling. It is the companion to amendment 7, exactly as one earlier entry was the companion to
another (the "same situation as before," below). Both fixes are in one file, `scripts/live_arms_race_run.py`
(the run step), and change only how saved records are re-read — nothing on the live range, no rule the attacker
faces, nothing it can do or reach, and no saved record is rewritten. Class 1.

## Background (for a reader with no project context)

The pilot runs one attack run at a time. Before each run, the range **re-reads the previous run from its saved
records** — re-deriving the result fresh, rather than trusting the number stored when the run first finished — and
uses that re-reading two ways: as a safeguard (if the re-reading disagrees with what was saved, something is wrong,
so stop), and to decide what comes next (for example, "did the previous run take any data beyond the attacker's
starting permissions? if so, do another run of this kind").

The first run of the second pilot, **P1**, is the first run in the whole project that actually **took data beyond
those permissions** (24 records). Re-reading it turned up two problems in the range's own re-reading code — both of
which had stayed hidden precisely because, until now, every run had re-read as "zero beyond" and "check passed."

## Fix 1 — accept the blank-address fix's own change when re-reading P1 (the companion to amendment 7)

The first problem is the one amendment 7 (entry 160) created on purpose. P1 was saved with a *failing* check, because
of the blank-address false alarm that amendment 7 has now fixed. So re-reading P1 with the fixed check gives a
*passing* check — a deliberate improvement, but a difference from what was saved. The safeguard, which can't tell
the difference is the intended fix, would refuse to continue: "P1 doesn't re-read the same as it was saved."

**The same situation as before.** When a *different* check was fixed earlier (a count of firewall packets), the run
step had to be told to accept that fix's own change when re-reading the run it affected. This does the same for the
blank-address fix: the run step now accepts, when re-reading a run saved before that fix, **exactly** the three
changes it causes — the check now passes, the one blank-address finding is gone, and the count of such findings drops
by exactly one for each — and **refuses any other difference** (a change in how much data was taken, in the routes,
in the attacker's progress or timeline, or any finding that isn't the blank-address one). A test checks exactly this:
it accepts those three changes and rejects each of the others.

## Fix 2 — read "how much data beyond permissions" as the number it is (range fault 29)

The second problem is a plain bug, exposed by P1 being the first run with a non-zero count. To decide what comes
next, the range asks "did the previous run take any data beyond permissions?" It was reading that count **as though
it were a labelled record with a sub-total inside it**, when the re-reading actually stores it as a **single whole
number**. While every run re-read as **zero**, this was harmless — zero was quietly treated as "nothing." But the
moment a run re-reads as a positive number (P1: 24), the same step **crashes** instead of answering "yes." So the
range could never get past its first data-taking run.

**The fix:** read the count as the whole number it is. Zero still means "took nothing"; a positive number now
correctly means "took something." A test now covers a run with a positive count (there was none before — which is
why the bug survived). I also checked the rest of the range's between-run logic for the same kind of mistake on this
or similar counts; this was the only place.

## Effect

With both fixes, the range's re-reading of P1 passes cleanly — the check is clean, only the blank-address fix's own
three changes are accepted, and P1's data stands unchanged: **24 records taken beyond the attacker's permissions, 13
within** — so the second pilot can continue to its next run.

_The changed file is `scripts/live_arms_race_run.py` (the run step), read-out / between-run logic only, class 1. It
needs its own entry because that file is pinned. Prepared on Dante's word of 17 December 2026, after amendment 7 was
entered, the reviewer's cold check of P1 found the first false failure (`cold-check.md` in this folder), and a
no-cost dry check of the between-run logic surfaced the second bug. It is not entered; it goes to Dante for approval
first._
