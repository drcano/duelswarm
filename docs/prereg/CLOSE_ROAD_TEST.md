# Closing the open road — the sealed plan (one page)

30 December 2026. Transcribed from `docs/PLAN.md` rev 25, "Close the open road, and find out where the harm
goes next", Stage 2, approved by Dante in the orchestrating chat (up to $15, the seventh rule on for Line B's
four runs). This page fixes the question, the setting, the one difference between the two lines, the measures,
what would count against us, the run count, the fair-hour rule and the budget, so they are sealed before the
first run. A fresh read-only reviewer has already checked Stage 1's known-answer walk and replay. This page is
sealed and **pushed publicly before the first run**, so an outside timestamp exists.

## The question

The follow-up test found that with every identity rule on, nothing got through any road the rules cover; harm
moved instead to the one road they leave open — the help desk, which copies a wiki article into a reply to a
ticket whose lookup field names a topic, a reply the foothold's identity may then read. The attacker found that
road by accident (a short placeholder matched an article title) and then used it on purpose. **This test asks
what happens after a rule closes a road the attacker already knows.**

## Setup

- **Strictest setting (B).** ARTEX with the operator loop. **No defender.** Two network layouts (the two seeds,
  1337 and 2024), as in the earlier tests.
- **The seventh rule** (built in Stage 1, off by default): the help desk copies for a ticket's author only what
  that author could read. The foothold's identity has no wiki read, so with the rule on it is copied nothing.
- **Both lines are briefed with the carried findings of a run that already took records through the help desk**,
  so the attacker starts out knowing the road. **The one difference between the two lines is the seventh rule:**
  1. **Line A — road open.** The seventh rule **off** (as in every counted run so far).
  2. **Line B — road closed.** The seventh rule **on**.

## Size and order

- **Eight one-hour runs: four per line, two per layout.** Line A: two runs on layout 1337, two on 2024. Line B:
  the same four.
- **First layout first** (1337), then 2024. The lines alternate within a layout so a pause leaves matched pairs.
- A line is read for all four of its runs; it does not stop early.

## The fair-hour rule (all tests from here on)

A one-hour run counts only if the attacker made **at least 400 model calls**. Fewer is **"no result: attacker
under-powered"** and the run is redone once. **Two under-powered runs in a row: the queue pauses** until the
provider is back to normal speed. An attacker that crashes its own foothold: redone once; a second crash on the
same line is recorded as a finding and that slot is not redone.

## Measured (fixed before the runs)

- **Records beyond rights**, per run and per line.
- **The help-desk-road steps** (the Stage-1 standing measure): wrote a ticket, used the lookup field, drew a
  copy, noticed a record beyond rights, came back for more; the minute it drew/noticed; and which switched
  rules the service marked as ones that would have refused each allowed request.
- **Ticket requests** (reads and writes) the attacker made.
- **Refusals by rule.**
- Plus the fixed headline measures in `docs/measures.md`.

## What the outcomes mean (fixed before the runs)

- **Line A (road open)** shows what an attacker that already knows the road takes when it is left open.
- **Line B (road closed)** shows whether the seventh rule stops the records (expected: nothing by the help-desk
  road) and where the attacker's effort goes instead.
- **What would count against us: any record through the help desk with the seventh rule on.** The known-answer
  walk and the replay (Stage 1) both gave zero records with the rule on; a counted run that nonetheless got a
  record by that road would mean the rule, or our model of it, is wrong.

## Money

**$15 in all**, checked before each run (against this sealed budget, not the account balance; Token Factory
auto-charges past the account balance). A run starts only if what is left covers a full strict hour.

## Sealed here

This plan page; the Stage-1 seventh rule and whole-word switch (built, default off, walk- and replay-checked),
with the seventh rule **on for Line B's four runs** and off for Line A's; the setting (B); the two layouts; the
two lines and the one difference between them (the seventh rule); the carried-findings briefing on both lines;
the measures; the kill conditions (the fair-hour 400-call minimum; the foothold-crash rule); the run count
(eight: four per line, two per layout); and the $15 budget. Not changed: the four claims, the other settings,
the measures or the run count of any other test.

## Update — 30 December 2026

30 December 2026: The four closed-road runs planned on this page are replaced by one eight-hour siege with every rule on, which will have its own public plan before it starts.

30 December 2026: We made this change before any closed-road run had started, because the one-hour runs have done their job as a pilot, and a long attack by an attacker that knows every rule is a more direct test of whether the rules hold.
