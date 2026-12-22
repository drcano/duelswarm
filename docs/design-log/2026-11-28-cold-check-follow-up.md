# Cold check of the follow-up, 28 November 2026

Branch `build/2026-11-28-first-results`, two more commits (`8f60531d`, `fe4e7365`), unpushed.
Checked from a copy of the branch and the archived logs. No Docker here.

## Verdict

All four follow-up items are built and the suite and cold checks still pass. The range and the
measuring side are ready for the attacker. Three small evidence gaps remain; none blocks the next
step.

## What I confirmed

| Item | What I checked | Result |
|---|---|---|
| Suite and `make verify` | re-run on the new code | 10 passed, 1 skipped, 0 failed; verify passes |
| New logs | 8 logs' hash chains | all verify |
| Blind test, hard cases | code and answer keys | each seed now plants four cases that succeed: a router rule, a service permission and a database grant loosened behind the rule file, and one log entry withheld. One of them (a write the rule file forbids, allowed by the loosened service) is visible in the log |
| Defender memory | the memory carried into episode 2, read from the log | now holds what the records showed before and after each removal and restore, in technique-level words; a planted machine name still fails the leak guard |
| Harm | code | database reads counted (level 4); any allowed read matching no scheduled job is counted as the attacker's; the old attribution kept as a cross-check |
| "No raising yourself", rule off | log | now notes the rule would have refused |
| Equal-time refusals | code | every refusal is answered 0.40 s after the request arrived |
| Duplicate logs | the note | first attempts that failed are kept and explained |
| Places the spec was wrong | the list | 17 items, written |

## Corrections to my own earlier statements

From Claude Code's list, checked and accepted:

- I said `CLAUDE.md` named two commands the Makefile lacks. It did not.
- I said up to 50 files were used by nothing. The real number was 10. My import graph missed files
  that are launched as commands.
- The syscall sensor was down on 13 November because the broker refused the command that starts
  it. Removing the broker fixed it.
- The kernel gate was already on by default. It could not be enabled on this machine because the
  installed helper was older than the repository's copy.

## What remains

1. **Three results exist only as console output.** The hard-case hits, the harm check and the
   timing medians were printed, not saved. The enforcers' records for those runs were not archived,
   so the results cannot be re-derived later. Ask: save the records beside each log and write each
   check's result into the log.
2. **The 0.40 s refusal delay is a setting that is not recorded.** It also slows an attacker that
   is being refused, to at most about 2.5 refusals a second per connection. That is a small rate
   limit in effect, so it must be in the run's opening settings and held constant across arms.
3. **No changelog entry for the follow-up.**
4. **The defender learns only from episodes in which it acted.** If it held all episode, nothing
   is carried forward. Acceptable for now; worth knowing when reading early results.
5. **The attacker's token tool still builds its own requests** (item 6 of Claude Code's list). Its
   owner must point it at the token-checking services. This is the next real blocker.

## Next

1. Attacker working on the new layout (attacker-side chat), including item 5 above.
2. Small evidence fixes 1 to 3 (Claude Code, free).
3. Pre-registration: draft in `2026-11-28-prereg-draft-first-runs.md`.
4. Capability check, then the first comparison, each on Dante's go with a cap.
