# Cold check of cleanup stage 1

30 November 2026, early morning. Written by the planning and checking chat. Checks Claude
Code's report on commit `aa9c04e` (branch `run/2026-11-29-first-results`, unpushed).

## What I checked, and how

- **The freeze holds.** I re-read all 104 pinned files from the device and hashed each
  against the last pre-registration entry (154 entries, last is number 153). All 104
  match.
- **The removals.** The changed test, the Makefile (one comment changed), the new front
  page, the design-log index, the runs index, the project notes and the changelog entry
  were read on the device copy.
- Not checked here: the suite, `make verify` and `make gate-proof` results (no Docker
  here; taken from the report), and the contents of the archive file.

## Verdict

Stage 1 is sound. Five things need fixing or deciding. None blocks the next step.

1. **Two numbers disagree.** The runs index says `make verify` now covers 61 chains
   with one witness; the changelog says 57. The report says the manifest went from 130
   chains to 3, which fits neither. One count is right; fix the others.
2. **`make verify` proves much less than it did** (2 clean chains with both witnesses,
   down from 94). The front page still says it "re-derives every pinned result from the
   saved logs". Either add a Makefile command that unpacks the archive, checks its hash
   and runs the same check over all of it, or reword the front page to say what is
   covered. The first is better: the wide check was real evidence.
3. **Purging git history would break the archive's own instructions.** The runs index
   says the archive can be rebuilt from commit `91552422`, and that the four password
   logs will be removed from history at the pre-push scan. Rewriting history changes
   that commit's name, so the rebuild instruction and "re-check at commit 9155242" stop
   working. Recommendation: do not rewrite history. The password was generated for one
   stand-up of a local container and is dead. Say so in the runs index. If Dante wants
   the purge anyway, the archive file attached to a release becomes the only reference,
   and the index has to say that instead.
4. **The project notes still name things that are gone or untrue.** `CLAUDE.md` still
   says both sides can "author tools at runtime" and names
   `redteam/verify_provider_pin.py`, which does not exist. It also now says commits
   carry no co-author line; Dante to confirm that is his rule.
5. **One line on the front page will go stale at the amendment.** "Model-written tools
   stay off" stops being true once the attacker runs its own scripts through the shell.
   Update it in the same commit as the amendment.

## The three decisions asked of Dante

1. **Attach the archive to a GitHub release:** yes, but together with the push, not
   before. The public repo is still the 6 November commit, and an archive built from an
   unpublished commit would point at nothing.
2. **Commit the 75 untracked design-log files:** yes. The project notes name the thesis
   file as the first thing to read, and it is untracked.
3. **Run the coverage measurement now:** no. Wait for the move set. Install `coverage`
   now so it is ready.

## One thing only Dante can do

`docs/runs/2026-11-06-kernel-drop-proof/` is owned by root, so Claude Code could not
move it. It needs one command with administrator rights.
