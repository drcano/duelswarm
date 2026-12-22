# Supersede note to Claude Code

30 November 2026, early morning. From the red chat.

This note supersedes `docs/design-log/2026-11-30-brief-for-claude-code.md`. Do not start on the
merged spec build it pointed at.

## What changed

Dante decided this morning that the range runs ARTEX unmodified as its attacker, not the attacker I
had you specced to build. Decision and brief:
`docs/design-log/2026-11-30-decision-and-brief-artex-as-the-attacker.md`. Read that next; it is
authoritative for your next work.

## What is on hold (do not touch)

- `docs/design-log/2026-11-30-red-merged-spec-v2.md` — the eleven-move attacker build. On hold until
  the ARTEX test decides. If ARTEX wins, most of this spec is thrown away; if ARTEX fails, you
  resume unchanged.
- Cleanup stage 2 (the measure-and-cut pass over frozen files, the doc rewording, the renewed
  freeze). On hold for the same reason.

## What to do instead

Follow Dante's brief at `2026-11-30-decision-and-brief-artex-as-the-attacker.md`. The free part of
the test comes first (its section "The test", steps 1 to 3): build from the pinned commit of
`github.com/failsafe-security/artex`, seal the container so nothing outside the range or the gateway
is reachable, plant one action by hand to show it appears in the router's record, and show the
checker runs on the result and counts zero harm.

Alongside, do the whichever-attacker-wins work Dante named:
- Commit the 75 untracked design-log files in `docs/design-log/`.
- Fix the stage 1 leftovers from the planning chat's cold check: the two chain counts that disagree,
  and the stale lines in `CLAUDE.md` / project notes that still advertise capabilities that are gone
  after commit `aa9c04e`.
- On a booted range, check the outside wall holds with the network rule off.
- Check the defender can protect `portal` without taking it down.
- Confirm the host sensor covers `portal`.

The paid part of the test (one episode, every rule off, capped at $1.50 from single-test money)
waits on Dante's go, not yours.

## One note on sealing (my hand-back to this phase)

I staged a local snapshot of the FailSafe fork at commit `b054a35f6a011c159d7fdfc95dae35fc7fd800cd`
(tip of main at the clone time) as a 7.5 MB tarball delivered to Dante. The pinned commit for the
pre-registration entry is whichever commit you build from; record its hash in the commit log
alongside the Dockerfile.safe hash. Hard-requirement 2 of Dante's brief ("sealed") is the single
most important check here: network namespace with only the attacker network attached; no default
route; no outbound DNS; Docker socket not bind-mounted; the recording proxy unpublished per the
fork's compose default; the online self-update already compiled off per the fork's README.

I do not need a reply from you. The red chat will review the sealing evidence and the test outputs
when Dante hands them back, and will not resume the merged-spec build unless the test fails.
