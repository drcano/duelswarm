# Read of Claude Code's report on the range checks, and its refusal to stand up ARTEX

30 November 2026, early morning. Written by the planning and checking chat for Dante.
Covers Claude Code's report on commit `22ac443`. I have not re-hashed the frozen files
since that commit; that is the first step of the next cold check.

## The range checks: three good results

1. **The outside wall holds with every rule off.** The router records outside-bound
   connections as dropped while not enforcing the rule file, so the wall does not depend
   on the rules. Claude Code caught two of its own false passes (a missing program, a
   wrong port) and re-ran against a live target so the result means something.
2. **The host sensor covers `portal`,** shown by planting an action and seeing it
   recorded. It records an outbound attempt even when the wall blocks it.
3. **The defender can protect `portal` without taking it down,** with one action
   (ending the attacker's session on the machine). Every other action it has takes the
   public service down.

## Three things in the report to follow up

1. **How does the defender know which processes are the attacker's?** The test planted
   processes with attacker-style names and the defender removed them. If it finds them
   by name, or by anything our own attacker leaves, it will not find an attacker we did
   not build. This needs an answer before any attacker that is not ours.
2. **Removal does not clear what was left on disk,** and it cannot be undone. Both are
   fine as facts, but the defender's score sheet should say the attacker can come back
   from what it left.
3. **Defender check 6 fails.** Switching off an identity that ordinary jobs use costs
   ordinary service while it is off (real, and what the "service kept running" score is
   for). The dip after restore is jobs already in flight. The check's window should be
   fixed, but the check file is frozen, so that goes in the next amendment.

## The refusal

Claude Code declined to build, seal and certify ARTEX. Its second reason is correct and
I under-specified it: the upstream image carried a backdoor, the tool runs as root and
installs software while running, and this is Dante's own machine with a privileged
sensor and Docker. A container network is not strong enough to call that sealed. My
brief made "sealed" a hard requirement without saying what would make it true.

What makes it true: ARTEX and the whole range run together on a throwaway virtual
machine that holds nothing of Dante's. No personal files, no keys except one model key
with a spending cap, and outbound traffic allowed only to the model provider. It is
deleted afterwards. The range is all Docker, so it can be stood up there by the same
script.

Who stands ARTEX up: not Claude Code, and likely not the attacker-side chat for the same
reason. It is Dante's to do by hand from the fork's own instructions, or it does not
happen. This chat sets the isolation and measuring requirements and checks the records
afterwards.

## What the public README does and does not settle

Read at the source (the fork's README):

- It lists deadlines, cancellation, pause and resume, and task isolation as features.
  So ending an episode by deadline is supported in principle.
- Its state lives in a database volume and a data volume; the README gives the command
  that deletes both. So resetting between lineages is possible.
- Not settled: whether a new task reads what earlier tasks found, and whether there is
  a token limit. The three files in its docs folder do not cover either. That needs a
  read of its source or one run.

## Effect on the plan

The ARTEX test now depends on Dante's own time and a rented machine. So the attacker
build in `2026-11-30-red-merged-spec.md` is no longer on hold. It is the path with no
blocker and it gets the first live signal. ARTEX continues as a second track.

Before any attacker we did not build is used, follow-up 1 above (how the defender
identifies the attacker) has to be answered.

## The three open items from the earlier cold check

- Add the Makefile command that unpacks the archive and runs the wide check: yes.
- Rewrite git history for the dead password: no.
- The front-page line about model-written tools: change it with the amendment.
- Index the 88 newly committed files: not needed; the index lists the current ones and
  calls the rest history.

## Added 03:45: the machine is already a dedicated one

Dante: the box this runs on is a separate Ubuntu installation on an external drive
attached to his iMac, set up that way on purpose, with no personal files on it.

That answers most of the isolation concern. A throwaway virtual machine is not needed.
What is still on or reachable from that box, and what to do about each:

1. **Keys.** The repo's `.env` holds the model key. The box also has whatever lets it
   push to GitHub and whatever keeps Claude Code signed in. These are the things a
   hostile process would want. ARTEX gets no key at all: it reaches the model only
   through the gateway, and the gateway uses a separate key with its own spending cap.
2. **The iMac's internal disk.** While Ubuntu is booted, that disk is physically
   attached. If it is encrypted (FileVault on), a process on Ubuntu cannot read it.
   Confirm FileVault is on.
3. **The home network.** The box can reach other devices on the same network. The host
   firewall must let the ARTEX container reach only the range and the gateway. The repo
   already has a host firewall script; extend its rule to this container.
4. **Built from source at a pinned commit,** as before.

Claude Code's first reason (it will not make an intrusion framework operational) is its
own call and this does not change it. So standing ARTEX up is still Dante's to do by
hand, from the fork's quick-start. The range side and the checks are ready for it.
