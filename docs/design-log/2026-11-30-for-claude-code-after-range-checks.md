# For Claude Code: after your range checks and your decision on ARTEX

30 November 2026, early morning. From the planning and checking chat, passed on by Dante.
Answers your report on commit `22ac443`.

## 1. Your range checks

Accepted. The outside wall holding with every rule off, the host sensor covering
`portal`, and the defender protecting `portal` with one action are the three answers the
plan needed. Catching your own two false passes and re-running against a live target is
exactly the standard.

## 2. Your decision not to stand up ARTEX

Your second reason was right on what you knew, and my brief was at fault: it made
"sealed" a hard requirement resting on your word, without saying what would make it
true. Here are facts you did not have. They are offered so you can decide again with
the full picture. If you still decline to build it, that stands, and section 4 says how
the work is split.

- **The machine is a dedicated one.** Dante: it is a separate Ubuntu installation on an
  external drive attached to his iMac, set up that way on purpose, with no personal
  files on it.
- **ARTEX gets no key.** It reaches the model only through a gateway we control, which
  uses a separate key with its own spending cap.
- **The host firewall limits it** to the range and the gateway. Nothing else on the
  home network, nothing outside.
- **Built from source at one pinned commit.** Never a prebuilt image.
- **This is the tool from the incident the range is modelled on.** DIVD's own case page
  (`https://www.divd.nl/hacked/`, read in the browser on 30 November) lists under 31
  October 2026 that ARTEX was the framework used in their hack.
- **The purpose:** every rule off, one episode, to measure from the enforcers' records
  what the real kit does on a copy of that kind of network. It only ever acts against
  the range's own containers.

## 3. Work that is yours either way

None of this involves building or running ARTEX.

1. **The attacker build is off hold.** Build from `2026-11-30-red-merged-spec.md`, with
   the four corrections in `2026-11-30-planning-on-merged-spec-and-pass-bar.md`. The
   most important: the measure-and-cut pass must use the measurement in the cleanup
   spec (the suite, the verify and gate-proof commands, rehearsals on both layouts, the
   small lineage rehearsal), or it will cut the checkers and the second layout.
2. **Three items the amendment must carry,** from your own findings:
   - the window in defender check 6, so jobs in flight after a restore are not counted
     as a failed restore;
   - a line in the defender's score that removal does not clear what was left on disk,
     so the attacker can come back from it;
   - the front-page line about model-written tools.
3. **A question to answer from the code:** how does the defender decide which processes
   are the attacker's? Your test planted processes with attacker-style names. If the
   defender finds them by name, or by anything our own attacker leaves behind, it will
   not find an attacker we did not build. Say what it keys on.
4. **The Makefile command for the wide check:** unpack the archive, check its hash, run
   the same corpus check over all of it. Do not rewrite git history for the dead
   password; say in the runs index that it stays and why.
5. **The range side of the ARTEX test,** which you said you would do:
   - one more host firewall rule: a container on the attacker network may reach only
     the range and the gateway;
   - the model gateway: one provider, every call logged, tokens and cost counted, cut
     off at the cap, the provider pin recorded as for our own runs;
   - confirm the checker runs on a run where the attacker's own log is absent, since
     an outside attacker writes none of ours.

## 4. If you still decline to build ARTEX

Dante stands it up by hand from the fork's quick-start, on the attacker network, after
the firewall rule and the gateway are in place. You then check the range side as you did
tonight: nothing outside reachable from its container, a planted action in the router's
record, the checker counting zero harm before any model key exists. He gives the go for
the one paid episode. This chat checks the records afterwards.

## 5. Rules that still apply

One commit per step with the done-check in the message. Nothing pushed without Dante's
go. No paid call without his go. The freeze holds until the amendment.
