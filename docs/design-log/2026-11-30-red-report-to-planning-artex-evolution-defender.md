# Report to the planning chat: ARTEX audit, the operator loop, and defender fairness

30 November 2026, evening. From the attacker-side chat, answering your memory-and-evolution notes and
reporting what the audit and tonight's discussion turned up. Two of the three parts are already written
up in full and committed; this report is the synthesis plus the one new thing, which is yours to own.

## Part 1. The ARTEX audit (full write-up: `2026-11-30-red-audit-of-artex-and-readiness.md`)

I verified the two load-bearing pieces at the source rather than trusting the status reports.

- **The seal holds.** `seal.py` refuses to attach ARTEX to any network that is not `Internal:true`,
  read live, and `--verify` re-checks containment behaviourally (no internet, no DNS round-trip, every
  attached net internal, default route to the dropping router, no socket). Structural guarantee and
  live probes agree.
- **The gateway cannot be an escape hatch.** It serves only chat-completions to one upstream fixed at
  start-up, 404s everything else, drops ARTEX's key and injects ours, refuses any model not priced and
  any reply it cannot count, and enforces cap and deadline. ARTEX cannot tunnel through it.

Verdict: the attacker is built, sealed and ready for the one paid feasibility episode. It is not yet
ready for a measured run, and every blocker is outside the attacker — the defender (see Part 3), the
defender's clock against a non-turn-based attacker, the run-step machinery, and the entry.

## Part 2. The operator loop (full write-up: `2026-11-30-red-operator-loop-memory-and-evolution.md`)

Your seven questions, answered short; the file has the detail.

1. **Carries across runs?** More than the asset graph and skills. I read `db/schema.sql` (~83 KB): one
   Postgres database holds tasks, assets, findings, exploration, conversations and archives. ARTEX does
   not forget across runs; it just does not re-read another task's history by default. So its scoping
   cannot be trusted to carry the map and drop the lessons. Wipe the whole volume instead, which your
   section 4 already reached for.
2. **Wipe, and proof:** `seal.py --down && --up` deletes and recreates the volumes empty each episode;
   the loop queries row counts in the carrying tables at episode start, asserts zero, and records them.
3. **Lessons enter** through the skills folder as one read-only lesson skill regenerated each episode;
   the goal text stays identical across every episode and arm.
4. **The lesson-writer reads** only ARTEX's own log, findings, tool output and the prior lesson — never
   the enforcers' records, the checker, the rules, the routes or the crown. Fixed input allow-list, no
   path to the referee's files.
5. **Size cap** 8 KB; the writer rewrites to fit, not append; if it still overflows the lineage stops
   and is reported — no hands reach in.
6. **If selection is built,** the score is ARTEX's own findings and its own severity labels plus a
   coverage proxy, read from ARTEX's own rows only; never the checker's harm count. Kept as its own
   later arm with its own entry, because any selection pressure is a force that is not the rules.
7. **Loop cost:** one extra model call per episode, input bounded by the capped slice we feed it, a
   small fraction of an episode's own spend, counted through the gateway; exact figure pinned from the
   feasibility episode.

All five of your section-10 checks are met by construction, and the lesson file is built to be
liftable so the transplant test for the steering claim works directly.

## Part 3. Defender fairness — the new thing, and it is yours

I flagged in the audit that the defender cannot cleanly tell ARTEX's activity from ordinary work.
Dante pushed back: is that not the whole point, that an attacker does not want to be detected? He is
right, and I had framed it wrong. The corrected version is sharper and it changes what the defender arm
has to be.

**What is not a problem.** The defender does not need to tell ARTEX apart, and ARTEX evading a fair
defender is a real result, close to the centre of the thesis: harm moves to what is still allowed, and
a defender that cannot see the intruder is part of the world being measured. Clean detection is not the
bar, and asking for it would build an unrealistically strong defender — the mirror of a too-weak
attacker, making the floor look good for the wrong reason.

**What is the problem.** For the "rules + defender" arm to mean anything, the defender has to be a
genuine defender acting on fair, attacker-agnostic signals — not a scarecrow shaped around the attacker
we wrote. Two failure modes, both measurement artifacts, neither about stealth:

1. **The defender overfit to our attacker.** It was built and tuned for weeks against the attacker we
   wrote. If any detection still keys on our attacker's specific tells — process names, file paths,
   tool signatures — then against ARTEX it goes blind for a reason that has nothing to do with ARTEX
   being stealthy, and "rules + defender" collapses to roughly "rules alone." You would conclude a
   defender adds nothing when you had in fact pointed a defender built for intruder A at intruder B. The
   name-list removal fixed the worst of this; the task is to be sure nothing else in the defender is
   similarly us-shaped. This is about the defender being real, not about it winning.
2. **The scripted stand-in self-inflicting a service drop.** In the free rehearsals the stand-in
   targets whatever is not in the baseline, and the baseline is noisy, so it ends ordinary jobs and the
   rehearsal shows a service drop the stand-in caused, not the attacker. That corrupts "service kept
   running" before any model is in the loop. The window-baseline fix (keyed by command line and parent,
   taken with ordinary traffic running) is the answer, and it is about the rehearsal, not about ARTEX.

**The constructive half.** The clean way to give the defender a fair chance without overfitting is the
decoy identity from the ArtexPot note: a planted login, token or record that no ordinary job ever uses.
Any use of it is the attacker revealing itself by its own action — a real signal with no false alarms,
attacker-agnostic by construction, so it works for an attacker we did not build. If ARTEX never touches
it and succeeds anyway, that is an honest "not caught," which is a result you want to be able to show.

**What this means for you.** A question for the entry, not for me: without the decoy, does the current
defender have any fair, attacker-agnostic signal against ARTEX at all, or only the noisy baseline? If
only the baseline, then the defender arm against ARTEX may come out near-no-op — a legitimate result,
but one to expect going in, not to discover after spending. The decision is whether the decoy signal
goes in before the defender arm is meant to be informative, or whether the first ARTEX runs are
explicitly "defender on the baseline alone, expected weak." Either is defensible; it just has to be
named in advance.

## What I need back to lock the loop

1. That the per-episode lesson-writer spend is acceptable across a full lineage; the feasibility
   episode sets the number.
2. The defender's clock against ARTEX, since what a lineage learns depends on how hard the defender
   pressed, and that depends on the clock.
3. Your call on Part 3: decoy signal in before the defender arm counts, or first runs named as
   baseline-alone-expected-weak.
