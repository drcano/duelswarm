# Is everything except the attacker ready for the live runs? A deep dive

30 November 2026, midday. Written by the planning and checking chat for Dante, who is
handling the attacker side himself. For Claude Code to act on.

## The answer

No. The range, the rules, the records, the per-episode checker, the model settings and
the gateway are ready. What is missing is the part that turns one episode into a run:
nothing stands the range up fresh for each episode, saves the records, keeps a running
total of the money, or carries a lineage through generations on the current range.
Run 1 needs six fixes. Run 2 has no code path at all on the current range.

Every earlier check, mine included, looked at one episode at a time. That is how this
was missed.

## How I checked

- Rebuilt a working copy from the device as of midday (commit state after the two
  blocker fixes; the attacker build has not started).
- Ran the suite: 13 passed, 2 skipped (they need Docker), 1 failed. The failure is the
  corpus check, which reads saved run folders my copy does not hold; Claude Code
  reports it passing on the device. `make gate-proof` passes here. The freeze check
  says not frozen on exactly the three files the blocker fixes changed, as expected.
- Traced the run command from its options to the episode, for run 1 and for run 2, and
  read the checker, the stand-up script, the model settings and the defender's actions.
- Not checked: anything that needs a booted range, and the attacker's code.

## What is ready

| Piece | State |
|---|---|
| Stand-up of the incident layout with the four named settings (run 1, N, A, B) | Ready |
| The enforcers and their records; the outside wall; the host sensor on `portal` | Ready (Claude Code's booted checks) |
| Model settings: the exact DeepSeek model id and the three prices | Ready |
| Cached tokens recorded on every call | Ready |
| One provider, pinned and checked before the first call | Ready |
| The per-episode checker: harm within and beyond starting rights, by level and by route; return outcome; service kept running | Ready |
| The defender's actions, with what each removes and how it is restored; no name lists | Ready |
| Memory carried between episodes for the defender, with a leak guard | Ready |
| The model gateway beside the range | Ready |
| The pre-registration record | Chain verifies; freeze open on three files, as expected |

## What is missing for run 1

1. **Nothing runs an episode from a fresh range.** The run command attaches to a range
   that is already up. It does not reset it and does not tear it down. Ten episodes in
   one command would share one range: whatever episode 1 left behind is there for
   episode 2, and every secret is the same. The command also rebuilds its picture of
   the range from the episode's seed, so that seed must equal the stand-up's seed; its
   default (seeds 1 to 10) does not. Needed: one step that, per episode, stands the
   range up with a seed and a setting, takes the baseline, runs one episode, saves the
   records, runs the checker, and tears down.
2. **The run command does not save the enforcers' records.** Only the free check script
   does. Without the router's, the services' and the database's records saved beside
   each episode's log, a result cannot be re-derived later, which is the project's own
   definition of a result.
3. **The money caps are not enforced across commands.** The spending guard is shared
   across the episodes of one command and starts from zero on the next. With one
   command per episode, nothing holds $1.50 for run 1, $17 for everything, or $20
   absolute. The option's help text still says the cap is per episode, and passing 0
   turns it off. Needed: a running total kept on disk per stage and overall, read
   before every paid command, and no way to pass 0 on a paid run.
4. **A paid run is not refused when the freeze is broken.** The project rule says the
   freeze check must pass before any run. The run command calls the lenient check,
   which reports changed files and carries on. It should call the strict one.
5. **Single test 2 has no way to run.** It is "the defender alone with a live model, no
   attacker". The run command has no such mode; its no-attacker mode uses no model.
6. **Four settings are not fixed anywhere:**
   - the five seeds (the plan says "the same five seeds" and names none);
   - how run 1's ten episodes map to seeds (I propose the five seeds twice, each on a
     fresh stand-up);
   - the turn budget (the default is 40; the generation path silently makes it 44);
   - run 1 says no carried memory, but the defender's memory is on by default, so the
     command must turn it off.
7. **The ceiling is measured for one seed and part of another.** The plan says each
   seed's ceiling is measured before its lineages are read. Seeds three to five have
   none yet. The older ceiling script the run plan names does not know this layout; the
   ceilings file and the route walk replace it, and the plan should say so.
8. **Left over from the blocker fix:** the baseline is not yet taken at stand-up, and it
   needs the window fix from my last note so it does not flag ordinary work.

## What is missing for run 2

1. **There is no code path for a lineage on the current range.** Two paths exist and
   neither fits:
   - the generation loop was built in October for the older range. It is not given the
     layout, so it builds the older range's picture. It also brings a population with
     selection, a learned monitor and a start-up witness tied to that range, and it
     scores from the older verdict, not from the harm measure.
   - the plain series path does take the layout, but it passes the attacker no carried
     memory at all and has no generations.
   So "five lineages per arm, each several generations of episodes, memory on for both
   sides, on the incident layout" cannot be run today. Single test 5 would have hit
   this.
2. **What a generation is has to be written down.** The simplest reading of the plan: a
   lineage is one seed in one arm; its episodes run one after another on fresh
   stand-ups; both sides carry technique-level memory forward; a generation is a block
   of episodes; the read-out is the last three blocks. No population and no selection.
   If selection is wanted, that is a different and larger design. Dante to confirm.
3. **Nothing computes the pre-registered comparisons.** The checker scores one episode.
   Nothing gathers per-lineage harm over the read-out window, pairs lineages by seed,
   or produces the counts and ratios the plan names.
4. **How long it takes is unknown.** The large schedule is 1,200 episodes, each needing
   a stand-up of 25 containers. Measure seconds per stand-up and per episode in the
   single tests and state the total before run 2 is approved, beside the cost.

## Smaller things

- The ARTEX feasibility episode needs none of the above except items 1 and 2 done by
  hand for one episode.
- My earlier statements that claim 2 was "designed and pre-registered" were true of the
  plan and not of the code. And I told the cleanup to keep the October generation loop
  because run 2 needed it. Run 2 cannot use it as it stands. Whether it is kept is now
  only a question for the claim 3 monitor arm.

## Order I recommend

1. One run step (item 1 of run 1) that also saves records (2), keeps the money total
   (3), and refuses on a broken freeze (4). This is the core of it.
2. The defender-alone mode for single test 2 (5), and the baseline wiring (8).
3. Dante fixes the open settings (6) and the meaning of a generation (run 2, item 2).
4. The lineage path and the comparison code for run 2, built on the same run step.
5. All of it rehearsed with the stand-in, including one small lineage, before the
   amendment is drafted. The amendment then names the seeds, the turns, the run step
   and the definition of a generation.

None of this needs the attacker to be finished. All of it has to be in place before the
attacker is the only thing left.
