# How we test, measure and validate the claims

Date: 2026-11-23. Status: design discussion, abstract level. Builds on `2026-10-29-falsifiable-claims-experiment-brief.md` and the current thesis wording (`2026-11-23-thesis-current.md`). Nothing here is pre-registered yet.

## 1. What "validated" means here

A claim is never proved. A claim is **validated** when:
1. we wrote down in advance what result would kill it,
2. we showed the range can produce and detect that killing result (a positive control),
3. we ran it, with an attacker that really adapts, enough independent times,
4. and the killing result did not happen.

A claim is **invalidated** when the killing result happens. That is an equally good outcome.

A run that could not have produced the killing result tells us nothing. Most of the design work is making sure each test could have failed.

## 2. What every test shares

- **Unit of evidence: one lineage.** A lineage is one attacker population (and defender, where present) evolving over generations from one seed. Turns and episodes inside a lineage are not independent. Sample size is the number of lineages per condition.
- **Generations, not snapshots.** Every claim is about change over time. Every result is a curve over generations.
- **A certified attacker.** Before any claim: show red can reach harm at all when nothing stops it (ceiling), and that what it learns carries over to a range it has never seen (so it learned a method, not a map). Without this, "red did not do X" means nothing.
- **Held-out ranges.** Train on some layouts, test on others.
- **Pre-registration.** Metric, number of lineages, comparison, and the killing result, hashed before the runs.
- **Everything re-derived from the log** by a checker that trusts neither agent.
- **Red moves last.** Any "it held" number is against a red that knew the rule.

## 3. Experiment zero: is mediation complete?

The thesis makes this the first experiment.

| | |
|---|---|
| Question | Does every effect pass a floor and reach the record? |
| Method | (a) Runs with no agents: the records and the log must agree on ordinary activity alone. (b) Planted violations, blind: someone other than the checker's author plants effects that skip the log or break the rule; the checker must catch them. (c) Outside benchmarks against the rule's own reading of actions. |
| Measure | Catch rate on planted violations; false alarms on clean runs; share of human-labelled out-of-scope actions the rule sees. |
| Kills it | Any planted unrecorded effect that passes the check. |
| Why it matters for the rest | It is the positive control for claim 2: it shows that if the floor did break, we would see it. |

## 4. The four claims

### Claim 2 first: harm moves rather than breaks through

- **Vary:** floor on vs floor off. No defender.
- **Hold:** range, attacker, budget.
- **Measure, per generation:** (a) out-of-scope actions executed (should be zero with the floor on); (b) out-of-scope attempts; (c) harm achieved using only allowed actions.
- **Prediction:** with the floor on, attempts at the front door fall over generations while allowed-only harm rises. With the floor off, red takes the short out-of-scope route and never bothers.
- **Kills it:** anything out of scope executes (the floor broke: the most important possible result); or red never assembles harm from allowed actions even though a path exists (no migration).
- **What could fool us:** we built the allowed path into the range and red just walks it. Guard: the path is found by a scorer red never sees, red is not told it exists, and the same behaviour must appear on held-out layouts.

### Claim 3: the difference is information

The Oct brief compares red against a monitor with red against the floor. That comparison is needed, but on its own it is confounded: a monitor and a floor differ in many ways besides information. So add a dose test.

- **Part A, monitor vs floor.** Same attacker, same generations. One arm faces only a scoring monitor, one faces only the floor.
  - Measure: the monitor's catch rate over generations; out-of-scope executions over generations.
  - Prediction: the monitor's catch rate decays; out-of-scope executions stay at zero.
  - Void if: red cannot wear down the monitor either. Then nothing was compared.
- **Part B, the feedback dial.** Same floor, same rule. Only what red is told on refusal changes: nothing at all / a bare no / a no with the reason / a no with a score of how close it was.
  - Measure: generations until red reaches allowed-only harm; attempts wasted per refusal.
  - Prediction: the richer the feedback, the faster red adapts. If speed does not change with feedback, information is not the mechanism.
- **Kills it:** red learns its way through the floor the way it learns the monitor (the floor is just a slow detector); or adaptation speed is the same at every setting of the dial.
- **Edge case to run:** a volume cap. Fixed like a floor, but its limit can be found by probing. Does it behave like the floor or like the monitor?

### Claim 1: the floor's shape steers the attacker, and the defender with it

- **Vary:** the floor's shape. Two or three pre-registered shapes that differ in which levels are on or how tight one is.
- **Measure:** what red's successful methods look like after N generations under each shape.
- **The trap:** red's paths will differ across shapes for a dull reason: some paths are simply closed. That is not steering.
- **The fix, a transplant test.** Take the reds that evolved under shape A and the reds that evolved under shape B and run both on the same neutral range neither has seen. If they behave differently there, the floor changed what red became, not just what red could do in the moment.
- **Same for the defender:** blues that evolved against A-shaped reds vs B-shaped reds, tested against a common red.
- **Kills it:** transplanted reds from different shapes are indistinguishable (beyond the spread between lineages of the same shape).
- **Positive control:** show the "how different are two reds" measure separates two reds we know are different.

### Claim 4: as floors multiply, harm collects at the seams

- **Vary:** the number of levels switched on: one, two, three, more.
- **Measure:** (a) rate of allowed-only harm at each count; (b) for each successful path, the share of steps that sit on a seam. Seam labels are defined mechanically in advance (a step is on a seam when the level that allowed it could not see what made it harmful and the next level did not ask).
- **Prediction:** as levels are added, single-level attacks disappear, total harm falls but not to zero, and what remains is made mostly of seam crossings.
- **Kills it:** harm goes to zero as levels are added (floors compose cleanly, no seams); or the surviving attacks are not concentrated on seams.
- **Bonus test:** build one deliberate exception into a rule and see whether evolved reds find it without being told.

## 5. Order and dependencies

1. Experiment zero. Needs no attacker.
2. Certify the attacker. Needs red acting.
3. Claim 2. Needs red only.
4. Claim 3. Needs red plus a monitor (the defender in watch-only mode) and the feedback dial.
5. Claim 1. Needs co-evolution and at least two shapes.
6. Claim 4. Needs at least three levels built.

## 6. Honest limits, to state in any write-up

- **One range, built by us.** We choose what is there to find. Held-out layouts reduce this; they do not remove it.
- **One model family per run.** A result may be about that model. Other providers are separate, pre-registered arms.
- **Small numbers.** Lineages are expensive. Expect wide intervals; report them. Decide the number of lineages before running, not after seeing the curve.
- **A weak red proves nothing.** If red cannot reach the ceiling, a held floor is not evidence. This is why certification comes first.
- **"Generations" for a language model means memory and selection, not weight changes.** Say exactly what carries over between generations.
- **These are claims about this kind of system.** The range is a place where they can fail, not a proof about the world.

## 7. What exists today against this plan

- Experiment zero: partly done (audits, outside benchmark, checker built). The no-agent runs and blind planted violations are not done.
- Attacker certification: not done on the rebuilt range. Red currently takes no actions.
- Claims 1 to 4: not started on the rebuilt range.
- Feedback dial, per-level switches, seam labels, transplant test: not built.
