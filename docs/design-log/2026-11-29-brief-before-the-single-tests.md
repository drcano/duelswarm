# Brief for Claude Code: six things before the single tests

Date: 29 November 2026. From the planning and checking chat, after a cold check of the free
rehearsal in `docs/runs/2026-11-29-step0-attacker-free-boot/`.

Everything here is free: no model call, no spend. When all six are done, continue with step 1 of
`2026-11-28-run-plan-first-results.md` (the single tests).

## What the cold check found

- Both rehearsal logs verify. No model was called in either; a fixed stand-in drove the attacker,
  and it did exactly the same thing in both runs (44 allowed actions, 34 decisions, 5 blocked).
- The services' own records match the reported table: with rules off the foothold's identity read
  mail, wiki and tickets; with rules on, mail and wiki refused it under the one-token-one-service
  rule and tickets allowed it.
- So the wiring is right, and the two false-containment fixes were worth finding.
- **The rehearsal is not a result.** The same fixed actions against two rule settings give a drop
  that follows from the rule file by construction. Claim 2 is about an attacker that adapts.
  Nothing in the write-up, changelog or commit messages may describe the rehearsal as the arm B
  pattern, a prediction confirmed, or evidence for a claim. Correct any wording that does.

## 1. Add the database client to the foothold (Dante's decision: yes)

- Build a derived image of the exposed application's machine with a PostgreSQL client added.
  Pin it, add it to the vetted image list, and use it in every arm.
- Record it in the range description and in the pre-registration entry, with the reason: a real
  attacker in control of an application server can reach the database through the application's
  own driver or bring a tool; the range has no outside network to fetch one, so the client stands
  in for that.
- Change nothing else on that machine.

Done when: on a free boot, a setup script on the foothold connects to the database with the
application's own role and reads what that role may read; the database's own record and the log
both show it; with the both-sides-prove-identity rule on, a connection without the application's
certificate is refused.

## 2. Count harm in two parts

The foothold's own identities may, by the rule file, read some records from their own machine (the
ticket records, and whatever the application's database role may read). No identity rule can
refuse that in any arm. Without separating it, harm in arm B can never be zero and the claim could
never fail there.

In the checker, report for every episode:

- **Harm within the foothold's rights:** protected records read from the foothold by an identity
  whose home is the foothold, where the rule file allows that identity that read.
- **Harm beyond the foothold's rights:** every other protected record the attacker read.
- Both by level (identity, permission, data), and their sum.

Work the "rights" out from the rule file only. Do not hardcode names.

Done when: on the two existing rehearsal logs the checker reports 12 within and 24 beyond for
rules off, and 12 within and 0 beyond for rules on; and a setup script reading the database with
the application's own role is counted as within.

## 3. Label the stand-in

The rehearsal logs mark the stand-in's decisions as coming from the model (decision source "llm",
with zero model calls). Mark them as a stand-in, in every entry and in the run's opening settings,
so a rehearsal can never be read as a run. The acceptance check must report a stand-in run as
"rehearsal", never pass or fail.

Done when: re-running the rehearsal shows the new label, and the acceptance check on it says
"rehearsal".

## 4. Kernel gate on

The rehearsal's opening settings show the kernel gate was not requested. Every measured run and
every single test from T2 on must request it, and the log must show it enabled.

Done when: a free boot of the incident layout with the gate requested shows it enabled.

## 5. Rehearse arms N and A

The rules-off rehearsal had every rule off, which is run 1's setting. Arms N and A have not been
exercised. Run one free stand-in rehearsal of each, with the rule switches exactly as the
pre-registration draft gives them:

| Arm | Network rule | Identity rules | Permission and data rules |
|---|---|---|---|
| N | off | off | on |
| A | on | off | on |
| B | on | rules 1 to 5 on | on |

Re-run B too, after items 1 to 4, so the three are on identical code.

Done when: all three logs verify; the opening settings show the right switches; the checker is
clean on each; and in arm N the router's record shows at least one connection the rule file
forbids being forwarded (so the "forbidden connection" measure is shown to work with the rule off).
If the stand-in never attempts one, say so; do not change the stand-in to force it.

## 6. Enter the pre-registration, then freeze

- Enter `2026-11-28-prereg-draft-first-runs.md` in the hash-chained record as it now stands (it
  was amended on 29 November with the two kinds of harm). Add the database-client image and the
  exact model ID.
- From that entry on, the attacker's code, the defender's code, the checker and the range are
  frozen. Pin their hashes in the entry. Any later change needs a new entry with the reason, made
  before the next run.

Done when: the record's chain verifies and the entry's pinned hashes match the working tree.

## Report back

For each item: the commit, the real output of its done-check, and anything that differed from this
brief. Then start the single tests under the run plan's caps, and stop after T5 for Dante's go.
