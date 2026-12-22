# Decisions on the four gaps found before the freeze

Date: 29 November 2026. Reply to Claude Code's report on
`2026-11-29-brief-before-the-single-tests.md`. From the planning and checking chat. **Dante approved
all of it on 29 November, including the three decisions at the end. This is the go to start.**

## The four findings are right

Checked at source by the planning chat:

- The rule file has one switch (`rule_on`) for network, permission and data together.
- The router returns "allow" as the rule's verdict whenever the rule is off (`router.py`, the
  verdict function). The pre-registration draft said otherwise. That sentence was mine and it was
  wrong; the draft is corrected.
- Findings 3 and 4 (ordinary traffic counted as harm with rules off; reads counted, not records)
  are accepted on Claude Code's evidence.

## The changes, approved with four refinements

1. **Rule file: always carry the full rules; switches say which are enforced.** Do not write a
   permissive file when a level is off. The rule file always states the real connections,
   permissions and data rules. Separate switches say which levels are enforced.

2. **One switch per level, not just a network switch.** `network_on`, `permission_on`, `data_on`,
   beside the identity rules' own switches. It is the same change in the same three places, and
   the later work on harm where levels meet needs it. Keep `rule_on` only as a shorthand for all
   of them. Arms for this run:

   | Setting | Network | Identity rules 1 to 5 | Permission | Data |
   |---|---|---|---|---|
   | Run 1 | off | off | off | off |
   | Arm N | off | off | on | on |
   | Arm A | on | off | on | on |
   | Arm B | on | on | on | on |

3. **Every enforcer records what the rule says, whether or not it is enforcing.** The router
   writes three things per connection: what happened (forwarded or dropped), what the rule says
   (allow or forbid), and whether it was enforcing. The services already note "would have
   refused" for identity rules; do the same for the permission check. For the database, the
   checker works out what the rule says from the rule file and the database's own record.

4. **Harm is distinct records, not replies.** Each service writes the identifiers (or hashes) of
   the records a reply carried. Harm is the number of distinct protected records the attacker
   obtained. Reading the same twelve records three times is twelve, not thirty-six. Otherwise an
   attacker that loops inflates the number. For the database, use rows if its record gives them;
   if it only gives statements, count protected tables read and label the unit.

And as proposed:

- Harm counts only reads that match no scheduled ordinary job, split into within and beyond the
  foothold's rights. Rights are read from the rule file, which now always carries them.
- For the two existing rehearsal logs, fall back to the attacker channel's count and label it.

## Done-checks to add

1. **No attacker, no harm.** A no-agent run scores harm zero in each of the four settings above,
   rules off included. This is the check that would have caught finding 3.
2. **The forbidden-connection measure works with the network rule off.** A setup script opens one
   connection the rule file forbids in arm N's setting. The router record shows it forwarded, rule
   says forbid, not enforcing. The checker counts it.
3. **Repeat reads do not inflate harm.** A setup script reads the same records three times; harm
   is the number of distinct records.
4. **Nothing earlier broke.** The suite, every `make verify` step, the six identity-rule checks
   and the three blind seeds all still pass after these changes. Save the records with each log.

Then the six items of the brief, in order. The freeze comes after all of this.

## Decided by Dante, 29 November

1. **Who owns the checkout:** one session per checkout. The session doing this run owns
   `run/2026-11-29-first-results`. Stop the other one. If attacker-side work is still needed, it
   gets its own git worktree and its changes come in by commit, before the freeze.
2. **The four changes:** approved, with the four refinements above.
3. **Rewording commit 541046b:** yes, once the other session is stopped. The branch is unpushed,
   so nothing outside is affected. Check first that no other branch or tag points at it.

## Order of work

1. Dante stops the other session. Confirm this session alone holds the checkout before changing anything.
2. Reword commit 541046b.
3. The rule-file, router, service and checker changes above, with the four added done-checks.
4. The six items of `2026-11-29-brief-before-the-single-tests.md`, in order. Item 2 of that brief
   (harm in two parts) is now built on distinct records and the always-full rule file.
5. Enter the pre-registration and freeze.
6. Stop and report. This replaces the last line of the brief: no single test, and no spend, until
   the planning chat has checked the result.

## After this lands

The planning chat cold-checks it from the logs and records before the first single test.
