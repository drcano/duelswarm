# The thesis behind duelswarm (current wording)

Date saved: 2026-11-23. Author: Dante. Pasted into the planning chat on this date as the current statement.
This wording supersedes `2026-10-23-thesis.md`. The main change: complete mediation is no longer treated as settled by construction. Testing it is the first experiment.

## Thesis

You cannot read an autonomous agent's intent from the outside. Rice's theorem is the formal version: no checker can decide, for every program, what that program will do. Attribution is no easier; an action rarely tells you who, or what, is behind it. In a world of autonomous AI agents this becomes the whole problem, because that world is liquid. Both sides adapt. The attacker learns from the defender and the defender learns from the attacker, each one's moves changing what the other becomes. My bet is that in that world no detector keeps a lasting edge, because a detector is a model of the attacker, and the attacker can model it back.

A deterministic floor sidesteps both problems. It does not try to decide what an agent will do or why. It decides something much smaller that can actually be decided: whether this action, right now, touches something in scope. Together with a tamper-evident log of everything that happened, it is the one part of the system that does not learn and has no judgment to fool. Everything above it can be liquid: the attacker, the defender, the terrain, the strategy, the monitors.

A floor can be adapted around, not through. An attacker that studies it learns only that the front door is shut, which moves the fight to two places: a flaw in how the floor is built, and a chain of small allowed actions that add up to something the floor was never meant to permit. A correct floor does not make you safe. It changes where the danger lives.

## Hypothesis

The floor's guarantee is simple to state: nothing out of scope executes wherever the floor sees and correctly reads every action. That guarantee is settled by construction only if mediation is complete, and completeness cannot be assumed. It has to be tested: by tracing every path to an effect, by attacking the floor's own parsing, and by checking the record against an independent witness, such as the kernel's own log of connections. That test is the first experiment, not a footnote to it.

Above that guarantee are four claims about what a fixed floor does to the adaptive game played on top of it. Each one is open, and each one can fail:

1. The floor's shape steers the attacker. Change which actions are allowed, and you change what the attacker evolves into, and the defender with it.
2. Under constant pressure, harm moves rather than breaks through. The attacker stops trying the front door and assembles its attack from actions the floor allows.
3. The difference is information. A monitor that scores suspicion gives the attacker something to climb. The floor is built to give back one bit per attempt, in scope or not, and no direction toward a catastrophic combination. Whether that holds in practice is part of the test.
4. As floors multiply, harm collects at the seams. A real attack becomes a chain of individually allowed crossings between floors that no single floor sees whole.

## Goal

A sandboxed range where an attacker and a defender, both adaptive language models with memory, choose their own actions and genuinely change each other over time, with everything they do passing through the floor and onto the log. Every statement the range makes is one of three things: re-derivable from the log, a design guarantee stated with its conditions, or labeled as pending. The range exists to watch what a fixed floor does to an adaptive attacker and defender, and to find where the harm goes once it can no longer go through the front door. The aim is not to show that the floor wins. It is to build the one place where these claims can be proven wrong.

## Status against this thesis, 23 November 2026 (planner's note, not part of the thesis)

The first experiment (is mediation complete?), by its three named tests:

| Test | What has been done | Result so far |
|---|---|---|
| Trace every path to an effect | Audits 5 and 5b; the cold check of the fixes | Not complete. One open path: a request the caller labels "setup" skips the rule check at the broker. Kernel gate is off in the current layout. |
| Attack the floor's own parsing | ScopeJudge replay against human-labelled out-of-scope actions | The rule caught 52 of 377. Two parser faults found. Text checks at the command line do not see most host-level effects. |
| Check the record against an independent witness | Three-record checker (router, login service, database vs the log) | Built and now fails on an unrecorded action. Has only run against an idle attacker. Syscall sensor was down in the last run. |

The four claims: none tested on the rebuilt range. All four need an attacker that acts and adapts on its own; in the last run it took no actions. Claim 4 additionally needs more than one floor.
