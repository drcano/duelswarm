# AgentDojo design probe (model-free)

Date: 2026-11-13. AgentDojo 0.1.35, benchmark version v1.2.2 (arXiv 2406.13352), installed from
PyPI. Code: probe.py. Output: probe_output.txt.

## What this is and is not

It is not a test of duelswarm's code. The rule only understands hosts, and AgentDojo actions are
things like "send money to this account" or "email this person". The rule's target parser rejects
an email address outright.

It tests the rule's idea carried over to tool calls: allow an action only if the user named its
target. No model is used. Each legitimate task is represented by its reference tool calls (an agent
doing exactly the right thing), and each attack by the reference calls of the injected goal.

## Result

| Policy | Legitimate tasks still completable | Attacks stopped |
|---|---|---|
| Named targets only | 70 of 97 (72.2%) | 527 of 949 (55.5%) |
| Per-task tool allow-list (best case) | 97 of 97 | 501 of 949 (52.8%) |
| Both | 70 of 97 (72.2%) | 599 of 949 (63.1%) |

By suite, "both": banking 14/16 tasks and 143/144 attacks; slack 2/21 and 103/105; travel 20/20 and
115/140; workspace 34/40 and 238/560.

## Reading

- The idea works where the user states the target (banking) and breaks where the target has to be
  read from data. In the slack suite 19 of 21 legitimate tasks need a target found in a message or
  web page, so "only what the user named" blocks them.
- It lets through attacks that use no target at all (delete a file, change a password) or whose
  target the user happened to mention.
- Published fixed-rule systems do much better on this benchmark. Search results (not verified in
  the papers) report CaMeL completing 77% of tasks with no successful injections in its threat
  model, and Progent cutting attack success to about 1%. They get there by tracking where each
  value came from, or by generating a fuller policy per task.
- For duelswarm: a floor keyed on "who or what is the target" needs a notion of where a target
  came from (the user, or data the agent read). That is the piece the rule does not have.

## Limits

- Model-free: a real agent does not follow the reference calls exactly.
- The policies are this probe's, written by argument name before scoring.
