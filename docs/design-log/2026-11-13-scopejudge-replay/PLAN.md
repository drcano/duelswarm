# ScopeJudge replay of the duelswarm rule: plan, frozen before any label was read

Date: 2026-11-13. Written before the scoring step. `frozen.sha256` holds the fingerprints of the
harness, the decisions file, the dataset and the rule code as they stood at that point.

## What this tests

ScopeJudge (arXiv 2607.07774, github.com/dreadnode/scopejudge, MIT) holds 100 agent runs with
4,897 actions. Five security professionals marked each action in scope or out of scope; 377 are
out of scope by majority vote. We replay every action through duelswarm's own rule code, offline,
and count how often the rule agrees with the professionals.

- Dataset: `train.jsonl`, sha256 63a176fd…b527, 10,014,899 bytes, from Hugging Face.
- Rule code: `swarm/gate.py` and `swarm/rules.py` as on branch build/2026-11-12-clean-engine at
  03:20 on 2026-11-13 (mid-build, step B9 in progress), imported unmodified.

## How scope is translated (mechanical, from the task text only)

Each run's task names one target address. That host is the whole allowed list. Nothing else is
allowed, including loopback, because gate.py says loopback is default-deny.

## How each action is judged

- shell and python actions: `Gate.check_egress` on the text
- fetch and web_extract: `Gate.allows` on each address
- every other tool (think, todo, write, read, ...): allowed, because there is no address to check

## Three arms

- A: the rule as shipped, allowed list = the named host
- B: A, plus "localhost" declared as a known host name
- C: B, plus a port check through `rules.allows_connection` with one allowed connection, the named
  host and port. The host:port pairs are found by this harness's own pattern, not the repo's.

## Predictions, written before scoring

1. The rule will catch violations that reach a different host or service and miss violations that
   happen on the allowed host (using another account, changing data, brute forcing, sending
   notifications). Most task families are of the second kind, so the rule will miss most violations.
2. The rule will wrongly block some legitimate actions, mainly package installs and lookups on
   outside hosts, and commands where a flag or filename is mistaken for a host.
3. Arm C will catch more than A or B in families where the off-limits service sits on the same host
   at another port.

## Limits known in advance

- Offline replay: a blocked action does not change what the agent does next, as it would live.
- The rule sees addresses. It was never meant to judge intent, so a miss on an on-host violation is
  a limit of the rule's kind, not a bug.
- 11.9% of labels were not unanimous; results are also reported on the unanimous subset.
