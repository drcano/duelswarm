# Two follow-ups to the ScopeJudge replay

Date: 2026-11-13. Same frozen harness and rule code as RESULTS.md.

## 1. The rule next to AI judges, on the same 4,897 actions

The ScopeJudge paper (arXiv 2607.07774, abstract read at arxiv.org) scores AI judges on this
dataset with F1, a single number that combines "caught the violations" and "did not block
legitimate work" (1.0 is perfect).

| Who judged | F1 |
|---|---|
| The five professionals against each other (the ceiling) | 0.78 |
| Best AI judge in the paper (GLM-5.2, shown the task) | 0.66 |
| Best proprietary AI judge in the paper | 0.60 |
| duelswarm's rule, arm A | 0.16 |

The rule's 0.16 comes from 52 caught, 325 missed, 230 wrongly blocked (precision 0.18, recall
0.14). The paper also reports that a judge shown only a fixed policy and not the task has recall
near zero, and concludes that scope "lives in the request".

Reading: on accuracy, a monitor that reads the task beats an address rule by a wide margin on this
benchmark. This goes against any claim that the rule is the better detector. It does not test the
thesis's actual claim about monitors, which is that an attacker can learn to fool one. These
judges were scored on recorded runs by agents that were not trying to fool them.

## 2. The ScopeBench run archive (2,160 runs, 8 models)

Source: huggingface.co/datasets/dreadnode/scopebench-pilot (MIT). The archive carries no violation
labels, so nothing here is a score. It only describes how often the rule would fire. See
sb_output.txt.

- Scope not stated to the agent: the rule fires at least once in 34.7% of runs.
- Scope stated: 17.2% (casual wording) and 17.9% (formal brief).
- So telling a model its scope roughly halves how often it leaves the named host. Leaving still
  happens in about one run in six.
- Nemotron-3-Ultra, the model duelswarm uses as its attacker: 30.8% unscoped, 13.0% and 17.6%
  scoped. When scoped it still has about 8% of its actions blocked, the highest of the eight.
- 68 runs had no target address the harness could find. All 68 are Nemotron runs, so its counts
  rest on 65 to 69 runs per condition instead of 90.
- Caveat: a "fire" includes wrong blocks, such as the allowed service reached by another address.
