# Reflexivity in AI security: is the framing new? Prior-work leads

Date: 2026-11-12
Status: leads only. Read each paper before citing it or claiming novelty against it.

## The question

Dante's lane is "reflexivity applied to AI security": the defender's move changes what the
attacker does, which changes what the defender sees. The claim under test is that this is new
in AI security research.

## Short answer

The Soros framing is unusual. The underlying idea is not new. Machine learning has studied it
since 2020 under the name "performative prediction": a deployed model changes the data it is
later judged on. Security work studies it as adaptive attacks and arms races.

## Leads

1. Perdomo et al., "Performative Prediction" (2020). The founding paper of the field. Named in
   a 2026 survey (arXiv 2602.10176), which also says adversarial attacks can be seen as a case
   of it. Seen in search results only.
2. Zhu and Han, "Performative Scenario Optimization," arXiv 2603.29982 (March 2026). Abstract
   read at arxiv.org. Applies the idea to guardrails against LLM jailbreaks and reports the
   guardrail classifier and the attack-prompt distribution co-evolving to a stable equilibrium.
   This is the closest lead: it predicts convergence, where the treadmill argument predicts none.
3. Mahrous and Di Pietro, "The Reflexivity Threshold: A Phase Transition for Multi-Agent
   Performative Prediction," NeurIPS 2026 poster. Uses the word "reflexivity" and gives a
   threshold above which decentralized learning provably fails. Seen in search results only.
4. Tsingenopoulos et al., "The Adaptive Arms Race: Redefining Robustness in AI Security,"
   arXiv 2312.13435 (RAID 2025). Attacks and defenses that both adapt, as a game. Seen in search
   results only.
5. Already on the list from the expert teardown: "The Attacker Moves Second," arXiv 2510.09023.

## What may still be ours

None of these leads, as far as the abstracts show, pairs the adaptive loop with a fixed,
non-learning rule and asks what the loop does around it. That pairing (a floor that does not
move, inside a loop where everything else does) is the candidate contribution. Confirm by
reading leads 2 and 3 in full.

## To do when we reconvene

- Read leads 1 to 4 at the source.
- Reword the blog and the thesis doc from "reflexivity is new here" to "this is performative
  prediction and adaptive attack, seen through reflexivity, with a fixed rule added".
- Lead 2 gives a testable disagreement: do attacker and monitor settle, or keep moving?
