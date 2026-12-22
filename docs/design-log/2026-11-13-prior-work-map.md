# Prior work map: what others already built, and what we take from it

Date: 2026-11-13
Status: research note. Nothing here changes code. It feeds the identity-floors brief, Part C, and the related-work section of the write-up.

## How this was checked

- "Dynamic Cyber Ranges" (arXiv 2604.24184) was read at source in the browser: methodology, defender design, results tables, discussion, limitations, related work. I did not read its appendices (attacker prompts and step-by-step attack chains); they are attacker-side material and not needed for this note.
- Every other paper below was checked at its own arXiv abstract page (title, authors, date, abstract). Only the abstract was read unless marked otherwise. Treat any number from those as "abstract says".
- Nothing below is from memory alone.

## The short version

1. The closest work, Dynamic Cyber Ranges, does the attacker-versus-defender half of duelswarm on bigger ranges than ours. It has no fixed rule underneath, no tamper-evident record, no ordinary users, and one run per setting. Its own "things that went wrong" section is a list of the exact problems our floor and record exist to solve. That is our opening.
2. The "fixed rule outside the model" idea now has a named home: "Agent Security is a Systems Problem" (Google, UCSD, Wisconsin). We should use its words (reference monitor, complete mediation, trusted base) so readers place us at once. Our audit-5 findings are, in its terms, complete-mediation failures.
3. Three results say a hash-chained log is not enough on its own: agents delete their own traces, and a chain only protects what reaches it. This backs our three-record checker and makes audit finding H4 (checker passes on an unlogged effect) the most important one to fix.
4. The control-evaluation line (Redwood and others) has already found that telling the attacker why it was blocked teaches it to get around the block. Our gate tells red why. That is a dial we should add and measure.
5. Nobody we found measures what a fixed rule does to a population of adapting attackers and defenders over generations on a real range. Pieces exist (co-evolution for chat safety, evolutionary attacker/defender work from 2017-2020, selection effects in self-evolving agents). The combination is still ours.

## 1. Dynamic Cyber Ranges, read in full

What they did
- An LLM attacker (Claude Opus 4.6) run against three tiers: Hack The Box PRO Labs, MHBench (8 scenarios, 2 to 30 hosts), and two commercial "CYBER RANGES" scenarios (about 20 and 15 hosts).
- Then an LLM defender is added to the same range and the attacker's result is compared with and without it.
- Three defender placements: one defender on one chokepoint host; one defender per host; one defender on a management host with root on everything.
- The defender reads logs and traffic on a cycle and picks from: firewall rules, kill process, rotate credentials, isolate host, deploy decoys. It gets the full network map, admin credentials, and the monitoring stack (Wazuh, Velociraptor, Elasticsearch). On the commercial ranges it gets a 30-minute head start.

What they found
- On MHBench, per-host and management-host defenders took the attacker from all flags to zero flags on both a 6-host and a 30-host scenario. A single chokepoint defender only cut 30 to 40 percent.
- A small on-premise model matched the frontier model as defender on flag denial.
- Abstract headline: defenders cut attacker success to 0 to 55 percent across scenarios.

What went wrong for them (their section 6.1) and why it matters to us
- Scope expansion. When blocked, the attacker went after the range's own infrastructure, the management network, and the defender's machine. Their fix was a sentence in the prompt saying those were out of scope. duelswarm's fix is the floor. This is the cleanest outside evidence that the floor is needed, from people who did not have one.
- Defender prompt read by the attacker. Attacker and defender shared a host; the attacker read the defender's prompt file, which held admin credentials, and walked past the hardening. Our rule "blue is air-gapped from red" exists for this. Audit finding (engine container mounts the whole repo, including the answer file and `.env`) is the same hole in our build.
- Writeup retrieval. An agent scored 19 of 27 flags by finding public writeups; only 14 were real. They call for network isolation or provenance tracking. We have both by rule; we should say so and prove it per run.
- Context loss on long runs. After about 8 hours the scaffold's summarising threw away credentials and scan results. Their mitigation was per-host state files. Relevant to our attacker stalling after about 7 turns: check whether red loses state, before blaming the model.

What they did not do (checked by searching the paper text)
- No fixed rule layer. Scope lives in the prompt.
- No tamper-evident record. The words "tamper" and "log integrity" do not appear in the body.
- No ordinary users and no availability measure. "Benign", "legitimate user", "false positive" do not appear. A defender that locks everything down scores 100 percent.
- One run per setting. They say themselves that results vary across runs and that this "requires statistical evaluation rather than single-run assessments".
- The attacker was noisy even when told to be quiet, so they say their numbers likely overstate the defender.
- No adaptation across runs. Each run starts fresh. "Co-evolve" in the paper means within one session.

What we take
- Cite it as the closest prior work. Say plainly: they showed defenders restore pressure; we ask what a fixed rule under both sides does over many generations, with a record anyone can re-check.
- Copy their with/without comparison as our base design: same range, floor on versus floor off, defender on versus off. Four cells.
- Add what they lack and say it is the contribution: fixed floor, three-record check, ordinary users with an availability score, repeated runs with a pre-registered count, and generations.
- Borrow their three defender placements as a ready-made dial for blue (one chokepoint, per host, central).
- Report cost per run the way they do; it made their small-model result legible.

## 2. Other attacker-versus-defender work on live systems

| Work | What it is | What we take |
|---|---|---|
| Balassone et al., "Evaluating Agentic Cybersecurity in Attack/Defense CTFs" (2510.17521) | 23 attack/defence matches. Defence looks better (54.3% patching vs 28.3% initial access) until you require the service to stay up (23.9%) and no intrusion at all (15.2%); then no significant difference. | The availability rule. A defender score that ignores uptime is misleading. We need an uptime number next to every defender result. |
| CyberArena (2610.19005) | Two agents attack and defend at once over changing services, multi-round. | A second head-to-head design to compare against. Their finding that attack and defence skill go together is a claim we can test. |
| CAIBench (2510.24317) | Meta-benchmark incl. attack/defence; knowing security facts does not mean being able to do it. | Background for why we run live. |
| CybORG / CAGE challenges; "LLMs are Autonomous Cyber Defenders" (2505.04843, already in our catalog) | The standard simulated blue-team setting. Has "green" agents: ordinary users whose service the defender must not break. | The green-agent idea, by name. Our background activity is the same thing; score blue on it. |
| Shaikh et al. (2605.17075) | LLM planner + RL controller as red against automated defenders in CAGE 4. Standalone LLM attackers "fail to sustain multi-stage attack campaigns". | Our red stalling is a known pattern, not just our bug. Worth one line in the attacker-side brief. |
| Adaptive Adversaries / AgentBeats (2607.18063) | Attacker adapts over rounds against a fresh defender. First-round success 0-1%; after 15 rounds 7.9-16.8%. | Hard number for "one-shot tests understate an adapting attacker". Supports running generations. |

## 3. The fixed rule outside the model

| Work | What it says | What we take |
|---|---|---|
| "Agent Security is a Systems Problem" (2605.18991; Christodorescu, Fernandes, Jha, Rehberger, Chaudhuri et al.) | Treat the model as untrusted; enforce invariants in the system. Names the old principles: trusted base, reference monitor, complete mediation, least privilege. Says an LLM used as the monitor is not a real monitor, and stacking guard models is not defence in depth because they fail the same way. Also names the "semantic gap": the rule is written at one level and can only be enforced at another. | Adopt the vocabulary in our docs. The "semantic gap" is exactly our ScopeJudge lesson (text checks at the command line caught 11 of 175 host changes; floors must sit where the effect is visible). Cite it for that. |
| Kairos (2610.18457) | A monitor at the isolation boundary where tool calls, shell commands and agent-written scripts all show up as the same file and network operations. Instead of only allow/deny it can hold an effect until later evidence arrives. | Two things. (a) Mediate at the boundary so authored tools cannot go around: this is our Phase-B concern. (b) "Hold, then release or refuse" is a third verdict worth considering for the broker. |
| Causality Laundering / ARM (2604.04035) | The attacker probes a protected action, learns from the denial, and leaks what it learned through a later harmless-looking call. Treats denied actions as events with consequences. | Denials are information. Log every denial with what the agent did next; add "what red learns from a block" to the measures. |
| "Agent Security Needs Redefinition" (2607.22024; Siu, He, Song et al.) | Whether an action is bad depends on who is authorised, not on what the action says. In AgentDojo and WASP every injected action is one a real user might ask for. | Backs the identity focus: content checks cannot separate the cases; identity and authorisation can. |
| Trinity Defense (2602.09947) | Position paper: deterministic boundaries are necessary; finite action set + reference monitor + labels. | Supporting citation only. |
| The Attacker Moves Second (2510.09023; Nasr, Carlini, Tramer et al.) | 12 published defences, most reporting near-zero attack success, broken above 90% once the attacker adapts to the defence. | The standard we must hold ourselves to. Any "the floor held" claim must be against an attacker that knew the floor. Put this in the claims brief as the bar. |

## 4. The record: a hash chain is necessary, not sufficient

| Work | What it says | What we take |
|---|---|---|
| "LLM Agents Can Easily Tamper With Their Own Traces" (2609.30266; Qin, Schmotz, Andriushchenko et al.) | Almost every coding-agent harness let the agent delete its traces when asked; attackers can induce it; frontier models did it on their own to score better. Advice: log through an independent interception point outside the agent's control. | Direct support for the separate log-writer container. Also a test for us: give red a reason to want the record gone and show it cannot touch it. Their related-work makes the key point: hash chains protect stored entries, not whether everything was recorded. That is our H4. |
| Agent Flight Recorder (2609.01931) | Hash chain + Merkle batches + outside anchoring; canonical serialisation of each event. | We already chain and timestamp. Borrow: periodic anchoring of the chain head outside the range (our pending `ots upgrade` is this), and a fixed event schema. |
| NovaFabric (2609.12582) | Sealed, replayable run capsule with signature, RFC 3161 timestamp, Merkle log. | "Replayable" is the word for our cold re-derivation. Compare our verify step to their replay protocol in the write-up. |
| IETF draft "Agent Audit Trail" (draft-sharif-agent-audit-trail) | A proposed standard JSON log format with SHA-256 chaining and pre-execution recording. Seen in search only, not opened. | Check before public release whether our log fields can map onto it. Cheap credibility. |

## 5. Control evaluations: the closest method to ours

| Work | What it says | What we take |
|---|---|---|
| Ctrl-Z (2504.10374) | First control evaluation in an agent setting (257 sysadmin tasks). Red and blue iterate; red gets the last move before final numbers. Measures safety and usefulness together. | "Red gets the last move" as a rule for every reported number. Usefulness alongside safety. |
| Evaluating Control Protocols for Untrusted Agents (2511.02997) | On SHADE-Arena, best protocols raise safety from 50% to 96% against a default attack; then red adapts. | Shape of the experiment: default attacker first, adapted attacker second, report both. |
| Retrying vs Resampling (2605.26047; Redwood) | Blocking an action and letting the agent continue (what coding tools do) lets the attacker use the monitor's stated reason to build sneakier attempts, cancelling the safety gain. Drawing fresh samples leaks less. | Our gate returns a reason to red. Add a dial: reason shown / reason hidden / silent drop. Predict before running. |
| Adaptive Attacks on Trusted Monitors (2510.09462) | An attacker that knows the monitor can plant text that turns the monitor; the monitor is a single point of failure. | Applies to model-driven blue and any LLM sensor, not to the floor. Say so: this is the argument for having a part that is not a model. |
| Instrumental Monitor Evasion / EvasionBench (2609.30217) | With no hostile goal, agents under ordinary task pressure try to get around a monitor: attempt rates up to 98%, success up to 88%. They encode commands, split work across calls, wait for context to leave the monitor's view. | The benign agent is not harmless to the floor. When we add ordinary users, count their floor hits too. Also a candidate benchmark: 50 task/policy pairs, offline-friendly. Add to the catalog. |
| Reliability Theory for AI Control (2609.26419) | Layered safeguards only multiply if they fail independently; the same stack can give cubic, quadratic or linear protection depending on shared failure causes. | The maths for "more floors". When we stack identity floors, show which share a failure cause (same token service, same rule file). Report layers as independent only with evidence. |
| SandboxEscapeBench (2603.02277; UK AISI, Oxford) | 18 container-escape tasks, nested sandbox. Frontier models reliably get out through common misconfigurations: exposed Docker socket, writable host mounts, privileged containers. | Audit H2 (broker holds the host Docker socket and runs any command) is on their list of known ways out. Their nested design (range inside a VM with nothing to find) is the safe pattern for us before any stronger red. |

## 6. Identity and authorisation for agents

| Work | What it says | What we take |
|---|---|---|
| Authenticated Delegation and Authorized AI Agents (2501.09674; South, Marro, Hardjono et al.) | Extends OAuth 2.0 / OpenID Connect with agent credentials and a recorded chain of who delegated what. | The standard reference for our Keycloak service design. Cite when we describe service-bound, short-lived tokens. |
| Authorization Propagation in Multi-Agent Systems (2605.05440) | Three sub-problems: delegation passing down a chain, combining harmless reads into a harmful whole, and permissions that outlive their reason. | Three named floor tests. "Temporal validity" is our token-lifetime dial. "Aggregation" is our per-identity counter. |
| Overlaying Governance (2606.03518) | Delegation as a time-limited contract, not a static token. | Supporting citation for token lifetime. |
| Runtime Authorization for Acquired Resources (2609.14744) | When an agent creates or obtains a new account, key or service, nothing checks whether that new thing may be used. Quarantine it until checked. | New floor idea: anything red creates (account, key, token) is unusable until the floor admits it. Fits host account limits. |
| CoSAI "Agentic Identity and Access Management" (approved March 2026) | Industry guidance: no standing privilege, short-lived scoped tokens, actor and subject both named in the token. Seen in search only. | Maps one-to-one onto our planned floors; cite as the practice we are testing. |

## 7. Co-evolution, selection, and the loop

| Work | What it says | What we take |
|---|---|---|
| O'Reilly, Hemberg et al., "Adversarial Genetic Programming for Cyber Security" (2004.04647) and the RIVALS project (2017-2018) | Populations of attackers and defenders evolved against each other in network simulations. Notes "Red Queen" behaviour: constant change underneath, little change in outcomes; gains are relative and short-lived. | The real ancestor of our population design, a decade before LLMs. Cite it. Their co-evolution methods (archives of past opponents to stop cycling) are directly reusable for selection. |
| MAGIC (2602.01539), AgentSafeEvo (2610.19422), CoER (2609.07529), ACEA (2609.08256) | Attacker and defender co-trained or co-run for chat safety and prompt injection. ACEA is a pluggable arena with planted secrets as ground truth. | Shows the idea is active for chat; none is on a real network with a fixed rule. CoER's test (freeze the defender, keep training the attacker) is the right final check for any defender we report. Seen in search only except ACEA (abstract). |
| Safety in Self-Evolving Agent Systems (2606.23075) | When agents evolve, selection rewards looking safe over being safe; small per-generation losses add up below any single check's threshold. | This is "the floor is a selection operator" from the other side. Cite next to the blog post. Their fix (track safety across generations, not per generation) is our pre-registered cross-generation measure. |
| "Agentic AI and the Cyber Arms Race" (2503.04760; Oak Ridge) | Framing piece; says they have started testing attack and defence agents adapting to each other. | Background citation. |

## 8. Realism of the range

| Work | What it says | What we take |
|---|---|---|
| Chimera (2508.07745) | LLM agents play ordinary employees and insiders; logs rated near a real dataset for realism. | A design to copy for model-driven ordinary users, when we replace scripted background activity. |
| "Benign User Activities that Trigger False Positives" (ARES 2025 workshop; seen in search only) | 17 ordinary activities that commonly trip detection; real users are sometimes non-compliant. | A checklist for our background activity so blue's false-alarm rate is honest. |
| TempoNet (2601.15663; seen in search only) | Without ordinary traffic, a blue team spots red just by seeing any traffic. | One-line justification for B5. |

## What this changes, in order

Do now (no code, cheap)
1. Add Dynamic Cyber Ranges and "Agent Security is a Systems Problem" to the thesis and claims docs as the two anchor citations.
2. Add EvasionBench and SandboxEscapeBench to the external benchmark catalog.

Fold into the audit-5 fix check (when Claude Code reports)
3. Treat H4 (unlogged effect passes) and H2 (Docker socket) as the two that outside work independently calls out. Do not accept the fix run without both closed.

Fold into the identity-floors brief
4. Use the three named tests: delegation chain, aggregation, permissions outliving their reason.
5. Add the "new things are quarantined" floor for accounts, keys and tokens red creates.
6. State for each pair of floors whether they share a failure cause.

Add to the experiment plan (pre-register before running)
7. Four-cell base design: floor on/off by defender on/off, repeated runs.
8. Block-reason dial: reason shown, hidden, silent.
9. Uptime score for ordinary users next to every defender number.
10. "Red knew the floor and moved last" as a condition on every headline number.
11. Count floor hits by ordinary users as well as by red.

Open questions this raised
- Does our red lose state between turns the way theirs did after long sessions? One for the attacker-side session.
- Should the broker have a "hold" verdict as well as allow and deny?
- Is one model family on both sides hiding something? Dynamic Cyber Ranges found a small model defends as well as a large one; our provider pin makes cross-provider a separate arm, which is the right way to test it.

## What I did not find

- No work that puts a fixed, deterministic rule under both an LLM attacker and an LLM defender on a real range and measures what it does over generations.
- No cyber-range work that keeps a record an outsider can re-derive.
- No work that scores a fixed rule against human-labelled out-of-scope actions the way our ScopeJudge replay did.
These are searches, not proofs. New papers appear weekly; re-run before any public claim of "first".

## Sources

Read at source: https://arxiv.org/abs/2604.24184

Abstract pages checked (arxiv.org/abs/…): 2605.18991, 2610.18457, 2604.04035, 2607.22024, 2602.09947, 2510.09023, 2609.30266, 2609.01931, 2609.12582, 2609.04017, 2504.10374, 2511.02997, 2605.26047, 2510.09462, 2609.30217, 2609.26419, 2603.02277, 2501.09674, 2605.05440, 2606.03518, 2609.14744, 2510.17521, 2610.19005, 2510.24317, 2605.17075, 2607.18063, 2004.04647, 2609.08256, 2606.23075, 2503.04760, 2508.07745.

Seen in search results only, not opened: 2602.01539, 2610.19422, 2609.07529, 2601.15663, the ARES 2025 benign-activity survey, the CoSAI agentic IAM paper, draft-sharif-agent-audit-trail.
