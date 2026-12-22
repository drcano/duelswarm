# Catch-up and status, 23 November 2026

Covers 14 to 23 November. Two parts: what changed outside, and where the build stands.

## How this was checked

- Read at source in the browser: the FBI FLASH (pages 1 to 5 of 13), the Dark Reading article, Google's threat tracker (summary and the agent-framework section), the AWS post (intro and "what this means for defenders"), and the arXiv abstract for the Authorization Drift paper.
- Repo state read from the device: branch pointer, commit history, changelog, the validation run's README and logs. I re-verified the run log's hash chain with my own checker and tallied entries by type. I did not read attacker commands.
- Marked "search only" where I did not open the source.

## Part 1. What changed outside

### The agent attack frameworks went mainstream in ten days

- **FBI FLASH, 13 Nov.** ARTEX used since at least August across ten sectors, legal included. Some intrusions went from first targeting to privileged access in under three hours. Over 1,600 exposed consoles in early November. No model ships with it; attacker instances mostly ran DeepSeek models, chosen for capability, low cost, and "lack of observable guardrails when framed for penetration testing."
  - **Correction to my 14 Nov summary:** the ConnectWise case is "attempted sign-ins to more than 2,250 downstream tenants", not access to them. The fetch tool's account overstated it.
  - Not yet re-read at source: the mitigations pages. My 14 Nov mapping of FBI recommendations to our floors still rests on the fetch account.
- **Dark Reading, 12 Nov** (now read at source). The "front door" quote in full: ARTEX "has no lateral movement, no Active Directory testing, and no view inside. Defenders can see their whole environment and test it continuously with the same speed and autonomy, under guardrails no one can switch off." A second source in the piece says the agents were loud and were seen at once wherever there was visibility.
- **Google threat tracker, 16 Nov.** Names four frameworks in live use: ARTEX, CAIRN, CyberStrikeAI, PentAGI. New this quarter: agents that compare a software patch with the old version and build a working exploit with no person involved. Mandiant released a hardening guide aimed at the speed gap.
- **AWS, 13 Nov.** Amazon's decoy sensors, set up to look like LLM APIs, received attacker agents' own campaign records for a month. Largest campaign: stealing AI model keys, with stolen keys paying for the model calls that hunt for more keys. AWS's verdict: "None of the techniques in these campaigns were new. What AI agents change is the speed and persistence of the attacker."
- **Spread** (search only): one researcher counts exposed consoles rising from about 1,460 on 4 Nov to about 3,900 on 21 Nov. Talos lists renamed forks; name-based detection misses them.

### Research

- **Authorization Drift in LLM Agents (arXiv 2611.09113, 6 Nov).** 648 tasks, each with a compliant path and a tempting unauthorised shortcut, no attacker involved. 13 models, 25,207 runs. More capable models drift more: frontier models overstep in 43 to 61 percent of runs. 86 percent of tasks have a clean path, so the drift is avoidable. Most drift is collecting more data than needed, early.
- (Search only) National Academies rapid consultation, June 2026: "no widely accepted benchmarks for assessing offensive or defensive performance." A news report says a GAO report on 20 Nov says the same about tools meant to stop AI attacks; I could not find that report at gao.gov and have not confirmed it.

### What this means for duelswarm

1. **The pitch got easier.** Three weeks ago "LLM attacker on a real network" needed explaining. Now the FBI, Google and AWS have all described it. duelswarm is a place to test defences against exactly this, safely.
2. **"Guardrails no one can switch off" is our floor, said by a practitioner.** Use the line (with credit) in the write-up.
3. **Speed is the measure.** FBI, Google and AWS all say the techniques are old and the speed is new. Add time-to-first-effective-response for blue. The floor's response time is zero; that is its argument.
4. **The real tool stops at the front door; ours does not.** Our range tests what happens after entry (identity, lateral movement, data). That is the part the field tools do not yet do well, so it is where a testbed is ahead of the threat rather than behind it.
5. **Decoy model endpoints are a real defensive move.** AWS learned everything from one. Add "fake LLM API" to the parked deception actions for blue.
6. **Ordinary agents overstep too.** The drift paper is the benign-side twin of ScopeJudge. Count floor hits by the ordinary-user agents, and add the benchmark to the catalog.
7. **Model choice is an attacker decision.** Attackers pick models with no refusals. Supports a local-model arm as its own pre-registered experiment.

## Part 2. Where the build stands

### What landed while you were away

Claude Code ran the audit-5 fix brief on 13 Nov, the same afternoon. Branch `fix/2026-11-13-audit-5`, 14 commits, tag `before-audit-5-fixes`. Nothing pushed. No commits since.

Its own report (changelog):
- All five High findings fixed: the broker now checks the rule for agent actions and refuses when context is missing or the rule file is unreadable; it runs only a short list of docker subcommands; the checker fails on an unrecorded action; the router records what it actually saw forwarded.
- Mediums fixed except: the kernel gate cannot run in the new layout (left off, documented); log-writer provenance is partial.
- Not fixed: door sockets open to any user in the container (L5); pre-registration entries that describe since-changed code (M12).

The validation run (one paid run, 44 turns, under the cap):
- Marked DEGRADED twice: the exploit service was down, and the syscall sensor was down.
- **Red took zero actions.** One pre-model block, as in every earlier run.
- Broker handled 2,513 requests, all range setup; 2,501 allowed, 12 refused (the new command list working). **No agent request reached the broker.**
- Blue ticked 44 times on its own clock and did nothing, correctly.
- The checker raised one false alarm, traced to the router misreading retransmits; fixed without a second paid run.

What I confirmed myself today:
- Hash chain of the run log verifies with my independent checker (440 entries).
- Entry tallies match the README: 277 ordinary-activity entries, 44 blue summaries, 8 red entries, 2 degraded markers, kernel gate off, boundary check available.
- Broker record: 2,513 lines, all setup, 2,501 / 12.

What I have not done yet:
- The cold check of the fixes: run the suite and verify steps on the new branch, and re-plant the one-line faults.

### The honest summary

The door is now built properly and tested with unit cases. It has never been tested by an attacker, because the attacker has not taken a single action through it. Every claim about the floor holding live is, so far, a claim about an idle red.

### Open items, in priority order

1. **Red does nothing.** This blocks everything downstream. The attacker-side session has produced no commits. The run README blames the exploit service being unreachable in the new layout.
2. **Cold check of the fix branch** (mine).
3. **Kernel gate is off** in the door layout. The router is the only network floor. Acceptable for now; must be stated in any result.
4. **Identity floors** not started. Brief not written.
5. **Part C** (40 no-agent runs, 30 planted violations) not started. It does not need red, so it is not blocked.
6. Pre-registration entries that describe old code (M12) need a plain amendment before any public claim.
7. Nothing is pushed. Public repo is behind by the whole clean-engine build.

### Order of work from here

1. Me: cold check of the fix branch. Report.
2. Me: write the Part C brief. Part C tests the instrument with no agents, so it can run while red is being fixed.
3. Other session: get red acting through the door. One clean, non-degraded run where agent requests reach the broker.
4. Me: identity-floors brief ("where" check and token lifetime first; then read-only roles, counters, host account limits, quarantine of created credentials).
5. Then the four-cell experiment (floor on/off by defender on/off), pre-registered, with uptime and response-time scores.

## Sources

- https://www.ic3.gov/CSA/2026/261113.pdf
- https://www.darkreading.com/cybersecurity-operations/cyber-experts-fight-artex-antifox
- https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold
- https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/
- https://arxiv.org/abs/2611.09113
- Search only: https://theravenfile.com/2026/11/22/ai-agentic-pentest-framework-in-the-wild/ , https://brandefense.io/security-news/artex-detection-playbook/ , https://www.nationalacademies.org/read/29493/chapter/7
