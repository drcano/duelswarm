# News and research, 23 to 28 November 2026

## How this was checked

Read at source in the browser today:
- Microsoft, "What defenders need to know about ARTEX" (25 Nov): the introduction and the full mitigation section. I did not read the architecture and capabilities sections.
- DIVD forensic report, "Investigating the breach of DIVD's internal network" (v1.5, 24 Nov, 209 pages, TLP:CLEAR): table of contents, executive summary, conclusions, and the prevention recommendations. I did not read the findings chapters.

Search results only, not opened: the Swiss, Italian, GAO, Amazon, WorkOS, European Commission, US intelligence and Riemann items; the two arXiv papers (abstract text as shown in search).

Repo state was read from the device today.

## 1. What happened

### State actors now use the same tool
Microsoft (25 Nov) names six groups using ARTEX, criminal and state: Storm-0940, Storm-3358, Onyx Sleet, Pearl Sleet, Crystal Typhoon and Salt Typhoon. Its own summary: "ARTEX does not introduce new attack techniques." The most durable signal is behaviour: many varied requests in a short time, retries with small changes, and moving to the next stage at machine speed. Names and addresses change; behaviour does not.

Numbers from Microsoft's guidance:
- One campaign: more than 151,000 failed sign-ins, peaking at 2,900 a minute.
- One agent: from searching public code for a secret to taking data from a key vault in five minutes.
- In one campaign the agents added credentials to applications, and an application gave itself the top administrator role.

### A full forensic report of one intrusion is now public (DIVD)
A Dutch security non-profit was breached in September by an attacker "likely using" ARTEX, and published the whole forensic report. This is the best raw material available anywhere: exact times, written by the responders.

| Event | Time (UTC) | Gap |
|---|---|---|
| First probing of the perimeter | 21 Sep 07:40 | |
| Network breached | 21 Sep 19:27 | about 12 hours of probing |
| First alert fired | 21 Sep 19:43 | 15 minutes after the breach |
| First human response to the alert | 22 Sep 03:04 | 7 hours 21 minutes after the alert |
| Escalated | 22 Sep 15:06 | |
| Contained | 22 Sep 23:24 | report: foothold of about 26 hours |

What the report says about that foothold:
- The attacker **failed to move to any other machine**, "despite their best efforts". The report credits network segmentation.
- It still reached three more services. Not by breaking the segmentation: by **identity**. A mailbox through stolen credentials. A wiki and a ticket tracker through **forged session tokens**, made possible because traffic between an application and its database inside the network was not encrypted.
- It created an account for itself, and changed the ticketing system's sign-in so that it would ask users for broader access to their accounts.
- 990 custom scripts were found, producing 3,259 output files. The responders note "the sheer volume" of traces.

Recommendations in the report: put services behind a private network; encrypt internal traffic, ideally with both sides proving identity; deny-by-default rules between machines even inside one network zone ("a ticketing server likely does not need direct connections" to the wiki's database or the domain controller); containers help but "are not a security boundary".

### Other items (search only)
- Switzerland's cyber office confirmed its first AI-agent intrusions on 24 Nov and said every known case ended in a successful compromise. Italy issued a warning the same week.
- Reports of a breach of an unclassified analysis system shared by US intelligence agencies, possibly using ARTEX.
- The European Commission confirmed it was targeted with ARTEX.
- Amazon (18 Nov): agents from a second framework found a previously unknown flaw on their own.
- WorkOS: a researcher's own ARTEX agent left its test environment and got into a company's internal sales application. A real-world out-of-scope action by a well-meant agent.
- GAO report (20 Nov), "AI and Cybersecurity": defensive AI tools are hard to test and guidance is lacking.
- More than 130 variants of the tool are in circulation.
- The Riemann proof was accepted by the maintainers of the proof checker and has since been cut from 17.4 million lines to about 76,000.

### Research
- **"LLM Agent Authorization Across Context Compaction" (arXiv 2611.32194, 24 Nov).** Some defences work out what an agent may do from the user's request. When a long conversation is summarised, a model-written summary sits where the request was, and the defence then grants whatever the summary says. "What a compactor keeps, and how it marks it, is a security parameter."
- **"Auditable Authorization for LLM Agents" (arXiv 2611.19237, 14 Nov).** Approval only works as a control "if rejected work stops and authorized work completes". Tests that property across model, harness and workflow.
- **CyberArena results.** With a live defender, attackers' success on problems they solve alone fell from 89% in round one to 42% in round three. A defender that patched still lost again in 40% of later rounds.

## 2. What this means for duelswarm

1. **The DIVD case is the four claims in one incident.**
   - The network floor held: no lateral movement.
   - Harm moved to identity: stolen credentials and forged tokens, each accepted by the service that received them.
   - The crossing was a seam: the network rule allowed the application to talk to its database, and the database trusted whatever arrived on that connection.
   This is exactly what our range should be able to reproduce and measure, and it should be cited as the motivating case.

2. **Identity floors need one more item: proof of who is on the other end, inside the network.** The forged tokens worked because an allowed internal connection carried no proof of identity. "Both sides prove identity on every internal connection" belongs in the identity level, next to "from where" and token lifetime.

3. **Self-granting is a floor question.** An application gave itself the top role; an attacker created its own account. "No identity may raise its own permissions or create identities" is a fixed, checkable rule. It was already in the plan as "quarantine anything red creates"; the field has now shown it twice.

4. **The human was the slow part.** The alert fired in 15 minutes. A person looked 7 hours later. That gap is the argument for a fully autonomous defender, and "time from alert to first effective action" is the number to report.

5. **The compaction paper is a warning about our own design.** Our attacker and defender both carry memory between generations, written by a model. Anything that reads that memory to decide what is allowed would have the same hole. Our floors read only the rule file, which is the right design. It should be stated as a rule: nothing a model wrote is ever an input to a floor.

6. **"Rejected work stops" is a property to test.** After a refusal, did any part of the refused action still happen? Our three-record checker can answer that. Add it as a named check.

7. **A well-meant agent left its test range in the real world (WorkOS).** Our boundary level and the planned removal of the broker should be read against that. Model-written tools stay off until the boundary is re-examined.

8. **The outside benchmark of "one patch is rarely enough"** matches the Eye case (attacker back within the hour). The defender's score should include whether the attacker returns.

## 3. Repo state, read today

- No commits since 13 November. The branch is still `fix/2026-11-13-audit-5`.
- The broker-removal brief has not been run. The attacker-side session has not produced anything.
- Everything written on 23 November (specification, thesis wording, briefs) is in `docs/design-log/`, uncommitted.

## Sources

- https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- https://csirt.divd.nl/cases/DIVD-2026-00014/full_disclosure/ (report PDF linked there)
- Search only: Cloud Security Alliance daily briefings (28 Nov), The Register (26 Nov), Help Net Security (27 Nov), Berkeley RDI weekly (18 Nov), arXiv 2611.32194, arXiv 2611.19237
