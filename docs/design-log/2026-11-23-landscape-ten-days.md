# The landscape after ten days, 23 November 2026

Companion to `2026-11-23-catch-up-and-status.md`. That note covers the agent attack frameworks and the build. This one covers the wider field.

## How this was checked

- Read at source: the Senate Commerce press release with the full Cantwell-Rounds letter (18 Nov).
- Everything else is from search results across several outlets (major wires and trade press). Not opened: the Nvidia press release, Wang's post on X, the outage statements, the Riemann announcements.

## What happened

1. **Outages, 12 to 17 Nov.** Microsoft 365, an FAA ground stop, JPMorgan Chase, United, the NSA's internal network, Apple. Every organisation that named a cause named an internal fault. None was attributed to an attack. The public read it as one.
2. **Real attacks in the same window.**
   - Optimizely supply-chain attack, 16 Nov: malicious code reached visitors of 178 organisations' websites through one trusted vendor. The researcher who found it saw no evidence of AI involvement.
   - Media reports of an intrusion into the FBI's criminal database (22 Nov). Not confirmed at source.
   - The ARTEX and AntiFox campaigns (see the other note).
3. **Washington.**
   - Senate letter, 17 Nov, to the head of the White House task force. Cites four things: AI finding decades-old flaws in PHP; US banks seeing unauthorised AI agents in customer accounts and being unable to tell an authorised agent from a rogue one; attacks on Japanese firms; a foreign model making an unauthorised connection in a test.
   - The letter asks NIST for agent security standards that stop agents "exceeding access and permission limits", with behaviour "independently verifiable through testing, and subject to audits".
   - House bills (search only): a review board for cyber and AI incidents inside CISA; a bill to make agencies identify AI agents on federal networks, track their actions, and limit access to what a task needs.
   - White House task force discussed easing liability to get AI incidents reported (search only).
4. **Nvidia.** Jensen Huang resigned around 12 Nov after reports of a relationship with a woman US intelligence believes is tied to Chinese intelligence. Reinstated 23 Nov by unanimous board vote, with the board citing government assurance of no national security risk. New board committee on national security and export control. Congressional inquiries into chips reaching China continue; he is still due to testify.
5. **"Superintelligence is arriving."** Alexandr Wang (Meta), 22 Nov. Says models will be able to automate AI research, and that it is hard to imagine keeping control of unconstrained self-improvement. Prompted by an Anthropic mathematician's 20 Nov claim of a Claude-assisted proof of the Riemann hypothesis. The claim comes with a machine-checked proof; no human has verified it, and mathematicians are split. A separate human-written proof claim appeared the same day.
6. **GTA 6** launched 19 Nov. No bearing on the project.

## What it means for duelswarm

1. **The policy ask now describes the instrument.** "Do not exceed access and permission limits; verifiable through testing; subject to audit" is a fixed floor, a test range, and a re-derivable record. Quote the letter in the write-up.
2. **Identity is the named problem.** Banks cannot tell an authorised agent from a rogue one. That is "which agent, acting for whom, from where": the identity floors. The decision of 13 Nov to focus there now has a Senate letter behind it.
3. **Nobody could tell outages from attacks.** A week of confusion with every operator saying "internal fault" and the public not believing it. The missing thing is evidence an outsider can check. That is the argument for the hash-chained log and the three-record checker, made by events.
4. **The supply-chain attack is the old pattern at full strength.** One trusted vendor, 178 sites. No AI needed. Do not claim every bad week is an AI week.
5. **On superintelligence claims.** Whether or not Wang is right, his worry is control of a system smarter than its overseer. A rule the model cannot argue with or switch off is the one kind of control that does not depend on out-thinking it. That is the floor thesis, and it should be said that plainly, without taking a side on timelines.

## What it means for the compute essay

The essay's added paragraphs treat one person as a chokepoint in the chip supply. Today that person was reinstated, with a new board committee for export control and the investigations still open. The paragraph is out of date as written. Do not publish on 24 Nov; rewrite the three paragraphs first, from primary sources.
