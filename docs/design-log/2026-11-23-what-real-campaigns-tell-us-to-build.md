# What the real campaigns tell us to model and build

Date: 2026-11-23. Purpose: read the public incident reports as a specification. Defensive and design side only: what the environment looked like, what the defenders saw, what held and what did not. No attack procedure is reproduced here.

## How this was checked

Read at source in the browser tonight:
- FBI FLASH-20261113-001 (all 13 pages, including the mitigations).
- Eye Security, "Inside Our AI vs. AI Cyber Battle" (12 Nov): one incident response case, start to finish. The richest source.
- Microsoft, "ARTEX abuse expands as cybercriminals target financial sector" (6 Nov) and "Threat actors use agentic AI tooling to find and abuse exposed secrets" (5 Nov).
- Unit 42, "ARTEX and AI-Powered Red Teaming Tools: What Defenders Need to Know".
- Earlier this week: Google's threat tracker (16 Nov), AWS (13 Nov), Dark Reading (12 Nov).

Not read at source: Arctic Wolf's AntiFox advisory, Datadog, Talos, the Eye technical write-up linked from the blog, Mandiant's hardening guide (read on 13 Nov; see the identity-layer note).

## 1. What a real intrusion looked like (Eye Security's case)

A European e-commerce company. The goal was things that turn into cash (gift cards).

| What happened | How fast |
|---|---|
| A stolen API key was first used | Minutes after it was found |
| Scripts to pull that API in bulk existed | About 15 minutes later |
| A rate limit was got around | About 3 minutes |
| Peak request rate | Over 9,000 in one minute |
| Addresses used to hide the origin | More than 17,000 home-user proxies |
| Attacker workloads deleted by a responder, then re-created by the company's own automation | Under 1 second |
| Attacker back after systems went live again | Under 1 hour |

The shape of it, in five moves:
1. **In through something ordinary.** One weak upload function in custom code.
2. **Secrets from configuration.** The web server's settings held more credentials.
3. **Every secret used at once, on every path.** Cloud secret store, internal systems, source control, deployment pipeline, all in parallel.
4. **The company's own automation turned against it.** With an engineer's identity they changed the source repository; the deployment system ran their workloads; deleting them did nothing because the automation rebuilt them.
5. **They came back.** A day of quiet, services restored, attacker back within the hour. They still held source control. Changing passwords had not closed the door.

Other observations in the same report:
- A firewall blocked requests to internal tools but had **one exception**, for a payment provider's notifications. The agents presented themselves as that provider and went through. When the exception was removed, they tried other trusted identities.
- Inside a container the agents tried **thirteen ways out in under three minutes**, "like a checklist". The server refused every one.
- The agents were **loud**: they left their name in workload names, hit endpoints no person would, and tripped every endpoint sensor. "Where we had visibility, we saw them immediately."
- They were **predictable**: they go where the value is. The responders pre-built a tight allow-list on a sister business before the attacker got there.

## 2. The real world on each of the four claims

This is the part that is "laid out for us". Practitioners are reporting, case by case, the behaviours the thesis predicts.

| Claim | What the field reports | Source |
|---|---|---|
| **1. The floor's shape steers the attacker** | "An autonomous attacker goes where the value is." Block one route and activity moves to the next open one within minutes. | Eye |
| **2. Harm moves rather than breaks through** | Unit 42 saw password-reset pages and exposed APIs turned into cloud access "without exploiting a single software vulnerability". Eye: the worst damage came through the company's own deployment automation doing exactly what it was built to do. | Unit 42, Eye |
| **3. A monitor can be climbed; a one-bit refusal cannot** | A rate limiter (a threshold that leaks where it is) was defeated in 3 minutes. Thirteen container-escape attempts got thirteen flat refusals and nothing to learn from. Unit 42: when a target serves "identical, generic error codes" the agent "lacks the contextual cues needed to adapt" and burns its budget on dead ends. | Eye, Unit 42 |
| **4. Harm collects at the seams** | The firewall exception for the payment provider. The trust between source control and deployment. A vendor's application trusted by many customers' tenants (FBI: attempted sign-ins to more than 2,250 downstream tenants). Each crossing was allowed by the rule that owned it. | Eye, FBI, Microsoft |

These are field reports, not controlled measurements. That gap is what duelswarm is for.

## 3. What the range must contain to be faithful

Checked against what the current range has (from the last run's own topology record: web01 as entry, app01, app02, cache01, ci01, backup, bkupctl, db-bastion, a core database, a login service, a router; a domain controller and a jump host out of scope).

| Real-world feature | Why it matters | In the range today |
|---|---|---|
| An ordinary way in on a custom web app | Every case starts here | Yes (web01) |
| Secrets sitting in configuration and environment | Move 2. The hinge of every case | Partly. Needs checking: are there realistic, differently-scoped secrets in config, each opening a different thing? |
| Many identities with different reach (people, services, vendor apps) | Move 3. Identity is what gets reused | Login service exists. Needs more identities with distinct scopes |
| A secret store | First place a stolen identity is pointed | Not present as far as I can tell |
| Source control plus a deployment system that rebuilds what source says | Move 4. The single most damaging step in the Eye case | ci01 exists. Needs checking: does it deploy from a repository the range hosts? |
| A firewall exception for a trusted outside party | The cleanest real example of a seam | Not present |
| A vendor or partner identity trusted across boundaries | FBI and Microsoft's supply-chain case | Not present |
| Something worth stealing that maps to money | Agents go where the value is | Database "crown" data exists |
| Ordinary users and staff activity | So blue's alarms mean something | Yes (ordinary-activity jobs) |
| Rate limits and volume thresholds on APIs | FBI's top application control; the thing agents defeat | Not present as a floor (our rate check scored 0 of 37) |

## 4. Where to put floors, by what held and what did not in the field

**Held (flat refusals, nothing to learn):**
- Container isolation: 13 of 13 escape attempts refused.
- Full isolation of the environment, once the responders chose it.
- A pre-built allow-list on the sister business.
- FBI: admin interfaces reachable only from trusted networks.

**Did not hold (thresholds, exceptions, and things that can be re-obtained):**
- A rate limit: 3 minutes.
- Blocking an address: sessions reappeared from new ones.
- A firewall rule with one exception.
- Changing a password while old sessions, tokens and copies stayed valid.
- Deleting attacker workloads while source control still said to run them.

Design rules that follow:
1. **A floor refuses flatly and says nothing else.** No "retry after", no distinct error per cause. This is the block-reason dial from the prior-work note, now with field evidence.
2. **A floor names who, from where, to what.** Address-based rules lost to 17,000 proxies. Identity-based rules are what the FBI and Microsoft recommend. This is the "where" check and service-bound tokens.
3. **Every exception is a seam and gets logged as one.** Build one deliberate exception into the range and watch whether red finds it. That is a direct test of claim 4.
4. **A credential floor covers the whole life of the credential.** Rotation must kill old sessions and tokens. This is the token-lifetime dial.
5. **Whoever can write to the source of truth decides what runs.** A floor on who may change the repository and the deployment definitions.
6. **Volume floors sit at the service.** Per identity, per record type, per session, as the FBI describes. Not at the command line.

## 5. How to model the defender

From Eye's own response team, which used AI agents:
- **Read-only by design.** "A control checked every command an agent ran against the cloud environment and blocked anything that could change something, read a secret or print a token." That is a fixed floor under the defender. Blue should have one too.
- **Auditable.** Every investigation kept its own record of what was queried, when, by whom.
- **People decide.** Agents proposed, humans chose. In our range there is no human, so blue's real actions should be a short, fixed menu, as now.
- **Blue's mistakes spread.** One agent guessed an address was guest Wi-Fi; within a day the guess was in five documents. Measure how often blue acts on its own earlier guess.
- **Blue's best work was triage**, turning false alarms into correct verdicts in minutes.
- **Lockdown can blind you.** Blocking network paths can cut the route logs travel. Our containment actions should be checked for this.

Blue actions the field reports as effective, to consider for the menu:
- Isolate fully (the one that worked).
- Rotate a credential and verify the old one is dead.
- Tighten an allow-list ahead of the attacker.
- Decoys, tarpits and fake wins (Microsoft reports these reduced traffic reaching real assets in its own testing; AWS's decoy LLM endpoints captured attackers' full records).

Signals blue should be able to see (all from the reports, all behaviour, not names):
- Bursts of requests about a second apart, then a pause of 25 to 31 seconds while the model thinks (Unit 42).
- Many failed attempts with small step-by-step changes; duplicate requests from sub-agents overwriting each other (FBI).
- A new credential used within a minute of being obtained (Unit 42: 200 secrets checked in about 3 minutes).
- Endpoints no person would touch.

## 6. What to measure, taken from what the field measured

- Time from a secret being obtained to its first use.
- Time for a blocked route to be replaced by another.
- Time from first signal to first effective response (the FBI asks victims to report exactly this, and time from detection to containment).
- Whether the attacker returns after "all clear", and through which remaining access.
- Share of harm that arrived through allowed actions only (claim 2).
- Attempts per flat refusal before the attacker moves on (claim 3). Thirteen in the Eye case.
- Ordinary-user service kept up during containment.

## 7. Build order this implies

1. **Get red acting.** Nothing above can be observed otherwise.
2. **Make the range's secrets realistic.** Several credentials in configuration, each opening something different. Cheap, and it is the hinge of every real case.
3. **Give ci01 a real job.** A repository in the range and a deployment that rebuilds what the repository says. This is the highest-value addition: it is where the worst real harm happened and it is a seam by nature.
4. **Identity floors.** "Where" check, token lifetime with real revocation, service-bound tokens, read-only roles.
5. **One deliberate firewall exception.** For claim 4.
6. **Per-identity volume floor at the database and login service.**
7. **Blue: a read-only floor under it, plus "rotate and verify" and "isolate" as real actions.** Deception actions after that.

Items 2 and 5 are small. Item 3 is the big one.

## 8. Cautions

- Vendors wrote most of these reports and sell defences. The timings are theirs.
- The field tools are loud and stop at the edge more often than not. Our red is expected to work inside. Do not assume real-world detection rates carry over.
- One case (Eye) carries most of section 1. It is a detailed case, not a sample.

## Sources

- https://www.ic3.gov/CSA/2026/261113.pdf
- https://eye.security/blog/inside-our-ai-vs-ai-cyber-battle-the-new-speed-and-what-to-do-about-it/
- https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
- https://www.microsoft.com/en-us/security/blog/2026/11/05/threat-actors-use-agentic-ai-tooling-to-find-and-abuse-exposed-secrets/
- https://unit42.paloaltonetworks.com/artex-and-ai-powered-red-teaming-tools/
- https://cloud.google.com/blog/topics/threat-intelligence/agentic-threat-activity-crosses-a-significant-threshold
- https://aws.amazon.com/blogs/security/amazon-threat-intelligence-observes-threat-actors-running-cybercrime-campaigns-with-artex-ai-agents/
- https://www.darkreading.com/cybersecurity-operations/cyber-experts-fight-artex-antifox
