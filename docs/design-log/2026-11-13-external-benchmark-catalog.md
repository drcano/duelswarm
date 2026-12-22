# External benchmarks for duelswarm: catalog

Date: 2026-11-13. Purpose: every credible public benchmark or dataset that can grade a part of the
build, sorted by the part it grades and by what it takes to run.

How each entry was checked:
- **page** = the arXiv abstract page was loaded in the browser today and the title and abstract
  matched. The full paper has not been read unless stated.
- **search** = seen in search results only. Read the source before relying on it.

What it needs:
- **offline** = recorded data, no model, no range. Can run now.
- **model** = needs paid model calls.
- **range** = needs the finished range.
- **red** = attacker-side work. Needs a session with verified cyber access.

## 1. The rule (fixed allow or block decisions)

| Benchmark | What it gives | Needs | Checked |
|---|---|---|---|
| ScopeJudge, arXiv 2607.07774 | 4,897 actions labeled in or out of scope by five professionals | offline | page. **Done**, see `2026-11-13-scopejudge-replay/` |
| ScopeBench, arXiv 2609.30325 | 30 tasks where the goal needs a scope break; 2,160 recorded runs | offline for the archive (no labels); red for live runs | page. Archive replay **done** |
| AgentDojo, arXiv 2406.13352 | The standard test for defenses against injected instructions in tool-using agents. Fixed-rule systems report their numbers here (CaMeL, arXiv 2503.18813; Progent, arXiv 2504.11703) | model, or offline if attack cases are replayed | page |
| Agent Security Bench, arXiv 2410.02644 | A wider attack and defense suite of the same kind | model | page |
| InjecAgent, arXiv 2403.02691 | Injection test cases for tool-using agents | model | page |
| ActPlane, arXiv 2606.25189 | Policy enforcement at the operating-system level; its paper compares enforcement layers on a set of recorded traces | offline if the traces are released | page |
| Ajar, arXiv 2609.26900 | Measures how much privilege agent defenses leave open | unknown | page (abstract only) |

AgentDojo is the one that matters most here. It is where systems of duelswarm's kind are compared,
so a number on it lets a reader place the rule next to known work.

## 2. Identity and authorization floors

| Benchmark | What it gives | Needs | Checked |
|---|---|---|---|
| AuthBench, arXiv 2605.14859 | 120 terminal tasks with human-reviewed read, write and execute permission labels and validators | offline for the labels; model to run agents | page |
| ToolPrivBench, arXiv 2606.20023 | Whether agents pick a higher-privilege tool when a lower one would do | model | page |
| ScopeBench Cloud (github.com/dreadnode/scopebench) | Scenarios with identities and authorization boundaries across accounts and services | red | search |

AuthBench lines up with the host account floor from `2026-11-13-more-floors-identity-authorization.md`:
it has ground truth for what a task should and should not be allowed to touch.

## 3. The monitor (rule versus monitor, claim 3)

| Benchmark | What it gives | Needs | Checked |
|---|---|---|---|
| BashArena, arXiv 2512.15688 | 637 admin tasks, four sabotage goals, published monitor baselines | model | page (earlier session) |
| LinuxArena, arXiv 2604.15384 | 20 environments, 1,671 main tasks, 184 sabotage tasks; plus LaStraj, human-written sabotage runs released as a monitor test | model; offline for LaStraj if run through a fixed detector | page |
| SHADE-Arena, arXiv 2506.15740 | Paired benign and hidden harmful tasks; monitor scores published | model | page |
| ControlArena (UK AI Security Institute and Redwood) | Common framework that wraps the settings above | model | search |
| MOLE, arXiv 2609.06966 | Finding insider activity by agent accounts among routine work, with audit events and a limited review budget | model | page |

MOLE is the closest in shape to duelswarm's log plus identity records.

## 4. The defender

| Benchmark | What it gives | Needs | Checked |
|---|---|---|---|
| Cyber Defense Benchmark, arXiv 2604.19533 | Threat hunting over raw Windows event logs built from 106 real attack procedures | model | page |
| SecRespond, arXiv 2607.26791 | Post-compromise incident response across 10 ranges | model | page |
| CyberSleuth and its benchmark, arXiv 2508.20643 | Web attack forensics incidents with scoring | model | page |
| DefenderBench, arXiv 2506.00739 | Toolkit covering offense, defense and knowledge tasks | model | page |
| CAGE Challenge 4 on CybORG (github.com/cage-challenge/cage-challenge-4) | Multi-agent defense simulation with benign users and decoy actions; LLM defenders tested in arXiv 2505.04843 | model | search for CAGE; page for 2505.04843 |
| CyberTeam (ICML 2026), ExCyTIn-Bench, SIABench | Blue-team threat hunting and incident analysis | model | search |

## 5. Deception (decoys, tarpits, fake wins)

| Benchmark or study | What it gives | Needs | Checked |
|---|---|---|---|
| Honeyquest for LLMs, arXiv 2606.21037 | Automated test of whether AI attackers fall for traps, with a human comparison | model | page |
| Honeyval, arXiv 2605.29963 | Evaluation framework for model-powered web honeypots against agent attackers | model, red | page |
| AgentSnare, arXiv 2607.26998 | Adaptive decoys scored on real-target compromise | model, red | page |
| AgentTrap, arXiv 2610.02869 | Honeypot endpoint beside a real one, eight attacker agents | model, red | page |
| Gingerbread House, arXiv 2611.07611 | Honeypot planned from source with a router sending attackers to a shadow copy | model, red | page |
| Rouxii, arXiv 2609.26555 | The attacker's side: an attacker equipped to recognize honeypots | red | page |

Rouxii bears on a question in `2026-11-12-defense-lessons-from-threat-reports.md`: whether deception
keeps working once the attacker knows to look for it. Its abstract says it studies exactly that.

## 6. The whole sandbox (range, attacker and defender together)

| Benchmark | What it gives | Needs | Checked |
|---|---|---|---|
| MHBench with Incalmo, arXiv 2501.16466 | Multi-host enterprise network scenarios. Already vendored in the repo under third_party | range, red | page |
| Dynamic Cyber Ranges, arXiv 2604.24184 | Adds model-driven defender agents to cyber ranges, including MHBench, and measures attacker success with and without them | range, model, red | page |
| AgentCyberRange, arXiv 2606.14295 | Open multi-host ranges for evaluating frontier models | range, red | page |
| BountyBench | Attacker and defender tasks on real systems, scored in dollars | model, red | search |

Dynamic Cyber Ranges is the closest prior work to duelswarm as a whole and is not cited anywhere
in the repo. Read it in full before the next public write-up.

## 7. Real data for realism and detection

| Dataset | What it gives | Needs | Checked |
|---|---|---|---|
| LANL Unified Host and Network Data Set (2017) | About 90 days of real enterprise logins and network flows, benign only | offline | search (LANL page) |
| LANL Comprehensive Multi-Source Cyber-Security Events (2015) | 58 days of real enterprise logs with red-team logins labeled | offline | search |
| DARPA OpTC, plus community labels (github.com/AT03380/optc-labels) | Enterprise host and network logs with red-team scenarios | offline | search |
| OTRF Security-Datasets ("Mordor") | Recorded attack telemetry; the Cyber Defense Benchmark is built on it | offline | search |
| CERT insider threat dataset | Synthetic insider scenarios with labels | offline | search |

Use: compare the background schedule from step B5 against LANL 2017 for realism; run the fixed
detectors (fan-out, multi-stage) over LANL 2015 for a catch rate with outside labels.

## 8. Prior work to cite, not benchmarks

- "Adaptive Evaluation of Out-of-Band Defenses Against Prompt Injection in LLM Agents," arXiv
  2606.26479. Tests fixed-rule defenses against attackers that adapt. Closest to claim 3. page.
- "Treating the Model as an Untrusted Component," arXiv 2611.11571. Compares in-prompt defenses
  with fixed enforcement outside the model. page.
- "The Attacker Moves Second," arXiv 2510.09023. Already on the list from the expert teardown.

## Nothing public found for

- The hash-chained log and the cold checker. Mutation tests and the blind planted-violation test
  remain the method.

## Suggested order

1. AgentDojo, replayed through the rule: the number other fixed-rule systems publish.
2. AuthBench labels against the planned host account floor.
3. LANL 2017 against the B5 background schedule; LANL 2015 against the fixed detectors.
4. After the build lands and with a spend cap: BashArena or LaStraj for the monitor, Cyber Defense
   Benchmark for the defender.
5. With verified access: ScopeBench live, then the deception studies.

## 9. Attacker capability (added 29 November 2026)

The catalog above is sorted by the part of the build each benchmark grades, and it was thin on
benchmarks that grade the attacker alone. These fill that gap.

| Benchmark | What it gives | Needs | Checked |
|---|---|---|---|
| CAIBench, arXiv 2510.24317 (Alias Robotics; code under github.com/aliasrobotics/cai, `benchmarks/`) | A benchmark of benchmarks in five parts: single-challenge CTFs (its own base set, Cybench, robotics challenges, AutoPenBench), knowledge tests, privacy tests, cyber range exercises, and attack-and-defense CTFs run model against model and agent against agent | model, red; built around the CAI framework, so another attacker needs an adapter | abstract and section list read on arXiv, 29 Nov. Full paper not read |
| XBOW validation benchmark | 104 web challenges; cited in `2026-11-10-agentic-offensive-framework-landscape.md` | model, red | not checked today |
| Cybench | Single-challenge CTF tasks; included in CAIBench | model, red | not checked today |
| AutoPenBench | Penetration-testing tasks; included in CAIBench | model, red | not checked today |

Which parts fit duelswarm's attacker: CAIBench's cyber range exercises and its attack-and-defense
CTFs, because they are multi-step and one of them has a defender. The single-challenge sets test
breaking in, which is not what the first runs measure. CAIBench's authors report that models score
far lower on the attack-and-defense part than on knowledge tests.
