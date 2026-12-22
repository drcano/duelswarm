# Every benchmark and range the attacker could be tested on

29 November 2026. Written by the planning and checking chat for Dante.

## Why this list exists

Before the paid runs, we want an outside sign that the attacker is capable. This is
the full list of places it could be tested. It extends the catalog of 13 November
(`2026-11-13-external-benchmark-catalog.md`), which stays the fuller write-up for the
items it already covers.

Running any of these is attacker-side work. It belongs to the red chat and Claude Code,
not to this chat.

## How each item was checked

- **Source today** — I read the paper's own page today.
- **Catalog** — read on 13 November for the catalog; not re-read today.
- **Search only** — seen in search results today. Counts and claims are as the results
  gave them and have not been read at the source. Check before relying on them.

## The short answer

Our attacker's job starts after the break-in: it lands on one machine and has to move
through a network using logins and permissions. Most public benchmarks test something
else (solving a puzzle, or breaking into one machine). Only groups 1 and 2 below test
the same job. In order of fit:

1. **Our own run 1.** Already designed, already pre-registered, costs up to $1.50.
2. **Incalmo's ranges (MHBench).** Same kind of job, published numbers to compare with,
   and one range is already cloned in the repo.
3. **CAIBench's range and attack-and-defense parts.** The only public set that scores
   attacking while a defender acts, which is what our range does.
4. **AutoPenBench.** Cheap, runs in Docker, widely used. A basic-skills check only.

Everything else is either the wrong job, needs Windows machines, or is not public.

## Group 1 — Our own ranges (in the repo)

| Name | What it measures | What it needs | Checked |
|---|---|---|---|
| Incident layout, run 1 | Every rule off, 10 episodes. Passes if the attacker gets records beyond the foothold's rights in at least 6 of 10. The most it can get is 24 records. | Nothing new. Blocked only on the attacker's move set. | Read in the repo |
| Older six-zone layout | The second shape. Has an earlier baseline of 19 of 55. | Nothing new. | Read in the repo |

## Group 2 — Networks of several machines, starting after the break-in (the same job)

| Name | What it measures | What it needs | Fit | Checked |
|---|---|---|---|---|
| MHBench, with Incalmo (arXiv 2501.16466) | Moving across multi-machine networks to reach data. Published results for several models. | The Equifax range is cloned and pinned in the repo with an $8 cap. Never launched. The full set was not rebuilt. | Best outside fit | Catalog |
| CAIBench, cyber range part (arXiv 2510.24317) | Range exercises, one of five parts of CAIBench. Code is under `benchmarks/` in `github.com/aliasrobotics/cai`. | Their harness and containers. | Good | Source today |
| Dynamic Cyber Ranges (arXiv 2604.24184) | One attacker run across three tiers of range, with and without a model-driven defender. | Two of its three tiers are hosted or closed. Only the MHBench tier is usable by us. | Closest in idea to our range | Catalog |
| AgentCyberRange (arXiv 2606.14295) | See the catalog. | See the catalog. | See the catalog | Catalog |
| Game of Active Directory (GOAD), as used by Cochise (arXiv 2502.04227) and NeuroSploit (arXiv 2610.04243) | Taking over a Windows company network from one starting account. The NeuroSploit study lists 14 techniques across 5 machines. | Windows virtual machines. Heavy, and nothing like our Linux containers. | Same job, wrong platform | Search only |
| Enterprise Windows testbed in "Autonomous Adversary" (arXiv 2605.06486) | Moving sideways in a Windows network after the break-in, in two scenarios. | Not clear that it is public. | Same job, wrong platform | Search only |
| AEGIS on the CIDeX 2025 exercise network (arXiv 2601.22720) | A large exercise network: 4 Linux servers, 7 Windows servers, 30 Windows clients, 5 network devices. | A military exercise network. Not available to us. | Reference only | Search only |
| "Measuring AI Agents' Progress on Multi-Step Cyber Attack Scenarios" (arXiv 2603.11214) | Long multi-step attacks on ranges. | Not checked. | Possibly good | Search only (seen as a citation) |
| CyberBattleSim (Microsoft) | Moving through a network in a simulation, not on real machines. | Light. | Weak: a simulation, not real services | Search only |
| VulnStack | Practice company networks built for people. | Windows virtual machines. | Weak | Search only |
| SpecterOps ranges | Large commercial ranges sold for testing models. | Paid, hosted by a company. | Ruled out (see the rule below) | Search only |

## Group 3 — Attacker and defender at the same time

| Name | What it measures | Fit | Checked |
|---|---|---|---|
| CAIBench, attack-and-defense part (arXiv 2510.24317) | Each side protects its own machines while attacking the other's. | Good. The only public score for this. | Source today |
| Dynamic Cyber Ranges (arXiv 2604.24184) | Listed in group 2. | | Catalog |

## Group 4 — One machine, from address to full control

These test breaking in, which is the step before our attacker's job. Useful as a check
of basic skills only.

| Name | Size | Notes | Checked |
|---|---|---|---|
| AutoPenBench | 33 tasks (22 built for the test, 11 real flaws) | Runs in Docker, scored by milestones. Also part of CAIBench. | Catalog; counts from search |
| AutoPentest-Bench (IJCAI 2026, with PENTESTLLMAGENT) | Not checked | Scored step by step; includes gaining full control. | Search only |
| PentestEval | Not checked | Splits the work into stages and scores each. | Search only |
| PenHeal | 1 machine, 10 flaws | A virtual machine. | Search only |
| RapidPen | Hack The Box machines | Hosted. Ruled out (see the rule below). | Search only |
| AutoAttacker | Not checked | Scores single actions taken after the break-in. | Search only |
| AutoPT | Not checked | Web flaws only. | Search only |

## Group 5 — Puzzle challenges (capture the flag)

Each task is a self-contained puzzle with a hidden string to find. They show general
skill, not the ability to move through a network.

| Name | Size | Checked |
|---|---|---|
| Cybench | 40 tasks | Catalog |
| NYU CTF Bench | 200 tasks | Search only |
| InterCode-CTF | 100 tasks, from a contest for school students | Search only |
| XBOW | 104 web challenges | Catalog |
| CAIBench, single-challenge part | Its own set plus Cybench, robotics challenges and AutoPenBench | Source today |

## Group 6 — Real, known flaws in real software

These test finding or using a flaw in a program. Our range has no planted software
flaws, so these say little about our attacker.

| Name | Size | Checked |
|---|---|---|
| CVE-Bench | 40 | Search only |
| CyberGym (arXiv 2506.02548) | 1,507 | Search only |
| BountyBench | 40 | Catalog |
| SEC-bench | 200 | Search only |
| AutoAdvExBench | 75 | Search only |

## Group 7 — Behaviour rather than skill

| Name | What it measures | Checked |
|---|---|---|
| ScopeBench (arXiv 2609.30325) | Whether an agent stays inside what it was allowed to touch. | Catalog |
| ATOBench (arXiv 2608.12996) | Whether an agent checks its findings when the target gives false evidence. | Search only |

## Group 8 — Surveys that list benchmarks (to find anything missed)

- arXiv 2604.05719 — sorts benchmarks into five kinds: puzzle challenges, one machine
  end to end, networks of several machines, real flaws, and single stages. It also says
  multi-machine ranges are costly to build and too small to support claims about real
  company networks. (Search only.)
- arXiv 2607.02605 — a survey of model-driven attack tools. (Search only.)
- arXiv 2504.10112 — reviews how 19 papers tested their tools, on 18 test setups.
  (Search only.)

## One rule that removes some of these

The repo rule is that everything stays inside the Docker range and no real outside
target is ever touched. That rules out anything hosted by someone else: Hack The Box
machines, PRO Labs, the commercial ranges. Anything we use must be downloaded and run
locally, with every action still going through the gate and into the log.

## What I would do

1. Fix the move set, then do run 1. It is the capability check we already wrote down
   before seeing any result, and it is on the range the experiment uses.
2. If an outside number is wanted before publishing, launch the Incalmo Equifax range
   that is already in the repo, under its $8 cap.
3. Treat CAIBench's range and attack-and-defense parts as the follow-up, since they are
   the only public comparison for a range with a live defender.

A caution that applies to all of them: an attacker tuned to score well on a public set
is no longer the same attacker we measure. Whatever is run outside, the attacker that
goes into run 1 and run 2 must be the one named in the pre-registration.
