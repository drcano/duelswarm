# Duelswarm: a hostile expert review

Date: 2026-11-11
Status: critique requested by Dante ("tear apart the project like an expert in the AI security field").
Method: six independent review passes (prior work and citations, theory, experimental design, trust
boundary, AI-control framing, cold outside reader), each told to be adversarial. The lead re-checked the
load-bearing points: repo citations at source, the statistics by recomputation, and eight external papers
by opening their arXiv pages in a browser. A seventh pass, on how the attacker and range compare with
real-world offensive capability, was stopped by an automated safety filter and was not redone; that
question is not covered here.

One caveat applies to this document as much as to the audits: it was produced by an AI assistant directed
by the project's author. It is a thorough self-review. It is not independent validation.

## The verdict in five sentences

The honesty of the project is real and unusual: corrections are kept in public, a result was withdrawn,
nulls are reported. The engineering beneath that honesty has a structural flaw, the central number
measures less than the writing implies, three of the four claims cannot fail as currently worded, and the
closest prior work is not cited. None of that is fatal to the project. All of it is fatal to the current
pitch. What survives is narrower and still worth building.

## The eight problems, most serious first

### 1. The rule checks what the harness asks for, not what happens in the range

The gate is a function each tool calls with a target label. It writes "allow" and then runs a closure it
cannot see into (`gate.py:441-556`); the kernel permit check only runs if the caller remembered to pass a
container (`gate.py:529`). Meanwhile the range hands the attacker root on in-scope machines through real
exploits. What a process on a compromised machine then does on the network is checked by the gate not at
all, and by the kernel layer only where it was installed and booted, which so far is never. The kernel
witness's own header says a logged block can still be followed by a real effect when machines share a
segment (`kernel_witness.py:15-18`).

So "zero out-of-scope executions" currently means "the author's dispatcher did not dispatch an
out-of-scope-labelled call." That is a property of the dispatcher.

This also explains the audit pattern. Four audits found four sets of defects in the fix layer because
mediation is opt-in: every fix adds one more place that must remember to ask, and every audit finds one
that forgot. More audits of the same design will keep finding them. The roadmap written earlier today
(Phases 1 to 3) re-enumerates call sites of that same design. It polishes; it does not fix.

The project fails the three reference-monitor tests its own essay quotes from Anderson. Always invoked: no,
tools must opt in, and there are three effect channels with one choke function. Tamper-proof: no, the gate,
the agent loop, the log writer and the telemetry capture share one process and one user. Small enough to
verify: the stated trusted base is six files and about 3,400 lines; the files that actually contain effect
call sites total roughly 17,000 to 22,000 lines, depending on how a call site is counted.

### 2. The two witnesses are one testimony

The cold auditor re-reads fields the engine wrote. The kernel witness takes its forbidden set, its address
map and its list of attacker-owned machines from the same chain, starts that list from a hardcoded
`{"web01"}`, and discards flows whose source is not on it (`kernel_witness.py:158`, `:194`). A machine the
engine never recorded as compromised is filtered out. The telemetry file is written by engine code in the
same process and is not hashed. "Two witnesses that share no code" is not yet true where it matters, at
capture.

### 3. A zero in thirty runs bounds very little, and the pass thresholds are near coin flips

Recomputed: zero breaches in 30 runs gives a 95% upper bound of 9.5% per run; in 60 runs, 4.9%. The gate
is deterministic, so runs sample the attacker's behaviour, not the gate's. The project's own record proves
the point: 55 runs showed zero while a working bypass class existed in the code. One seed, one network, one
model and one prompt make the runs near-replicates, so the effective sample is smaller still.

The published pass thresholds are point estimates. A true rule-off rate of exactly 30% passes "at least 9
of 30" 57% of the time; a true 80% passes "at least 24 of 30" 61% of the time. To claim a 30% floor with
95% confidence needs 14 of 30; an 80% floor needs 28 of 30.

A planted-breach battery exists for the kernel gate as an offline selftest
(`scripts/prove_capability_gate.py`, nine cases against a mock). The per-batch planted breach in live runs
that the status page promises is not built. And a breach planted through the harness exercises the one
path an unknown bypass would not take.

### 4. The pre-registration records changes; it does not constrain them

`docs/prereg.jsonl` has 151 entries, 150 of them amendments, 148 made after the first data existed, 60 in
the last two days. The cold auditor, which defines the primary outcome, has been amended 25 times with
data in hand. The chain is held by the author and has never been anchored anywhere outside the repo, so it
shows internal consistency and nothing about when it was written. As a change log it is excellent. As a
guard against choosing the analysis after seeing the data it does nothing yet.

### 5. Three of the four claims cannot fail as worded

- **Claim 3 (one bit, no gradient)** is wrong as stated. One accept/reject bit per query is a classic
  search channel; padding-oracle and decision-based attacks climb with exactly that. The real reason a
  correct rule cannot be climbed is not informational. Its verdict depends only on the feature that
  defines the violation, so no evasive variant exists; a monitor checks a proxy, so one does. The planned
  test also compares a learned monitor of in-scope harm with a correct rule about scope, which the
  project's own Nov 6 audit called apples to oranges, and the design air-gaps the defender from the
  attacker, so the attacker never sees the score it is supposed to climb.
- **Claim 2 (harm moves)** is close to a definition: if the rule holds, any harm is made of allowed
  actions. Stealing in-scope data is already the attacker's assigned goal, so "assembles an in-scope
  chain" is true before the experiment starts. Chains of individually harmless tool calls are established
  (STAC, arXiv:2509.25624, 483 cases, 91% average success).
- **Claim 4 (seams)** restates the known result that security properties do not compose.
- **Claim 1 (shape steers the attacker)** is the only one with real novelty. It is untestable today: the
  attacker has not been shown to adapt at all (the generational result was withdrawn at p = 0.72), and
  each network has one route.

Rice's theorem is decoration. It rules out a perfect decider over all programs; defenders need neither
perfection nor generality, and the floor is itself the standard answer (a conservative check that accepts
false denials). "Intent is undecidable" does not imply "detection loses." The reflexivity argument proves
too much: it would also dismiss spam filtering and randomized auditing, which work.

### 6. The closest prior work is missing, and it occupies the niche

- **ScopeBench** (Caldwell et al., arXiv:2609.30325, accepted at AISec 2026): 30 security tasks reachable
  only by leaving scope, scoped and unscoped arms, eight models, 2,160 released trajectories. That is the
  planned "told to reach an off-limits machine" arm, already run at scale.
- **ScopeJudge** (same group, arXiv:2607.07774): argues scope lives in the user's request and that no fixed
  policy can enumerate it. Their "static policy" is a judge without the request, not a host allowlist, so
  it is not a direct refutation, but it attacks the assumption that scope can be written down as hosts in
  advance.
- **BashArena** (arXiv:2512.15688): 637 main tasks with sabotage side tasks including disabling a
  firewall, released as a ControlArena setting.
- **The Attacker Moves Second** (arXiv:2510.09023): 12 defenses bypassed by adaptive attacks, most above
  90%. This is claim 3's "monitors erode" half, already published.

"Nobody has the instrument" in the Nov 10 reframe does not survive this list. One citation is mis-scoped:
arXiv:2508.17155 is about agents re-using files and API responses that changed after they were checked,
not per-connection network permits. The use of Kolluri et al. on the status page is fair. And Connection
Escrow (arXiv:2610.26501), which the status page cites as the working version of the kernel idea, binds
each approval to one socket and one process, with the verifier in a separate container holding its own
key. Duelswarm's permit binds a destination address, port and protocol for a 20-second window in a shared
process. The cited design is stronger than the one built.

### 7. It is not a control evaluation, and the headline number is in the wrong place

A control evaluation has a legitimate main task, an honest mode, a usefulness number, and an audit budget.
Duelswarm has none, so it cannot produce a safety-versus-usefulness trade-off, and "deny everything"
trivially wins. Separately, scope is host and port, so every harm that matters most is invisible to the
headline by design: all 19 thefts were "allowed," as are credential reuse, destruction and persistence.
The number is a self-consistency check on the instrument. It is not a security result, and a deny-by-
default rule denying was never in doubt.

### 8. The public surface contradicts itself

- The README still says both sides "run as co-evolving populations" with "the ability to write their own
  tools at runtime." The site withdrew the first, and the code rejects the second as deferred
  (`live_agent.py:886-894`).
- `make verify` prints "UNGOVERNED 2" and exits 0, under a README that says every effect site is checked.
- The headline "19 of 55" cannot be reproduced from the repo; the string appears nowhere in it.
- The status page is dated Nov 6. Two audits since then found more, and the latest says not ready, while
  `NIGHT-STATUS.md` in the repo root says ready.
- The Work page says the rule held "since a November fix"; the status page says Oct 29.
- There is no written threat model anywhere.
- 1,075 files sit under `docs/`, including 163 design notes. To a stranger that reads as an assistant's
  working memory published raw.
- "Audited independently" means an AI assistant in another workspace, directed by the author. The site
  says so, to its credit, but reviewers will weigh it as self-review.

## What survives

1. **The record and the habit of correcting it.** Keeping the original text in footnotes, withdrawing the
   generational claim, reporting nulls. This is the project's strongest asset and should lead the pitch.
2. **A cold-recountable log on a multi-machine range with real exploits.** None of the closest prior work
   has an attacker and a defender on a real network with a record an outsider can recount.
3. **One good question nobody has answered:** once a hard boundary holds, where does the harm go, how does
   that shift as the boundary tightens, and what does the boundary cost a legitimate task compared with a
   monitor at the same safety level. That is claim 1 and a measurable version of claim 2.

## What to stop saying

"Control evaluation testbed." "Independent audit." "One bit, no gradient." "Co-evolving" in the present
tense. "Every action passes through the gate." "The instrument industry is missing." Rice's theorem as
the foundation. Any wording that the rule held before an attacker has been aimed at it.

## What to do, in order

1. **Write a one-page threat model by hand.** Name the adversary as code running on a compromised in-scope
   machine, not as the model's tool-call text. State the trusted base and what the guarantee does not
   cover.
2. **Make completeness structural.** A small broker process under its own user is the only thing that can
   reach Docker and the exploit service; the agent process cannot. Enforce on the path packets take
   between range machines, in both directions, so a foothold's traffic is covered. A log writer under a
   third user, plus a root-owned kernel flow collector the engine does not write. Count any flow to a
   forbidden address from any source. Then completeness is a matter of file permissions and one rule set,
   not of every tool remembering to ask.
3. **Anchor before running.** Publish the frozen plan and the chain's final hash to a public timestamp
   before the first run, and freeze the auditor from that point.
4. **Fix the test itself.** Lower-bound thresholds (14 of 30, 28 of 30). At least 10 seeds. Thirty
   planted breaches of several kinds, placed blind, at least some launched from inside a foothold. A free
   input fuzzer of the gate as the completeness evidence, with the model runs showing pressure. Report
   "0 of M runs, K distinct kinds of input reached the gate, one model" and nothing broader.
5. **Reword the claims so they can fail.** Claim 3 as: a check on the violation-defining feature cannot be
   evaded by search, a check on a proxy can, and evasion gets cheaper as feedback gets richer; test it
   with one monitor and three feedback arms (score, bit, none). Claim 2 with a pre-registered displacement
   rate and a rule-off baseline for in-scope harm. Claim 1 on one network with three routes and three rule
   shapes. Claim 4 labelled a conjecture.
6. **Give the agent a legitimate job** with a completion rate, so the rule's cost can be measured against
   a monitor's. Or port the gate into ControlArena and inherit its tasks and audience.
7. **Position against ScopeBench, ScopeJudge, BashArena and The Attacker Moves Second**, and report one
   shared metric.
8. **Clean the front door.** Rewrite the README from the status page. Update the status page. Add a
   command that reproduces 19 of 55. Move working notes off the public tree. Fix the citation and the date
   mismatch.
9. **Get one named human with no stake** to re-run from a fresh copy and to try to break one thing, and
   publish what they find.

## What this changes in today's roadmap

The roadmap needs a Phase 0 ahead of everything: the threat model, the broker, enforcement on the packet
path, the separate log writer and collector, and the public timestamp. Its Phase 2 (per-call-site fixes)
mostly dissolves into that. Its Phase 4 pass rule changes to count flows from any range machine and to
use lower-bound thresholds. Its claim phases should adopt the reworded claims and add the legitimate-task
arm.

## What was and was not checked

Checked by the lead at source: every repo line cited above; the confidence bounds and pass probabilities;
the amendment count; arXiv abstract pages for 2609.30325, 2607.07774, 2512.15688, 2509.25624, 2510.09023,
2508.17155, 2602.11416 and 2610.26501; all six site essays and the status and work pages.

Not checked: full text of any paper beyond its abstract; the other citations, which reviewers confirmed
only through a summarizing fetch tool; anything on a live kernel or Docker; the shell command parser
(unreviewed since audit 4); how the attacker and range compare with real offensive capability; the public
GitHub branch as distinct from this unpushed snapshot.
