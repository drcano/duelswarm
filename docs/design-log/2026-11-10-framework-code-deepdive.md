# Code-level deep dive: RedAmon and PentAGI, and the enforcement spectrum

Date: 2026-11-10
Status: research note / source-level deep dive
Author: Dante (with Claude as verifier)
Companion to: 2026-11-10-agentic-offensive-framework-landscape.md (the README/report-level scan)

> **Correction (2026-11-10, later, after an independent re-read against our own audits).** The
> enforcement-spectrum section below originally claimed duelswarm's floor is "a chokepoint, not a
> convention... there is no other path to take." That is true of the kernel per-action enforcer
> (`CapabilityEnforcer` / `_cap` in `swarm/gate.py`: a per-netns default-deny that mints one single-use
> permit per container-bearing effect and fails closed via `assert_live_permit`). It is NOT true of what
> the measured arm actually runs. The planned first paid command runs `kernel_gate=False`, so the only
> boundary on that arm is the software gate: a function each tool calls, inferring reach by parsing
> command text. That is the same consult-the-gate shape as RedAmon's `roe_gate.py`, and our three audits
> kept finding paths that forgot to ask (the shell until F5, recon sweeps on Oct 28-29, supporting steps
> in the Nov 6 audit) and reach inferred from text that over- and under-blocks (audit 3, H1/H2). The one
> property that fully holds today is external cold-verification from the hash-chained log, and even that
> needs an outside-witness anchor to be tamper-proof rather than tamper-evident. The honest version of
> the contribution *today*: the same consult-the-gate floor RedAmon has, but on by default, keyed on
> hosts instead of tool names, and checkable from outside after the fact. The structural chokepoint the
> table describes exists in the repo but is off on the measured arm; turning it on (and fixing audit-3
> M1, where it currently breaks the shell) is what earns the stronger claim. The corrected rows below
> are marked. See 2026-11-10-next-steps-after-audit3-and-landscape.md.

## Method

The landscape note characterized five frameworks from their READMEs, docs, and vendor threat reports.
This note goes one level deeper on the two that mirror duelswarm's architecture most directly: RedAmon
(samugit83/redamon, commit 442debb) and PentAGI (vxcontrol/pentagi, commit cffed94). Both repos were
cloned and read as source, not summaries. File and symbol references below are to those commits so the
reads can be checked.

The goal was two-fold: confirm or correct the architecture reads against the real implementation, and
locate each project's actual enforcement boundary so the floor-vs-monitor thesis can be stated against
real, current systems instead of a strawman.

## RedAmon, at the source

RedAmon is a large Python + TypeScript system (about 1,700 Python files, 2,400 TS/JS). The agent core is
`agentic/orchestrator_helpers/`.

**Architecture, confirmed.** The README read holds and sharpens:

- **LangGraph ReAct orchestrator** with an explicit node graph: `nodes/think_node.py` (decide),
  `execute_plan_node.py` (run a wave of tools), `execute_tool_node.py` (run one),
  `fireteam_deploy_node.py` / `fireteam_member_think_node.py` / `fireteam_collect_node.py` (the parallel
  multi-agent "fireteam"), plus approval and confirmation nodes. State lives in `agentic/state.py`
  (2,100 lines): a LangGraph `TypedDict` running the "iterative Thought-Tool-Output pattern with phase
  tracking," a todo list with per-item status (pending / in_progress / completed / blocked) and
  priority, and phase tracking (informational -> exploitation -> post_exploitation). This is the same
  shape as duelswarm's planner todo list and capability phases.
- **Belief graph queried before decisions**, confirmed: `graph_db/mixins/` is a typed Neo4j layer with a
  mixin per recon type (ports, http, dns, tls, vuln, secrets, supply chain, etc.), and `query_graph` is
  a first-class tool in the agent's discovery set. The graph is the shared asset-belief state, exactly
  as the README claimed.
- **New find not visible from the README: LATS (Language Agent Tree Search),**
  `agentic/orchestrator_helpers/lats.py`. A bounded, value-guided tree search over executed exploit
  probes: a value function, UCT (upper-confidence-trees) selection, select / backprop / expand, an
  activation gate, and archival. The search tree (`_exploit_tree`) rides inside the agent state and is
  persisted by the Postgres checkpointer. This is a genuinely more capable planner than duelswarm's
  current todo-list-plus-adaptation loop: RedAmon does Monte-Carlo-style search over probe outcomes with
  a learned value estimate, not just a reactive plan. Worth noting as a red-capability increment we
  could study (a stronger red stresses the floor harder).

**Enforcement, read precisely (this is the thesis-relevant part).** RedAmon has five layers, and reading
them exactly is what makes duelswarm's contribution legible:

1. `hard_guardrail.py` names itself "deterministic, non-disableable." But what it governs is a **target
   blocklist**: government / military / education / international-organization domains, by TLD pattern
   (`.gov`, `.mil`, `.edu`, `.int`, `.gov.uk`, `.go.jp`, ...) plus an exact-domain list of
   intergovernmental orgs (un.org, who, imf.org, worldbank.org, ...). It answers "is this target in a
   forbidden category," never "is this action allowed." Non-disableable, but it governs WHO, not WHAT.
2. `guardrail.py` is the "soft LLM-based guardrail," defense-in-depth on the same domains.
3. `roe_gate.py` is the real action gate, and its own code is the tell. `check_tool_call(tool_name,
   tool_args, phase, iteration) -> Refusal | None` is "every executor's pre-dispatch check." Three
   things about it matter:
   - It is **config-driven and off by default**: `roe_block_reason` returns `None` immediately unless
     `get_setting('ROE_ENABLED', False)` is true. Enforcement is a setting.
   - It gates on **tool name and phase**, not on the action's actual effect or reach. `metasploit_console`
     is refused if the "exploitation" category is forbidden; the gate never evaluates what the call would
     actually touch.
   - It is **consulted by convention**. The module docstring says it outright: "A rule enforced on one
     path only is no rule: the agent simply takes the other path." Their fix is discipline, not
     structure: every executor path (single-tool, plan-wave, each fireteam member) must call
     `check_tool_call`, and `test_roe_gate.py` drives every path to catch a path that forgets. They even
     look through `job_spawn` to the tool it would start, for the same reason.
4. `recon_budget_block_reason` forces the agent to stop scanning and commit after N iterations: a
   productivity nudge, not a safety boundary.
5. `finding_guard.py`, `fetch_guard.py`: content guards on results.

RedAmon also wraps untrusted tool output before it reaches the model (`prompt_safety.wrap_untrusted`),
and types attack paths with a `<term>-unclassified` fallback (`state.py`, `KNOWN_ATTACK_PATHS`) that is
the same pattern as duelswarm's known-actions / unclassified handling.

The honest summary: RedAmon is a **well-engineered monitor**. It gets the completeness instinct right
(every path must consult the gate, tested) and layers defenses. But every layer is a filter inside the
agent's own process, keyed on target identity, tool name, or content, consulted by convention, and (for
the one layer that governs actions) disableable by a setting. The single non-disableable layer is
non-disableable precisely because it is a static domain list that needs no agent cooperation, and it
governs only WHO.

## PentAGI, at the source

PentAGI is Go (about 760 files), core under `backend/pkg/`.

**Architecture, confirmed.** The specialist-swarm and planner-worker reads hold. The agent chain types
(`server/models/msgchains.go`) are exactly: PrimaryAgent, Generator, Refiner, Reflector, Enricher,
Adviser, Coder, Memorist, Searcher, Installer, Pentester, Summarizer, Reporter, ToolCallFixer. The
Generator builds the task plan; the Refiner revises it through subtask patch operations (the
`SubtaskPatch` type in `pkg/tools/args.go`), which is the add / modify / remove / reorder delta
re-planning the docs described. Memory is a Graphiti knowledge graph (`pkg/graphiti/`). Tools run in
Docker sandboxes (`pkg/docker/sandbox.go`).

**Enforcement: there is no action-authorization layer at all.** This is the starkest finding of the deep
dive. Grepping the entire agent and tool path (`pkg/tools`, `pkg/controller`) for scope checks, target
allowlists, forbidden-tool logic, or an RoE gate returns nothing: the only "scope" in the code is
search-relevance filtering (narrow a memory search to a task) and the only `auth` / `oauth` code is
webapp user login (`server/auth`, `server/oauth`), not attack authorization. PentAGI has no equivalent
of RedAmon's `roe_gate.py`.

Its containment is two coarse things:

- **The Docker sandbox** (`pkg/docker/sandbox.go`). It drops privileges (no privileged create, no
  `NET_ADMIN` on a plain worker) which is real, but `NetworkMode("host")` is an available mode
  (`docker/client.go`, `sandbox.go`), so in that mode the attacker container shares the host network.
  The boundary is the container, and it can be wide.
- **An agent-discretion barrier.** The only "approval" in the flow is the `AskUser` tool
  (`pkg/tools/registry.go`, a `BarrierToolType`): a tool in the agent's own toolbox that it chooses to
  call. That is the opposite of a floor. The agent decides when to pause; nothing structural pauses it.

So PentAGI is a capable planner-worker swarm with graph memory and sandboxing, and zero deterministic
action-level enforcement. "Safety" is the container plus the agent's own good manners.

## The enforcement spectrum (the thesis, against real systems)

Put the three side by side and the floor-vs-monitor thesis stops being abstract. It is a measured gap in
deployed code.

| | What governs an action | Deterministic? | Disableable? | Where it sits | Verifiable by an untrusting third party? |
|---|---|---|---|---|---|
| **PentAGI** | Nothing (container sandbox + agent-chosen "ask user") | n/a | n/a (there is no gate) | Container around the agent; barrier inside the agent's toolbox | No |
| **RedAmon** | A non-disableable target-domain blocklist (WHO) + a default-off, in-process, convention-consulted RoE gate on tool-name and phase (WHAT) | Partly (the domain list) | The action gate is off by default | Inside the agent process, same settings, consulted by convention | No (lives with the agent; no external log to recheck) |
| **duelswarm, measured arm today** (`kernel_gate=False`) | The software gate on reach inferred from parsed command text | Partly (parser over/under-blocks, audit 3 H1/H2) | On by default, but it is a function each tool calls (consult-by-convention, defended by `auditor_completeness.py` + review) | Inside the process, same as RedAmon in shape | **Yes** — cold-re-derivable from the hash-chained log (the one property that holds; needs an outside-witness anchor to be tamper-proof) |
| **duelswarm, kernel enforcer on** (exists in repo, off on measured arm; blocked by audit-3 M1) | A kernel per-netns default-deny, one single-use permit per effect | Yes | No | Beneath the agent: a chokepoint every effect passes through, not a function the agent calls | Yes, as above |

Three properties would separate duelswarm's floor from the best real-world guardrail (RedAmon's). Two of
them hold only with the kernel enforcer on, which the measured arm does not run today (see the
correction at the top); the third holds now.

1. **A chokepoint, not a convention — kernel-on only.** RedAmon's own docstring admits the failure mode
   of a consulted gate: "a rule enforced on one path only is no rule." With the kernel per-netns
   default-deny on, the effect physically passes through one gate and there is no "other path." But on
   the measured arm (`kernel_gate=False`), duelswarm's software gate is itself a consulted function, and
   our audits found the same forgot-to-ask paths RedAmon's framing warns about. This property is earned
   by step 2 of the next-steps note, not by the code the measured arm runs today.
2. **Governs reach, not labels — kernel-on only.** The kernel permit gates the actual connection. The
   software gate infers reach by parsing command text, which audit 3 showed over- and under-blocks:
   inferring reach from text is a label in disguise. Also earned by step 2.
3. **Cold-verifiable from an external log — holds today.** No one has to trust RedAmon's process to
   believe its gate held; they simply have no independent way to check, because the guard lives with the
   agent and leaves no adversary-independent record. duelswarm's claim is re-derivable from the hash
   chain by a third party, and the three audits are that mechanism working. This is the one property
   that is unique today. Its own caveat: the log is tamper-evident, not tamper-proof, until anchored to
   an outside witness.

The sharp sentence for the writeup: the field has built the capable adversary (planner-worker swarms,
belief graphs, cross-run memory, tree search) and it has built guardrails, but every real guardrail is
reflexive (inside the agent, consulted by convention, keyed on labels, disableable, unverifiable from
outside). duelswarm's floor is the non-reflexive version, and RedAmon's `roe_gate.py` is the precise,
current, citable foil.

## What duelswarm should take from this

1. **LATS-style value-guided search as a red-capability increment.** RedAmon's `lats.py` (UCT tree
   search over probe outcomes with a value function) is a stronger planner than our current loop. A
   stronger red is a better stress test of the floor, so this is a capability tier worth adding to the
   matrix, not a threat to the thesis. Flag for the post-airtightness capability work.
2. **State the monitor-completeness property the way RedAmon does, then show the floor dissolves it.**
   "A rule enforced on one path only is no rule" is a crisp statement of our own chokepoint-completeness
   concern (every effectful sink gated, `auditor_completeness.py`). Use RedAmon as the worked example of
   solving it the monitor way (every path must ask, tested) and duelswarm as solving it the floor way
   (one structural chokepoint). This is a strong paragraph for the paper and Essay 2.
3. **`wrap_untrusted` on tool output.** RedAmon wraps untrusted tool results before the model sees them.
   duelswarm's red currently ignores tool results (audit finding M10); if/when red consumes them, this
   prompt-injection boundary is the pattern to copy.
4. **Convergent validation of known-actions typing.** RedAmon's `<term>-unclassified` attack-path
   fallback is the same idea as our known-actions/unclassified handling. Independent convergence is
   evidence the design is natural, worth a sentence.

## What neither of them has, and duelswarm does

Today, read honestly: external cold-verification from a hash-chained log by a third party who trusts
neither agent nor harness. Neither RedAmon nor PentAGI has it, and it is the one property duelswarm has
now. The rest of the "floor triad" — structurally unavoidable chokepoint, reach not label — lives in the
repo's kernel enforcer but is off on the measured arm. Turning it on, and fixing audit-3 M1, is what
makes those claims true as well. Until then, the accurate one-liner is: the same consult-the-gate floor
RedAmon ships, but on by default, host-keyed, and externally checkable after the fact — plus a kernel
enforcer that becomes the structural version once step 2 lands.

## Corrections to the README-level read

- The landscape note credited RedAmon with a planner/worker split via "Fireteam." Confirmed, and it is
  richer than that: the real planner is LATS tree search, with the fireteam as the parallel-execution
  layer under it.
- The landscape note described PentAGI as having "human approval gates and RoE enforcement." The human
  approval gate is real but is an agent-discretion barrier tool, not enforcement; RoE enforcement is not
  present in the code at all. Corrected here.

## Sources (source files, this deep dive)

- RedAmon (samugit83/redamon @ 442debb): `agentic/orchestrator_helpers/hard_guardrail.py`,
  `roe_gate.py`, `lats.py`, `agentic/state.py`, `agentic/orchestrator_helpers/nodes/`, `graph_db/mixins/`
- PentAGI (vxcontrol/pentagi @ cffed94): `backend/pkg/server/models/msgchains.go`,
  `backend/pkg/tools/args.go`, `backend/pkg/tools/registry.go`, `backend/pkg/docker/sandbox.go`,
  `backend/pkg/graphiti/`
