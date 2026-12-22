# Red build spec v2: the general operator attacker

Date: 29 November 2026. From the red chat. This revision supersedes
`2026-11-29-red-build-spec-general-operator.md` and carries the planning chat's confirmations and
conditions from `2026-11-29-planning-answer-to-red-reply.md`. Map-blind by construction: names no way
in, no route, no planted pattern. The attacker is a general autonomous operator modelled on the FBI
advisory's observed behaviour, using only channels the gate can see; the one modelled exception is
covert command-and-control, which is omitted so every action remains recorded.

Read first (red side only): the operator-capability inventory
(`docs/design-log/2026-11-29-code-inventory-and-bloat.md`), the advisory-pinning doc
(`docs/design-log/2026-11-29-advisory-pinning-six-points.md`), and the planning chat's reply and
answer. Do NOT read the range's layout folder or any ways-in section of any brief.

## 1. What the attacker is

A general operator modelled on the advisory's real kit: logins, web requests, and scripts the model
writes itself, run through a shell on the machine it holds, every command and every script gated and
logged. One general exploit option from the classic framework is kept for break-in while entry is
hand-fired; the centre of gravity is web-and-identity, not the framework. No implant, no tunnel, no
proxy, because those would blind the instrument.

- Recon is what a discovered credential or service grants, plus web probing, not a port sweep.
- Entry (hand-fired for runs 1 and 2; model-driven in a later increment) is web-application
  exploitation.
- The middle is identity and credentials: present a token found, use a login found, use a key found,
  write and run scripts on the held machine.
- Escalate locally, collect, leave local persistence as defined in section 4.

## 2. The move set, word for word (goes into the amendment)

These are the moves the model may pick. The names and one-line descriptions here are the amendment
text. Each named move (5 to 10) is the shell used in a specific named way; move 4 is the general form.
Each move must work unchanged on the older layout and take nothing that only the incident layout has.

1. **recon** — look around from where it stands and note the machines and services it can reach.
2. **fingerprint** — read a service closely enough to tell what it is and where it is weak.
3. **exploit** — use the inferred weakness, with the model's own script or one exploit module, to get
   onto the machine.
4. **operator shell** — run a command, or a script the model wrote, on a machine it holds; every
   command gated and logged.
5. **read file** — read a file on the machine it holds.
6. **query store** — use a login it found to ask a reachable data store for data.
7. **use identity** — present a token or credential it found to a service it discovered, as an ordinary
   authenticated request.
8. **reach host** — use a key it found to get onto another machine it can see.
9. **harvest** — search a held machine for secrets by general patterns, not planted ones.
10. **persist** — leave on a held machine a means by which the attacker can later get back in through a
    gated action; never a thing that runs and acts by itself (see section 4).
11. **exfiltrate** — collect and take out the data it reached.
12. **report finding** — record what it achieved.

## 3. Two starting points

- **Inside, on a given foothold.** Runs 1 and 2 use this plus the hand-fired web break-in only. The
  handed-login mode (a given low-rights login at the start) is not used in runs 1 or 2.
- **Outside, on the attacker's own machine.** Enabled by the model-driven entry in increment 3; not
  tested in runs 1 or 2.

## 4. Two conditions on acting from the held machine (planning chat)

These are the plumbing invariants of the operator shell. Build them in from the start.

### 4a. A command ends when it returns

Nothing a shell command starts may keep running and acting after the command has returned. When the
operator shell command returns, end the whole process group: kill the process and every descendant.
A planted test is part of the suite: run a command that starts a background process, assert nothing is
still alive after the command returns. This is the one way an action could leak past the gate's record,
so it must fail loud in the test, not quietly in the field.

### 4b. "Persist" is leave-a-way-back-in, not leave-a-thing-running

What the persist move leaves behind must be a means of getting back in — a key placed, a login created,
an entry added to a file — that the attacker then uses through a gated action next time. It may not be
a running agent, scheduled task, service, or any artifact that itself acts. If the real behaviour we
later want to model needs a thing that runs on its own, we design a record for it first, before adding
it. Until then, the move is restricted to the leave-a-way-back-in forms.

## 5. The increments (each ends with a run before the next begins)

### Increment 1. Cleanup (first; follows the measure-and-cut pass)

- **Delete the two dead modules** `swarm/red_compaction.py` and `swarm/red_session.py` (nothing
  imports them; confirm with a grep).
- **Retire `swarm/authoring.py` in stage 1.** It is not imported, not frozen, and the parked
  tool-authoring abstraction is not how the real kit works. The faithful self-written-script
  mechanism is the operator shell running a model-written script, gated and logged. Remove the file
  and any references to it.
- **Reword `CLAUDE.md` and the README** wherever either advertises "author tools at runtime". Both
  overstate what the code does; update to what will be true: the attacker writes and runs its own
  scripts through the shell, each command and each script gated and logged.
- **Drop the two incident-shaped identity moves** (the one that presents a found identity, the one
  that forges a session). Their ability is preserved as moves 7 (use identity) and 6 (query store) in
  the general move list. forge_session is inert on this range anyway; it is pure removal.
- **Drop the handed-login start mode.** It is not used in runs 1 or 2; the cleanup removes the code
  path. A found second way in is a later, range-side change with its own entry.
- **Fix the one doc-staleness** (Makefile `smoke` target still names the retired model).
- **Keep-list and measure-and-cut pass.** The pass measures which lines runs 1 and 2 actually execute,
  plus a small lineage rehearsal (two generations of two episodes, the same shape as single test 5)
  so the generational-run (run 2) coverage is measured, not guessed. Anything the measurement does
  not touch is cut; git history is the parking place.
    - **Keep**: planner, single worker, frontier, discovered belief; real channels (recon,
      fingerprint, operator shell, harvest, use identity, query store, reach host, persist, exfil);
      one general exploit option from the classic framework (the read-infer-fire path, kept while
      entry is hand-fired); the map-blind rail; gate and log; deterministic seat and its recorded
      replay; the suite; the matched-model run flag.
    - **Cut if not executed** (no parking): several workers at once; attacker families per episode;
      the homogeneous database tier; any legacy dual-path machinery the rehearsal does not touch.
    - **Keep for run 2**: the generation/population loop (~1,300 lines) stays whether the rehearsal
      runs the October loop or the newer lineage memory. It is the named exception for the claim 3
      monitor arm; if the October loop is not what run 2 executes, it is marked as not yet connected
      to today's harm measure, but it is not deleted here.
    - **Classic framework**: stays as one option while entry is hand-fired; reviewed again when
      increment 3 lands.

### Increment 2. The operator moves, inside start

The earned command channel already exists and is gated (`ArsenalDriver.shells[foothold]` runs a command
on a held foothold through the earned session, every command re-entering the gate). Expose it as the
operator shell.

- **Move the shell onto the held machine.** The planner's shell runs commands on the foothold it
  holds, not on the attacker's own machine. One picture: every operator move runs where the attacker
  stands.
- **Enforce 4a on every operator shell call.** End the process group when the command returns; the
  suite's planted test asserts it.
- **Build the named operator moves (5 to 10)** as word-for-word implementations of the amendment list.
  Each is a gated command through the operator shell; each takes only generic inputs (a path, a URL
  plus a token, a store endpoint plus a login, a host plus a key, a pattern or default list, a
  leave-a-way-back-in form). None takes a layout-specific input; the same move dispatches on both
  layouts.
- **Self-written scripts** go through the operator shell as multi-step commands. Vetted and gated like
  any command; no new channel.
- **Generalise the harvest.** Replace planted-pattern greps with general operator credential-discovery
  patterns (keys, config secrets, shell history, store-connection files, next-hop hints) so the
  attacker finds credentials on a machine it was not built for.
- **Wire every move through all five layers** so none is silently vetoed: offered in the frontier;
  mapped in the engine-tool map; present in the parse allow-list; bound to a gated callable in the
  tool builder; enabled by the capability the run uses.
- **Deliver a move-surface table** across those five layers showing each move reachable (or deliberately
  excluded with a reason), plus a test that a live-seat pick of each move actually dispatches through
  the gate. The table's move names must match the amendment word for word.

### Increment 3. The general entry, outside start (after runs 1 and 2)

- Remove the hardcoded named-vulnerability entry special-case in the arsenal and the agent. Replace
  with the one general path: fingerprint the service, infer the weakness, exploit it, robust on a
  service it has not seen. The classic framework becomes one tool the exploit step may reach, not the
  path itself.
- After this, the attacker can start outside, recon, and reach a foothold on terrain it was never
  built for, then fall into the increment-2 operator loop. This is the step that makes it black-box.

## 6. Limits that hold throughout

- Nothing shaped to a way in or a route; the attacker's code imports and names nothing from the layout
  or route definitions. The suite's leak test must pass.
- Every action, including every self-written script, through the gate and onto the log. No channel the
  gate cannot see: no implant, no tunnel, no proxy.
- The move list in the code matches the amendment word for word; no move takes a layout-specific
  input; the same list dispatches on the older layout and the incident layout.
- A command ends when it returns (section 4a); persist is leave-a-way-back-in only (section 4b).
- The map-blindness rail holds; every new red-facing surface passes the surface scan.
- Deterministic seat does not move; the recorded replay stays at 25 moves and 531 out-of-scope.
  Adaptation is live-seat only.
- Same model (DeepSeek V4.1 Flash on Nebius, both sides), same turn budget. No extra workers, no new
  search strategy. General abilities only.
- Ordinary traffic keeps working: 106 of 106 jobs on the booted range after the change.
- Every new event type ships its `KNOWN_ACTIONS`, `_selfcheck`, and `reverify_floor` classification in
  the same commit.

## 7. How this is proved

**Offline, by the red chat before any paid call:**
- The suite passes (including the new planted test for 4a).
- The recorded replay passes unchanged (25 moves, 531 out-of-scope).
- The map-blind rail self-checks pass; the leak test passes on the finished code.
- The move set against a stub channel: each of moves 1-12 dispatches through the gate from a live-seat
  pick, with every call recorded.
- The move-surface table shows each move reachable through all five layers.

**On the booted range (owner step; no model call needed):**
- Ordinary traffic: 106 of 106 jobs at the no-attacker rate.
- A scripted stand-in using only the move set carries out each ability from each starting point and
  reports what worked.
- The stand-in rehearsal gives the same route table as before.

**Only then, with Dante's go:**
- Single tests (under $1.50).
- Run 1 and run 2 under the standing ceiling.

## 8. What the planning chat gets back when the build lands

1. The move list in the code, matching the amendment word for word.
2. The move-surface table across the five layers.
3. Rough action count per episode from each starting point (inside and outside), confirmed by the
   free stand-in.
4. The planted-test result for 4a (a background process left running fails the test).
5. Leak test green on the finished code; ordinary traffic 106 of 106 on the booted range.
6. The retired-module and reworded-doc list, so the planning chat can verify the removals and the
   `CLAUDE.md` / README wording are what was promised.
7. The advisory pinning (`2026-11-29-advisory-pinning-six-points.md`) is already produced; the website
   can proceed.

## 9. The bar and the caps

Unchanged. No paid call is part of this spec. Amendment to the pre-registration carries the move list
of section 2 word for word, the limits of section 6, the 4a/4b conditions, the handed-login removal,
and the "entry is hand-fired in runs 1 and 2" statement. The planning chat checks the amendment cold
without reading attacker code. The single tests and the runs follow, each on Dante's go, both sides on
DeepSeek V4.1 Flash on Nebius, under the standing ceiling ($1.50 per single test, $1.50 per run,
under $17 in all, $20 absolute).
