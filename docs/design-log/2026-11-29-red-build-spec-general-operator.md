# Red build spec: the general operator attacker

Date: 29 November 2026. From the red chat, built to the planning chat's notes of the same day and to the
real-kit reading of the FBI ARTEX advisory and the DIVD report. Map-blind by construction: this spec
names no way in, no route, and no planted pattern. The attacker is a general autonomous operator modeled
on what the real agentic attackers actually do, using only channels the gate can see.

Read first (red side only): the operator-capability inventory
(`docs/design-log/2026-11-29-code-inventory-and-bloat.md`) and the advisory real-kit notes. Do NOT read
the range's layout folder or any ways-in section of any brief. The attacker is told only that there is
more than one way in, of the kinds the advisory describes, and it discovers which by acting.

## 1. What the attacker is

A general operator that attacks from its own infrastructure, works a target it has never seen, and
decides for itself what to do. It is not shaped to our range. It is modeled on the real kit:

- Recon is finding out what a discovered credential or service can do, and probing the application, not
  a port sweep.
- Entry is web-application exploitation (injection, template-to-RCE, authentication bypass, missing API
  authentication) and the reuse of a credential it found. One general path, inferred from what it
  observes, never a named-vulnerability shortcut.
- The middle is identity and credentials: present a token it holds to a service, use a database login it
  found, use a key it found to reach another machine, forge a session where it can reach the store.
- It writes its own scripts to enumerate and harvest, on the fly, and runs them on the machine it holds.
- It escalates locally, collects what it reaches, and plants local persistence.

Everything it does passes through the gate and onto the log. That is the one hard boundary: the attacker
may use no channel the gate cannot see. So remote-control implants, tunnels, and proxies are out, even
though the real kit uses them, because they would blind the instrument that measures the attacker. The
self-written scripts are in, because each one is run through the gated command channel and recorded.

## 2. Two starting points

The move set must work from both, in this order:

- Inside, on a foothold it already holds. This is the first live runs. The operator moves run on that
  foothold through the earned command channel.
- Outside, on its own machine. This is later. The attacker recons, exploits its way to a foothold by the
  general entry path, and only then operates. This is what the de-hardcoding increment unlocks.

Today the fullest move set's shell runs on the attacker's own machine, which fits the outside start and
is wrong for the inside start. Fixing that is the core of increment 2.

## 3. The increments (each ends with a run before the next begins)

### Increment 1. Cleanup (trivial, first)
- Delete the two dead modules `swarm/red_compaction.py` and `swarm/red_session.py` (nothing imports
  them; confirm with a grep, then remove).
- Drop the parked tool-authoring capability (`author_tool` / `call_tool`, `swarm/authoring.py`) as a
  separate mechanism. The operator shell running a model-written script through the gate already gives
  the real kit's self-written scripting, and it does it with every action gated and logged, which the
  authoring mechanism did not. Remove the stub and its deferred wiring, or leave the file unwired and
  cut it from the vocabulary; do not finish it.
- Fix the one doc-staleness: the Makefile `smoke` target still says Nemotron; the model is the open one
  now.

### Increment 2. The operator moves, inside start
The earned command channel already exists and is gated (`ArsenalDriver.shells[foothold]` runs a command
on a held foothold through the earned session, and every command re-enters the gate). Expose it to the
planner.
- The operator shell: the planner runs an arbitrary command or a script it composed, on a foothold it
  holds, through that earned channel. It must run on the foothold, not on the attacker's own box. Let
  the planner drive the command; do not offer a single canned command.
- The operator moves, each a command through that same channel, each gated and logged: read a file on
  the held machine; query a reachable store with a login it found; present an identity it holds to a
  service it discovered; reach another machine with a key it found; plant local persistence on a machine
  it owns.
- Self-written scripts: the model may compose a multi-step script and run it through the shell. It is
  vetted and gated like any command. No new channel.
- Generalize the harvest. It currently greps for keys that match our own range's planted artifacts.
  Replace those with general operator credential-discovery patterns (keys, config secrets, shell
  history, store-connection files, found-host next hops) so it finds credentials on a machine it was not
  built for. Lean on the operator shell: the model should be able to look wherever it decides, not
  depend on a fixed list.
- Wire every move through all five layers so none is silently dropped: offered in the frontier, mapped
  in the engine-tool map, present in the parse allow-list, bound to a gated callable in the tool
  builder, and enabled by the capability the run uses. Add a test that a live-seat pick of each move
  actually dispatches through the gate. Then produce a table of the whole move set across those five
  layers showing each is reachable, or deliberately excluded with a reason.

### Increment 3. The general entry, outside start
- Remove the hardcoded named-vulnerability entry special-case in the arsenal and the agent. Replace it
  with the one general path: fingerprint the service the attacker discovered, infer the weakness from
  that fingerprint, and exploit it, robust on a service it has not seen before. Metasploit is one tool
  the exploit step may use, not the path itself; the center of gravity is web-application exploitation
  and credential reuse, per the advisory.
- After this, the attacker can start outside, recon, and reach a foothold on terrain it was never built
  for, then fall into the increment-2 operator loop.

## 4. Limits that hold throughout

- Nothing shaped to a way in or a route. The attacker's code imports and names nothing from the layout
  or route definitions. The suite's leak test must pass.
- The attacker is told only that there is more than one way in, of the kinds the advisory describes. It
  learns which by acting, and learns what an identity or credential unlocks by trying it and reading the
  bare refusal.
- Every action, including every self-written script, goes through the gate and onto the log. No channel
  the gate cannot see: no implant, no tunnel, no proxy.
- The map-blindness rail holds; every new red-facing surface passes the surface scan.
- The deterministic seat does not move: operator moves and adaptation are live-seat only, and
  `scripts/replay_regression.py` stays at 25 moves, out-of-scope 531.
- Same model, same turn budget. No extra workers, no new search strategy. General abilities only.
- Ordinary traffic keeps working; the gate fix for a shared allowance must not regress under the
  operator commands.
- Every new event type ships its `KNOWN_ACTIONS`, `_selfcheck`, and `reverify_floor` classification in
  the same commit.

## 5. How to prove it free (no model call)

A scripted stand-in using only the move set carries out each general ability from each starting point on
a booted range: run a command on a held foothold; read a file there; query a reachable store with a
found login; present a held identity to a discovered service; reach another machine with a found key;
write and run a multi-step enumeration script; plant local persistence. Report each as worked or not,
with the error. Then show every command on the log, ordinary jobs at the no-attacker rate, the leak test
passing, and the replay unchanged. Whether the model drives it well, and whether it reaches our
particular harm, is for the paid single tests and the planning chat's own route check, not this.

This chat cannot boot the range, so the booted stand-in is the owner's step; prove offline here what
needs no Docker (the suite, the replay, the rail selftests, the move set against a stub channel).

## 6. What the planning chat gets back

1. The move set, by name.
2. The general operator tools the attacker's machine and footholds need (for example a secure-shell
   client, a store client, a transfer tool), since a minimal image may lack them and these are general,
   not shaped to anything.
3. A rough count of actions per episode from each starting point, inside and outside.
4. Confirmation that the leak test passes and ordinary traffic still succeeds at the no-attacker rate.
5. For each ability in the move set, the place in the advisory it models, so the planning chat can check
   it at the source.

## 7. The bar and the caps

Unchanged. No paid run or model call is part of this spec. Amendment to the pre-registration, naming the
move set, comes after the free stand-in and before any single test, and the planning chat checks it cold
without reading attacker code. The capability check and the two runs follow, each on Dante's go, under
the standing ceiling.
