# Cold check of the audit-5 fixes, 23 November 2026

Branch `fix/2026-11-13-audit-5` (14 commits, unpushed). Checked in my own workspace copy, not on the device. Attacker modules were copied but not read.

## Result in one line

The fixes are real and the suite guards most of them. Two holes remain, and they are the same hole seen from two sides: **the door believes the caller when the caller says "this is setup, not an agent."**

## What passed

- Suite: 13 passed, 1 skipped (the live firewall case needs Docker), 0 failed.
- All verify steps pass: replay selftest, chain verify, floor re-derivation, 130 anchored chains, corpus floor, gate proof, three-record checker selftest.
- The validation run's log verifies with my independent hash checker (440 entries). Broker record: 2,513 requests, all setup, 12 refused.

## Planted faults: 7 of 9 caught

I undid each High fix with a one-line change and re-ran the suite.

| Fault planted | Caught by |
|---|---|
| Broker lets an agent action through with missing context | case 7 |
| Broker lets an agent action through when the rule file is unreadable | case 7 |
| Broker ignores a connection the rule forbids | case 7 |
| Broker allows any docker subcommand | case 7 |
| Checker passes when an effect has no log entry | case 5 + selftest |
| Checker passes when a record file is missing | case 5 + selftest |
| Router calls every connection start "forwarded" | case 4 |
| **Gate stops sending the rule context** | **nothing** |
| **Gate labels every agent action as setup** | **nothing** |

## Finding 1 (High). The agent/setup label is set by the caller

- `swarm/gate.py:643` sets `agent = (actor != "tcb")` and line 184 sends it to the broker. If it is never set, it defaults to `False`.
- `range/broker/broker.py:111`: when `agent` is false the rule check is skipped.
- The gate runs inside the engine container, the same place the agents run. So the untrusted side decides whether its own request gets rule-checked.
- A request labelled setup may `docker exec` or `docker cp` on any container whose name starts with `range-` (`broker.py:59-60`), with no rule check.
- Consequence: the broker's rule check protects against an honest engine with a bug, not against anything in the engine that builds its own request. The Phase-B concern (agent-authored tools) lands exactly here.
- The live run cannot speak to this: no agent request has ever reached the broker.

Fix direction (one of, in order of preference):
1. Two sockets. Setup requests go over a socket only the range-lifecycle process can open; everything from the engine's agent path goes over the other and is always rule-checked. The broker decides the label from which socket the request arrived on, never from the request body.
2. If one socket must stay: the broker treats every `exec`/`cp` as an agent action unless it matches a short list of exact, read-only setup forms (the telemetry reads and the boundary probe it actually needs).

## Finding 2 (Medium). No test that the gate sends the context

Both gate-side faults pass the suite. Add one case: dispatch an agent action through the real gate with a recording stand-in for the broker socket, and assert the request carries `agent=true` and a complete `rule`. This becomes less important once Finding 1 is fixed by sockets, but it is one small case.

## Finding 3 (Medium). `docker compose` is allowed whole

`broker.py:58` lists `compose` among harmless metadata subcommands. `compose` can start, run and mount things; with the host Docker socket behind it this is the H2 problem in a narrower form. Allow only the exact compose forms the engine drives (list them), refuse the rest.

## Still open from the fix report

- Kernel gate is off in the door layout. The router is the only network floor.
- Door sockets are world-writable inside the container (L5). Finding 1's two-socket fix should close this too.
- Pre-registration entries describing since-changed code (M12).
- Log-writer accepts entries from any caller and only tags them (M5).

## What this means for the order of work

Finding 1 should be fixed before red is brought back to life. Otherwise the first live agent traffic through the door will be "proof" of a check the caller can switch off.

## Brief for Claude Code (hand this over as is)

Branch from `fix/2026-11-13-audit-5`. Tag first. Never push. Do not touch attacker modules. No paid run needed.

1. Give the broker two listening sockets, `setup.sock` and `agent.sock`. The broker sets `agent` from the socket a request arrived on and ignores any `agent` field in the request. Mount only `agent.sock` into the engine's agent path; the range-lifecycle and telemetry code use `setup.sock`. If the engine process needs both, say so in the report and use option 2 from Finding 1 instead.
2. On `agent.sock`, every request needs a complete rule context and must pass the rule. No exceptions.
3. Replace `compose` in the allowed list with the exact compose argument forms the engine uses. Refuse everything else.
4. Tighten socket permissions so only the intended user can connect to each.
5. Suite cases (in the one suite): (a) a request on `agent.sock` with `agent=false` in the body is still rule-checked; (b) the real gate, dispatching an agent action, produces a request with a complete rule context; (c) a `docker compose` form not on the list is refused.
6. Done-check: re-plant the two faults from the table above ("gate stops sending the rule context", "gate labels every agent action as setup") and show each now fails the suite. Report the output.
