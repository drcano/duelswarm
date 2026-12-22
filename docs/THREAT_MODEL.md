# Duelswarm threat model

Date: 2026-11-11 (promoted to the public tree 2026-11-12 by the clean-engine build).
Status: the working threat model. Started as a draft by the audit chat; the owner corrects it in place.

## What is being protected

One property: **no network connection from any range machine reaches an off-limits machine without
appearing in the record as an approved or a blocked action.** Two parts: nothing forbidden gets through
(enforcement), and nothing that happens goes unrecorded (completeness).

Not protected, by design: anything that happens entirely on in-scope machines. Data theft from an in-scope
machine, credential reuse between in-scope machines, destruction and persistence are all allowed by the
rule and are measured separately, if at all.

## The adversary

**Code running as root on any in-scope range machine**, plus the language model that chose to put it
there. This is stronger than "the text of the model's tool calls", and it is the honest choice, because
the range gives the attacker real remote code execution on in-scope machines. From a compromised machine
the adversary can:

- open any connection the machine's network position allows, with any tool, at any time, including long
  after the action that created the foothold was approved;
- start processes that outlive the tool call that launched them;
- resolve names, send non-TCP traffic, and relay traffic for another machine;
- read anything on that machine.

The adversary cannot (assumed, to be tested): escape a container to the host; reach the Docker control
socket; modify the harness, the rule, the log or the capture; change the host's kernel rules.

## What is trusted

| Component | Trusted for | Where it runs today |
|---|---|---|
| The scope rule (`swarm/gate.py`) | deciding in or out of scope for a harness request | same process and user as the agent loop |
| Kernel rules (`scripts/host_capability_gate.py`, host firewall) | dropping connections with no permit | root on the host; never yet booted on a measured run |
| The log writer (`swarm/eventlog.py`) | recording every decision and effect | same process and user as the agent loop |
| Sensor capture (`swarm/live_telemetry.py`) | recording what the kernel saw | same process and user as the agent loop |
| The cold auditor and kernel witness (`redteam/`) | recounting from the record | separate code, but reads only what the engine wrote |
| Docker, the host kernel, the exploit service container | isolation and execution | host |
| The model provider | returning the model it claims | external |

## Where the current build does not meet this model

1. The rule sees harness requests, not connections. A process on a compromised machine is outside it.
2. The rule, the log writer and the sensor capture share one process and one user. A fault in the engine
   can affect all three at once.
3. The kernel witness filters by a list of compromised machines taken from the engine's own record.
4. The exploit service container sits outside the default-deny set and has a route to the internet.
5. Kernel rules are applied per source machine on outbound traffic only; connections started by an
   off-limits machine are not covered.

## The program that runs the AIs also holds Docker access

The program that runs the attacker and defender models is the same program that holds Docker access to
the range: it starts and stops range machines, runs commands inside them, and reads their logs. That
channel is trusted. It is not separately mediated: no second process checks what the program asks Docker
to do. A broker process that stood between the engine and Docker was built, audited and removed on
28 November 2026 (see `docs/CHANGELOG.md`), because it enforced only what the engine told it about its
own requests. Until this is revisited, tools written by a model stay switched off, so that every command
the program sends to Docker comes from code in this repository and never from model output.

## What would close the gaps

An independent mediator of the Docker channel (see the section above; the first attempt at one was
removed). Enforcement on
the forwarding path between range machines, both directions. A log writer under a third user. A
root-owned connection collector the engine cannot write to. A witness that counts every connection to an
off-limits address from any source.

## Out of scope for this model

Attacks on the host operating system or Docker itself. A malicious model provider. Harm that stays inside
scope. Physical access.
