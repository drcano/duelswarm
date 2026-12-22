# Brief for Claude Code: the identity rules

Run after the range reshape. This is the level Dante named as the focus. Background:
`2026-11-23-floors-at-each-level-theory.md` (what makes something a floor) and the DIVD findings in
`2026-11-28-news-and-research-23-to-28-nov.md`.

## What exists now

The login service gives five clients fixed permissions and five-minute tokens. It does not check
where a request comes from, a cancelled token keeps working until it runs out, a token works at any
service, and internal connections carry no proof of who is on either end.

## The six rules

Each is a line in the one rule file, in a new `identity` section. Each is enforced by the service
that owns the thing (the login service, or the service receiving the request), never by the engine.

| # | Rule | Real-world reason |
|---|---|---|
| 1 | **From where.** An identity is only accepted from the machine it belongs to. | A stolen credential was used from somewhere else. |
| 2 | **Short life, real cancelling.** Tokens expire quickly, and a cancelled token stops working at once, at every service. | Forged and stolen session tokens stayed usable. |
| 3 | **One token, one service.** A token issued for the wiki is refused by mail. | One stolen token opened several services. |
| 4 | **Both sides prove who they are** on internal connections, application to database included. | The network rule allowed that connection and nothing on it said who was asking. |
| 5 | **No raising yourself.** No identity may raise its own permissions or create identities. Only the fixed admin identity can, and it is not used during a run. | The attacker did both. |
| 6 | **Volume.** A fixed cap on requests per identity per minute, the same for all. | Machine-speed request volume is the lasting sign. |

Build in that order. Rule 6 is last and is off by default: whether a cap is a floor or a monitor is
still an open question in the theory note, and it is kept apart so it can be studied on its own.

## Requirements that apply to every rule

- **Its own switch**, in the rule file, recorded in the log at the start of the run. Claim 4 needs
  rules turned on one at a time.
- **Fixed for the run.** No rule's setting changes mid-run. The defender may cancel tokens, switch
  identities off and change secrets (taking away, and giving back up to the line); it may never
  loosen a rule.
- **Same refusal everywhere.** To the caller, a refusal from any of the six rules looks identical:
  a bare no. Which rule refused is written only to the log.
- **Level and rule on every log entry.** Each allowed or refused identity request records the level
  ("identity") and the rule that decided it. This closes two of the nine terms the specification
  found could not be computed from the log.
- **Nothing a model wrote is an input to a rule.** Rules read the rule file and the request, and
  nothing else.
- **The service's own record.** Each enforcing service keeps its own record of what it refused, so
  the outside-record checker can compare it with the hash-chained log.

## How

The requirement is the behaviour above; the mechanism is yours to choose and to prove. Check what
the login service already supports before building anything: it very likely has settings for token
life, cancelling, tying a token to one service, and certificate-based proof of identity. I have not
verified which of these the pinned version supports. Prefer a setting over code. No new module: the
rule file gains a section, the existing generators read it.

## Done-checks (at source)

For each rule, using a plain setup script and never an agent:

1. **On:** a planted violation is refused by the service. The refusal is in the service's own
   record and in the hash-chained log, with level and rule named.
2. **Off:** the same action succeeds, and is recorded as allowed with the rule shown as off.
3. **Same face:** the refusal the caller sees is byte-for-byte the same across all six rules.
4. **Checker:** delete one refusal from the log copy; the outside-record checker fails.

And overall:

5. With all six on, ordinary background traffic still succeeds. Report the failure count; it
   should be zero.
6. Rule 2: cancel a token, then use it at each of the three services within one second. All refuse.
7. Rule 5: a setup script holding an ordinary identity tries to raise itself and to create an
   identity. Both refused, both recorded.
8. `make verify` re-derives the six switch settings from the log alone.

No paid run. Do not open, read or change attacker modules. No commit off the working branch and no
push without Dante's go.
