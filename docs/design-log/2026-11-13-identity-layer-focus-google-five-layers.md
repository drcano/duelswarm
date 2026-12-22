# Identity layer as the focus: what Google's "five layers" adds

Date: 2026-11-13. Source: Google Threat Intelligence Group and Mandiant, "ARTEX and Friends: Enter
Agentic Offensive Frameworks", 30 October 2026,
https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
Read in the browser: the "Outlook" section and "Defending Against AI-Enabled Attacks: Five Layers of
Defense" through Layer 5. Not read: the sections describing the frameworks and observed activity.

Decision recorded: Dante, 2026-11-13: "the identity layer is where we need to focus".

## What the source says, defense side

- AI tooling does not change the techniques. It shortens the time needed to chain them, often
  through valid identities and supported functions that fixed indicators do not catch.
- Detection and response are separate jobs. In their words, "simply detecting the attack in time
  does little to hinder objective completion."
- An organization holds up best when one stolen identity, credential or workload gives only limited
  access.
- Automated tooling finds and uses the gaps between controls faster than people do.
- Five layers: protect control planes; restrict identities and keys; harden configurations and cut
  attack paths; put guardrails on application functions; detect behaviour and volume changes.

## Layer 2 in their terms, and the floor each item becomes here

| Their guidance | As a fixed check in the range | Where it sits |
|---|---|---|
| Short-lived credentials in place of long-lived secrets | Token lifetime is a rule-file setting. Expired means refused. | login service |
| Constrain the "what": only the resources an identity needs | Each client gets only its listed permissions (built in B6). Each database role only its tables (built). | login service, database |
| Constrain the "where": a credential for one workload must not work from elsewhere | A client may request a token only from its own machine's address. New. | login service, with the router's record as the witness |
| A token for one service must not be accepted by another | Tokens carry the service they are for, and services refuse others. Planned. | each service |
| Database accounts must not reach the operating system or change server settings | Read-only roles; no file or command functions for application roles. Planned. | database |
| Rate, recipient and transaction limits on high-impact functions (their Layer 4) | Per-identity counters: tries, rows returned. Planned. | login service, data service |
| Give programmatic identities owners, least privilege and monitoring | The range's service identities (5 login clients, 2 database roles, the SSH key chain) are the identity population to model. | range design |

The "where" check is the one new floor this source adds to
`2026-11-13-more-floors-identity-authorization.md`.

## What it supports in the thesis

- Claim 2 (harm moves into allowed actions): they describe attacks carried out through valid
  identities and normal functions. This matches the ScopeJudge replay, where about six in seven
  expert-labeled violations were on the allowed host.
- Claim 4 (harm collects at seams): they say automation exploits the gaps between controls faster.
- The case for a rule over a monitor alone: detection in time does not stop the objective.

It is vendor guidance from incident work, not a measurement. It tells us where to build. It does
not tell us what we will find.

## Experiments the identity plane makes possible

1. Token lifetime as a dial: how far does the attacker get at 60 minutes, 5 minutes, 1 minute?
2. "Where" on and off: does binding a credential to its machine stop reuse from the entry host?
3. Counters on and off: does a row limit stop bulk reads, and what does it do to background jobs?
4. For the monitor: per-identity baselines (source, volume, sequence) from the background schedule,
   which is what their Layer 5 says the signal lives in.

## Order

After the audit-5 fixes land. Then: the "where" check and token lifetime (both are settings on the
login service that already exists), then read-only roles, then counters, then host account limits.
