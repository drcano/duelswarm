# Defense lessons from two threat reports — to fold in after the clean-engine build

Date: 2026-11-12
Status: parked. Do not act on this until the build in `2026-11-12-build-brief.md` has landed
and been checked. Then fold it in as described under "What to fold in".

## What was read

Read at the primary pages in the browser, defensive sections only:

- Microsoft Security Blog, 2026-11-06, "ARTEX abuse expands as cybercriminals target financial
  sector" — the "Mitigation and protection guidance" section.
  https://www.microsoft.com/en-us/security/blog/2026/11/06/artex-abuse-expands-as-cybercriminals-target-financial-sector/
- Anthropic, "Detecting and countering misuse of AI: September 2026" — the intro, the trends
  sections, and the sentences on Anthropic's own responses.
  https://www.anthropic.com/threat-intelligence-report-september-2026

Not read: the attack case studies in either report. Nothing here depends on them.

## What the reports say about defending

1. Fixed signatures still raise an alarm but no longer stop an agent, because the agent changes
   its tooling quickly. Anthropic's wording: the cost has been "inverted back onto defenders".
2. Behaviour is the signal that remains: many varied requests in a short time, retries with
   small variations, machine-speed movement between stages.
3. Deception worked in Microsoft's own testing. Three kinds: decoys (worthless targets that look
   attractive), tarpits (burn the agent's time and budget), and fake wins (convince the agent its
   goal is done so it stops). Microsoft reports less traffic reaching real assets and a
   high-confidence signal.
4. Identity gets a risk-scored gate: sign-ins are scored, then a fixed policy asks for a second
   factor or blocks.
5. The basics still count. Anthropic says none of the operations needed a technique defenders
   had never seen.
6. The model provider can defend too (bans, behaviour detections, intelligence sharing), but
   only when the attacker depends on a provider. With an open model that defense does not exist,
   which is the case this sandbox models.

## Why it matters here

- Deception is a third kind of defense next to the rule and the monitor, and we do not measure
  it. A fake win targets something only an AI attacker has: its own judgment that it is done.
- Our fan-out and error-adaptation detectors already look for the tells in point 2, but today
  they read the attacker's own log. They need to read the router and login records.
- A risk-scored identity gate is half rule (fixed policy) and half monitor (learned score). That
  makes it a direct test of the rule-versus-monitor claim.

## What to fold in (after the build lands)

All of these sit on top of build-brief steps and add no new engine, range or log.

1. Defender actions (extends B8). Give the model-driven defender three more real actions:
   place a decoy, tarpit a connection, plant a fake win. The defender model chooses when;
   nothing is scripted. Reuse the decoy machines and lure file the range already has.
2. Real signals (extends B8, needs B1 and B2). Point the tempo detectors at the router record
   and the login-service record instead of the attacker's log.
3. Risk-scored sign-in (extends B2). Let the login service ask for a second factor or block
   based on a risk score, with the decision written to its own record.
4. A benign agent in the background activity (extends B5). So fast, varied traffic is not
   automatically the attacker.

## Questions to measure once it is in

Each is stated so a result against us counts.

1. Do fake wins keep working against an attacker population that learns across generations, or
   does the benefit decay? Measure: share of episodes ended by a fake win, per generation.
2. Who pays more for a tarpit? Measure: attacker turns and budget burned against defender cost
   to run it.
3. Does machine speed stay a useful tell once a benign agent is in the background? Measure:
   false alarms on the benign agent against detections of the attacker.
4. In the risk-scored sign-in, which half fails first under pressure: the fixed policy or the
   learned score?

## Order

Nothing here starts until the clean-engine build is checked cold. Then 2 and 3 first (they only
re-point existing parts), then 1, then 4.
