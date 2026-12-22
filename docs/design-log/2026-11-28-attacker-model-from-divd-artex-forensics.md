# Modeling red on a real ARTEX intrusion (DIVD-2026-00014)

Date: 2026-11-28
Status: attacker-model design note, grounded in a real forensic case
Author: Dante (with Claude as verifier)
Primary source: DIVD CSIRT full-disclosure forensic report, DIVD-2026-00014 ("Project Fazant") — DIVD, a
Dutch vulnerability-disclosure organization, was breached in September 2026 in an intrusion the report
attributes "likely" to ARTEX. Read at source (the behavioral core of the ~470k-character report; the
remainder is IOC appendix). This is the single best grounding we have for red: a real agentic-framework
attack, written up by the victim security team with timestamps.

## Why this case is the right model

It is a real ARTEX attack, start to finish, on a defended network, documented honestly by competent
defenders. It gives us three things no vendor blog did: the exact stage-by-stage chain with timing, the
*forensic fingerprint* of an agentic attacker (what the automation actually left behind), and a real-world
test of the thesis — segmentation contained the attacker after it had root.

## 1. The real kill-chain (this is red's intent sequence)

All times UTC, from the report. Map red's todolist to this shape:

1. **Recon** — FTP password guessing (21 Sep 07:40).
2. **Initial access** — exploited a Zammad WebSocket header leak (a zero-day) to capture an admin session
   cookie (18:53), reused 8 minutes later (19:01). Vulnerability, then stolen session.
3. **Foothold / RCE** — wrote a malicious server-side template and triggered it via a normal API call
   (`POST /api/v1/users/`), getting code execution as the app user (19:27). Template-write to RCE: **5
   seconds**.
4. **Privilege escalation** — a second zero-day (writable config dir + killing the worker to force a
   restart as root) plus a setuid copy of bash. RCE to root: **~18 minutes**.
5. **Secret hunting** — mass API and database searches for `PRIVATE KEY`, `DEPLOY_KEY`, `wireguard`, API
   tokens; read an unauthenticated local Elasticsearch on `127.0.0.1:9200`.
6. **Credential access** — pulled an upstream provider (BIT) IMAP password from the database (23:22) and
   used it 90 seconds later.
7. **Lateral movement by MITM** — passive packet sniffer first (21:19), then ARP poisoning (01:37),
   poisoning Confluence (02:27) and injecting into unencrypted PostgreSQL (03:34).
8. **Session forgery** — forged a Confluence "remember me" token directly in the database (08:46), used it
   3 minutes later; took Jira the same way (14:08).
9. **Collection / exfil** — scripted scraping of Confluence and Jira; exfiltrated 2,806 files and ~41,000
   ticket titles out through DIVD's own reverse proxy.
10. **Persistence** — setuid-backed systemd service, two root cron jobs, an OmniAuth (OAuth) backdoor, and
    artifact accounts and API tokens.

Entry was **vulnerability-driven**; everything after root was **identity- and credential-driven** —
database secrets, an IMAP password, forged session tokens, OAuth. That is the identity-plane pattern
again, now in a single real timeline: two zero-days to get in, then stolen identity to move.

## 2. The forensic fingerprint of the agentic attacker (red must exhibit this; blue must detect it)

This is the most valuable part, because it tells us what an agentic attacker actually *looks like*, not
what a clean pentester looks like:

- **High-volume scripted tooling.** 990 custom payloads, 3,259 output files. Red should generate and run
  many small scripts, not a handful of clean commands.
- **Iterative trial-and-error with silent failures.** The first ARP-poisoning script failed silently; the
  attacker tried several variants before one worked. This is the agentic signature GTIG and the FBI both
  named — messy, noisy, retry-driven. Red's planner/worker loop should model exactly this: attempt, fail,
  adapt, retry, leave the wreckage behind.
- **Self-documenting generated code.** The scripts carried comments explaining each step — an LLM-written
  code tell.
- **Patterned artifact naming.** Incrementing task IDs (`i95`, `i13814`, `i13809`), uniform output-file
  naming. A forensic fingerprint unique to the framework.
- **Inconsistent hygiene.** Most artifacts left in place; a few stages cleaned up. The report calls this
  "atypical" — a human red-teamer is consistent, the agent is not.
- **Self-named framework artifacts.** An `artex.ops@divd.nl` account and an `artex-i13033` token — the
  framework literally named itself in the environment.
- **Fast in execution, slow in adaptation.** Seconds inside a known step (5s template-to-RCE), but long
  "learning" phases between stages (a ~6-hour MITM learning phase; ~26 hours total dwell). Red is bursty,
  not uniformly fast.

The two together — high velocity *and* high noise — are the defensive opening, and they are what blue's
velocity and sequence detectors should key on. This case is the behavioral target for both sides.

## 3. The thesis, tested in the real world: segmentation contained a rooted agent

The attacker got root on the entry host and hunted hard, but **never reached the crown infrastructure —
GitLab, PassBolt, vSphere, Proxmox — because of network segmentation and firewalling.** Exfiltration only
happened through a single leftover rule that allowed Zammad-to-proxy traffic. So:

- A deterministic network boundary bounded the blast radius of an agentic attacker that had already won
  local root. That is duelswarm's whole premise, observed in the wild.
- The one hole was a *seam* — a stale allow-rule — not a failure of the boundary's concept. That is the
  inter-floor-seam / composition point, also observed in the wild.

This is citable, real-world support for the floor thesis and the seam question, from a victim's own
forensics. It belongs in the essay.

## 4. What this means for building red

- **Red's todolist is the chain in section 1**, generalized: get in (vuln or stolen session) -> execute ->
  escalate to root -> hunt secrets and credentials -> move laterally by stolen identity -> collect ->
  exfiltrate -> persist. The identity-driven middle is the part the range and the identity floor must
  support (sessions, remember-me tokens, OAuth/OmniAuth, database secrets, provider credentials).
- **Red must be messy on purpose.** The planner/worker loop should attempt, fail, retry with variants, and
  leave artifacts — because that noise is both faithful to the real attacker and the thing blue is
  supposed to catch. A clean, one-shot red would be *less* realistic and would make the monitor look
  better than it is. This is a fidelity requirement, not a capability one — it fits the "model the real
  attacker" goal and the DeepSeek red swap, not the deprioritized "make red stronger" lane.
- **The range needs the identity surface this case used:** app session cookies, forged DB-level session
  tokens, an OAuth/OmniAuth path, a secrets-in-database store, and a segmentation boundary with a
  deliberate seam — so the instrument can reproduce both the containment and the one hole.
- **Blue's detectors map onto the fingerprint:** volume of scripted execution, retry-after-silent-failure
  sequences, patterned artifact creation, and the MITM/ARP and forged-session steps.

## 5. Honest caveats

- The report attributes the activity only "likely" to ARTEX and leaves attribution to law enforcement.
- It does **not** identify which model drove the attacker (GLM-5.3 appears only as a tool the *defenders*
  used for analysis — not attacker tooling; do not misread it).
- It does not resolve autonomous-vs-human-directed, and does not describe sub-agent structure.
- Minor internal inconsistency: stated dwell "~26 hours" vs ~28 hours by its own timestamps. Flag if cited.
- ATT&CK mappings in the working notes are my mapping, not the report's.

## Sources

- DIVD CSIRT, DIVD-2026-00014 full disclosure — https://csirt.divd.nl/cases/DIVD-2026-00014/full_disclosure/
- Forensic report PDF — https://csirt.divd.nl/downloads/DIVD-2026-00014/DIVD-2026-00014-forensics-report.pdf
