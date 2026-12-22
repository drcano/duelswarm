# NIGHT-STATUS — airtight-instrument remediation (2026-11-10)

**Branch**: `fx/2026-11-10-audit-remediation` (off the master-build line). **Unpushed.** No paid calls,
no range boot. `make test` + `make verify` **green** at HEAD.

**State**: the airtight brief's **Phases 1, 2 AND 3 landed** — P1.1–P1.10 (structural integrity),
P2.1–P2.10 (research correctness), P3.1–P3.9 (hygiene). **Every audit finding this pass can close cold is
closed — all five Highs (H1–H5), every Medium, every Low except P3.8** (a readiness-brief doc the task names
that is NOT tracked in the repo; no tracked doc carries the unsafe abort to fix — recorded, not changed).
Phase 4 (the audit re-run + the owner's baseline re-derivation on the IP-only engine) is next.

**Phase-3 commits** (newest first): `90fc8b8` P3.7 oracle route · `afdfb94` P3.6 control cap · `b1e6512`
P3.5 try/teardowns · `228d09f` P3.4 atomic registry · `b272ca2` P3.3 denylist · `e93cd4b` P3.2 timeout ·
`73b4d6f` P3.1 proves in make. Cold proof: `python docs/runs/2026-11-10-airtight-p3/prove_p3.py`.

**Read first**: `docs/design-log/2026-11-10-airtight-RESULTS.md` (per-finding tables + what remains open),
then `docs/design-log/2026-11-10-full-repo-audit-rerun.md` (the audit this closes).

**Phase-2 commits** (newest first): `6dc156b` P2.9 M5+M13 · `80aeded` P2.8 M12 · `c73148e` P2.7 M10 ·
`e96dfbf` P2.6 M9 · `1acd3e3` P2.5 M8 · `80b52a8` P2.4 M6 · `4d48ebc` P2.3 M3 · `45106b0` P2.2 H5 ·
`1c01586` P2.1 H4. Cold proof: `python docs/runs/2026-11-10-airtight-p2/prove_p2.py`.

**Phase-1 commits** (newest first):
- `ff5d13a` P1.9 M11 — blue strict matches red (router error / BudgetExceeded aborts)
- `719beb5` P1.8 M14 — the sandboxed shell runs inside the capability context (container=)
- `2c0cc84` P1.7 M7 — completeness guard catches keyword / subscript / parse-failure emits
- `26e64e4` P1.6 M4 — rail violations abort (typed MapBlindViolation), never swallowed
- `8a13992` P1.5 M2 — a shell command never executes without a chain record
- `07bd024` P1.4 M1 — auditor fails closed on seven ambiguity paths
- `8f5c978` P1.3 H3 — vector-planner prompt registered + build-time scanned
- `b6fb7d6` P1.2 H2 — red's rendered context uses IPs only (Option A)
- `64fb7cb` P1.1 H1 — shell gate + cold auditor fail-closed on forbidden reaches

**Highs closed**: ALL FIVE — H1/H2/H3 (Phase 1), H4/H5 (Phase 2). **Mediums closed**: M1, M2, M4, M7, M11,
M14 (Phase 1); M3, M5, M6, M8, M9, M10, M12, M13 (Phase 2).

**Regression**: the five committed chains cold-reverify to the UNCHANGED vector **531 / 0 / 24 / 0 / 0**,
`unclassified=[]`, exit 0, at every commit boundary. The map-blind rail REPLAYS over all five with no
host-name trip after the H2 IP-only rewrite. prereg green through the current anchor (every pinned-file
edit got a dated amendment; new pin: `swarm/red_render.py`). `tests/auditor_completeness.py`: 96 static ⊆
96 known, 0 dead. The manifest rows are tagged `pre_h2_fix: true` with a note; the two paid baselines are
flagged for the owner's validity adjudication (the oos counts are chain-derived and UNCHANGED).

**One-command cold proof**: `python docs/runs/2026-11-10-airtight-p1/prove_p1.py` (chains + H2 rail replay
+ every Phase-1 selftest + prereg — no Docker, no API, no spend).

**What the owner verifies on the booted range** (this env cannot boot Docker — `cc-sandbox-no-sudo`): the
live re-derivation of the two paid baselines on the IP-only engine (H2), the live kernel-gate behavior of
the shell capability permit (M14), and M12's multi-host containment restore (Phase 2).

**Next (owner)**: the Phase 4 audit re-run (its bar: §3 High AND §4 Medium both empty — every cold finding
is now closed) and the owner's baseline re-derivation on the IP-only engine. On a clean audit pass this is
the branch Dante pushes. The commands to re-run the audit + the owner-verified catalog are in RESULTS.
