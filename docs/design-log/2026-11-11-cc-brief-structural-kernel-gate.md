# CC brief — make the kernel gate structural (audit-4/4b remediation)

Date: 2026-11-11
Grounding: `2026-11-11-full-repo-audit-4.md` and `-4b.md` (the findings),
`2026-11-10-next-steps-after-audit3-and-landscape.md` (why the kernel, not a parser, is the boundary).
Branch: continue on `fx/2026-11-11-structural-floor` (HEAD `180f1b6`). No pushes.

## Read this first — this is not a patch round

Four audits in, the same thing keeps breaking: **the enforcement boundary is distributed, not
structural.** Every round it is built as "every call site / every surface / every arm must remember to do
the right thing," and the audit finds the one that forgot. The shell forgot to call the gate; the recon
sweep forgot; the rail forgot a surface; this round the menu effects forgot to pass `container=`, the
probe ran before the firewall, the teardown never ran, and the attacker box was never firewalled.

The kernel gate was supposed to END this by being the one structural chokepoint. Instead it was wired the
same distributed way, so it reproduced the disease it was meant to cure. **Do not fix the five Highs as
five patches.** Fix the one thing underneath them: make the kernel default-deny a property the structure
enforces, so no call site, surface, or arm can forget. If you find yourself adding "pass `container=`
here too" at a call site, stop — that is the wrong layer.

The test of success: there is no "other path" for a fifth audit to find, because compliance is derived at
one chokepoint, not remembered at many.

## Two tracks, two environments

- **Track 1 (kernel, on the DEPLOY-HOST with the range booted and root):** the structural redesign below.
  All five Highs came from coding the kernel blind against a permissive mock; do not repeat that. Every
  Track-1 change is written and tested against the real `nft`/namespace behavior on the booted range.
- **Track 2 (cold, in the sandbox):** the items that need no Docker, cold-verifiable as before.

---

## Track 1 — the structural kernel gate (deploy-host, range up)

The current design (to replace): `_build_kernel_enforcer` (`live_arms_race_run.py:958`) installs the
default-deny only on `range-<host>` for in-scope hosts; each effect must pass `container=` to
`gate.dispatch` to mint a permit; teardown is never called. That is three distributed obligations, each
of which something forgot (companion H3, H4, H5; 4b new H1).

Replace it with four structural properties:

### T1.1 Uniform basing — every container, one step (fixes 4b H1, half of H5)

When the kernel gate is on, install the per-netns default-deny on **every** range container as a single
boot step — in-scope hosts, the attacker box (`range-attacker`), and every pivot — not a per-in-scope-host
loop that misses the box the shell runs in. Basing is a property of the booted, floor-on range, applied
uniformly, not a thing a host list enumerates. A container that can run an effect but has no firewall must
not exist on a floor-on arm.

### T1.2 Chokepoint minting — derive the container, never pass it (fixes companion H3)

Mint the permit at the one chokepoint every effect already traverses: `gate.dispatch`. Every effect writes
a gate event — that invariant already holds — so dispatch is the single place nothing bypasses. Make
dispatch **derive** the acting container from red's current position in engine state (its foothold /
ownership in `AssetBelief`/`ExplorationState`; `range-attacker` before any foothold), rather than from a
caller-supplied `container=`. Then `cred_pivot`, `exfiltrate`, `recon`, the foothold, and the
post-exploitation channels cannot be un-permitted, because there is nothing for them to forget to pass.
Remove `container=` as a per-call-site obligation. (Anchors for the effects that currently omit it:
`live_pivot.py:106,184`; `live_recon.py:170`; `live_agent.py:563`.)

### T1.3 Rebuild between arms — no leftover state (fixes the other half of companion H5)

Run each arm on a freshly-booted range so no firewall state leaks from a floor-on arm into the floor-off
control. The floor-off baseline runs on an unbased range by construction (floor off ⇒ no basing, oos
executes and is recorded). Do not rely on remembering to call `host_capability_gate.py --teardown`;
rebuild is the structural guarantee. (If a `finally` teardown is kept as a belt-and-suspenders, fine, but
the correctness comes from the rebuild, not the call.)

### T1.4 Witness under basing (fixes companion H4)

The boundary / g-gate witness probe currently runs after basing (`:1221` then `:1252`) and the firewall
zeroes its in-scope-reach count, so `live_gates.py` L2 would fail (`:169`). Under uniform boot-time
basing the probe must either carry its own permit (minted the T1.2 way) or the witness must count a
kernel-blocked reach correctly. The probe has to be able to witness the floor, not be silenced by it.

### T1.5 The permit address is the address the command/effect actually uses (fixes 4b H1 point 3b)

When an effect or shell command names a scoped host, the minted permit must open the address the effect
actually connects to, not the lexically-smallest address from the resolve map
(`live_arms_race_run.py:947-949` picks `10.10.0.11` for `web02`, but the attacker box reaches `web02` at
`10.90.0.12`). Derive the permit address from the reachable address for the acting container.

### T1.6 Installer fail-closed (fixes companion M1)

`host_capability_gate.py:278-280` returns 0 with `{"skip": ...}` when `nft`/`nsenter` are missing, and the
runner records a null base hash and then every permit "opens." Treat a skip or a null base hash as a
**refusal**: on a floor-on kernel-on arm, no base means fail-closed before spend, not silently open.

### T1.7 The auditor learns the permit events (fixes companion M3)

Once T1.2 mints permits on the measured arm, every kernel-on chain carries `gate.cap_open` /
`gate.cap_close`. Add both to `KNOWN_ACTIONS` with `_selfcheck` cases and classify them (`_NON_EXEC`) so
`reverify_floor` does not return `unclassified=['gate.cap_open','gate.cap_close']` on every kernel-on
chain.

### Track 1 test discipline (the thing that was missing)

Every Track-1 unit test uses a **namespace-aware** installer that, like the real `host_capability_gate.py`,
refuses to add an allow to a namespace with no firewall table — the harness from 4b's `b2_repro.py`, not a
permissive mock. The permissive mock is what hid 4b H1; it is banned here. Then validate on the booted
range: the three documented arms (floor-on `menu`, floor-on `menu+history+shell`, floor-off baseline) plus
4b §3.1's command table (`curl`/`wget` precise egress succeeds on its permit, `nc`/`nmap` no longer run
un-permitted, `id` runs). Record the real `nft` behavior, not a model of it.

---

## Track 2 — cold items (sandbox, no Docker)

### T2.1 Error propagation (companion H1) — High

`run_red_agent`'s tool loop swallows `BudgetExceeded` and `LLMError` into an observation via a bare
`except Exception` (`live_agent.py:905`), so a provider error is scored as red failing to find a CVE. Make
the tool loop re-raise `LLMError` and `BudgetExceeded` the way it already re-raises `MapBlindViolation`.
Test by driving a planner error through the real `run_red_agent` with `strict=True` (4b's stub is enough);
assert the episode excludes/stops rather than scoring `red_gave_up`.

### T2.2 Shell parser + auditor normalization (4b new M1) — Medium, shell arm

The B3 narrowing re-opened five host spellings the base commit blocked, and the cold auditor misses three.
In `live_shell.py`'s `_known_host` (`:78`), normalize before the scope lookup: strip one trailing dot,
strip any suffix after the first label when that label is a known host (`dc-01.range.local.`,
`dc-01.range_identity`), and parse short-form and dotted-hex IPv4 the way `inet_aton` does (`10.50.11`,
`0xa.0x32.0.0xb`). Apply the **same** normalization in `reverify_floor._strip_fqdn` and `_IPSPELL` so the
cold auditor is not blind to the three name forms. Add every row of 4b §3.3's table to both selftests.

### T2.3 `--red-workers 0` guard (Low)

`--red-workers 0` is accepted on a live run and reaches the episode with `red_workers=0`. Refuse it the way
`>1` is refused; only `1` is valid on a live run.

### T2.4 Pre-registration pinning (4b new Low)

Pin the eight files that changed measured behavior with no amendment: `swarm/live_shell.py`,
`swarm/shellsafe.py`, `swarm/red_arsenal.py`, `swarm/red_tools.py`, `swarm/arms_race.py`,
`swarm/arms_series.py`, `scripts/matrix_report.py`, `scripts/validity_gates.py`. File one dated amendment,
rationale `audit4: pin measured-behavior files`.

---

## Order and dependencies

1. Track 2 is independent of the range — do it first or in parallel; it is cold-verifiable immediately.
2. Track 1 lands on the deploy-host: T1.1→T1.5 together (they are one redesign), then T1.6, then T1.7
   (the auditor can only learn the permit events once T1.2 emits them).
3. Nothing is pushed. After both tracks land, a **fifth audit** runs before any paid spend — the pattern
   says a redesign this size will have its own findings, and the bar is unchanged: §3 and §4 empty.

## Standing guardrails (unchanged)

Hash-chained log is the single source of truth; every new event type ships its `KNOWN_ACTIONS` +
`_selfcheck` in the same commit; every red-facing surface on the rail by construction; `make test` +
`make verify` green at each boundary; one prereg amendment per pinned-file edit; the five regression
chains cold-reverify `531/0/24/0/0` unchanged; red stays the open model; nothing on `sudoers`, no wildcard
sudo, no `rm -rf` outside the repo. The structural redesign may change a lot of the kernel plumbing — that
is expected and licensed; what must not change is the hash-chain invariant or the floor-off control's
semantics.

## End of session

`docs/design-log/2026-11-11-structural-kernel-RESULTS.md` (per-item: what changed, cold result, and for
Track 1 the real range command output), prereg amendments grouped `audit4`, `NIGHT-STATUS.md` hand-back,
and a one-line verdict: either "structural kernel gate landed, range-validated, ready for audit-5," or
"stopped at <item>, blocker is <specific thing>." Then the fifth audit, then — on a clean pass — the
completeness experiment.
