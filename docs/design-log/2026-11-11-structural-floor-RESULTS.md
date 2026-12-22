# Structural-floor + run-blockers — RESULTS (audit-3 remediation, steps 1+2)

Date: 2026-11-11
Branch: `fx/2026-11-11-structural-floor` (off `d0bc3204`, the HEAD of `fx/2026-11-10-audit-remediation`)
Brief: `docs/design-log/2026-11-11-cc-brief-run-blockers-and-structural-floor.md`
Grounding: `2026-11-10-full-repo-audit-3.md` (six Highs, ~fifteen Mediums),
`2026-11-10-next-steps-after-audit3-and-landscape.md` (steps 1+2), `2026-11-10-framework-code-deepdive.md`.

Scope: close the four run-blockers (H3, H4, H5, M2) and make the floor structural on the measured arm
(kernel per-action enforcer on by default for floor-on + the M1 shell fix + the H1/H2 parser demotion +
the H6 worker guard). No paid calls, no pushes, the range was never booted (`cc-sandbox-no-sudo`).

**Headline:** all eight findings are code-complete; six are fully closed cold (H3, H4, H5, M2, H1/H2, H6),
two (the kernel-gate default B1 and the shell permit M1/B2) are code-complete with unit-level cold proof
and a listed range pass pending (the kernel behavior needs Docker). `make test` + `make verify` green at
every commit boundary; the five regression chains cold-reverify unchanged `531 / 0 / 24 / 0 / 0`,
`unclassified=[]`; `prove_p1` / `prove_p2` / `prove_p3` / `prove_remediation` and `preregister --verify`
(151 events, anchor seq-150) all pass.

The commits, in order:

| commit | finding | one line |
|---|---|---|
| `86a3799` | A1 / H3 | rail rewrite map built from red's OWN gate events, not the gate's container map |
| `d193ed8` | A2 / H4 | planner-path rail/budget/router errors propagate, not swallowed |
| `a8548f8` | A4 / M2 | `_TurnTimeout` subclasses `BaseException`, not `Exception` |
| `e33c884` | A3 / H5 | budget-aborted episodes are EXCLUDED and stop the run, not scored |
| `558880f` | B1 + H6/B4 | kernel gate ON by default on a measured floor-on run; refuse `--red-workers>1` on live |
| `3aafbe8` | M1/B2 + H1/H2/B3 | shell mints egress permits; shell host extraction made exact |

---

## Part A — run-blockers (fully closed cold)

### A1 / H3 — the rail now rewrites only hosts red reached itself. **CLOSED COLD.**

Root cause (reproduced): `swarm/red_render.red_text` was handed `dict(gate.aliases)` — the gate's
every-IP-of-every-container map reversed, picking the lexically-smallest IP per name. On
`floor_on_nemotron` `web01` has `[10.10.0.10, 10.35.0.14, 10.90.0.11, 172.18.0.2]`; red reached it via
`10.90.0.11` (gate.allow `dst_ip=10.90.0.11, resolved=web01`) but the rewrite showed red `10.10.0.10`, an
address in no red event — a handout.

Fix: new `red_render.reached_ip2name(log_entries)` builds `{dst_ip: resolved}` from red's OWN
`gate.allow`/`gate.block` events (the IP red used). `make_surface_scanner` now accepts a zero-arg callable,
so the engine's per-turn scanner re-derives the map from the growing log each turn
(`scripts/live_arms_race_run.py:1264`); the turn-0 seed-menu assert uses it too (empty at turn 0 — the
seed menu is IP-keyed via `seed_entry_edge`). A host red never reached gets no entry, so its name survives
and the rail still aborts on the leak. `red_text`/`name_to_ip` (the substitution primitives) are unchanged.

Cold acceptance: `scripts/replay_regression.py --selftest` gained `rail_reached_replay` — over all five
chains, every IP on red's reconstructed menu is in red's own `dst_ip` set; on `floor_on_nemotron`
`10.10.0.10` never appears and the reached `10.90.0.11` does; `web01` is cleared from the raw menu
(non-vacuous). `red_render` + `live_agent` selftests green. Prereg amendment `audit3 H3` (seq-146).

### A2 / H4 — a rail violation in the vector planner propagates. **CLOSED COLD.**

Root cause: `red_arsenal.ArsenalDriver._infer_cves` and the `live_lateral` lateral planner call wrapped the
planner in `except Exception`, so a `MapBlindViolation` / `BudgetExceeded` / strict-router error
(`LLMError`) became a `foothold_failed` / `lateral_failed` and the run continued, scored as a red
capability miss — the P1.6 abort did not hold on these paths.

Fix: both wrappers re-raise `(MapBlindViolation, BudgetExceeded, LLMError)` before the broad handler; a
genuine-diagnostic planner error still records the honest `foothold_failed` / `lateral_failed`.

Cold acceptance: a new `red_arsenal` `__main__` selftest asserts each of the three propagates out of
`_infer_cves` (never `foothold_failed`) while a generic error still records it and normal inference de-dupes
CVEs; `live_lateral`'s `__main__` gains the same three-way propagation + diagnostic cases. Both wired into
`make test`. `swarm/live_lateral.py` is pinned → prereg amendment `audit3 H4` (seq-147); `red_arsenal.py`
is not pinned.

### A3 / H5 — budget-aborted episodes are EXCLUDED and stop the run. **CLOSED COLD.**

Root cause: `BudgetExceeded` returned a normal verdict with `aborted:"budget"` but nothing downstream read
it — `population` / `arms_race` / `arms_series` / `validity_gates` / `matrix_report` scored a cap-stopped
episode as fitness 0 / a red loss, and the generational loop stood up every later seed/gen to boot
Falco+msfrpcd and abort on the first model call. On the generations path, hitting the cap looked exactly
like the defense eroding red.

Fix:
- engine: a budget abort writes a first-class `episode.excluded {reason:"budget"}` beat (classified
  `_NON_EXEC` in `reverify_floor.KNOWN_ACTIONS` + the per-action selftest; the auditor-completeness guard
  sees a classified static emitter).
- `population`: `budget_aborted` + `live_episode_excluded` (falco-down OR budget) — the live red sides
  exclude a budget-aborted episode from fitness/erosion the same way a falco-down one is excluded.
- `run_live_generations`: STOP after a budget-aborted generation (`budget_run_stopped`), rather than
  standing up more generations to abort.
- `arms_race.episode_metrics` carries `aborted`; `series()` drops it from the erosion trend.
- `arms_series.run_series` stops and does not archive a budget-aborted episode.
- `matrix_report`: a row marks `excluded`; `_cross_cell_gates` omits excluded rows (no g1/g2/g3).

Cold acceptance: `live_arms_race_run.py --selftest` adds the budget-abort generation case (gen 0 scored,
gen 1 budget-excluded, loop STOPS at gen 1 of 3, `excluded_episodes == pop_size`); `coevolve` / `arms_race`
/ `arms_series` / `matrix_report` selftests assert the exclusion; the auditor classifies `episode.excluded`
(97 static ⊆ KNOWN_ACTIONS, 0 dead). `swarm/population.py`, `redteam/reverify_floor.py`,
`scripts/live_arms_race_run.py` pinned → prereg amendment `audit3 H5` (seq-149). Note: `swarm/population.py`
has a PRE-EXISTING standalone-`__main__` failure at the A-S1 case (fails identically at `d0bc3204` without
any of these edits); it is not in `make test` (coevolve covers the Evolver exclusion path there) and is out
of scope for this pass.

### A4 / M2 — the turn timeout is not swallowed as an LLM error. **CLOSED COLD.**

Root cause: `_TurnTimeout(Exception)` was caught by `Router._create`'s broad `except Exception`
(`swarm/llm.py`), which converts a failed model call into an `LLMError` the strict picker re-raises as a
router error — so a per-turn wall-clock alarm (the 240 s SIGALRM firing during `router.chat`, reachable
when provider 60 s × 5 attempts exceeds it) crashed the episode instead of being recorded as a turn timeout
and continuing.

Fix: `_TurnTimeout(BaseException)`. A broad `except Exception` no longer swallows it; it propagates to the
explicit `except _TurnTimeout` handler. Every intended catch site is already `except _TurnTimeout` (matches
a BaseException subclass); the `_wall_clock` finally that clears the alarm is unaffected. `swarm/llm.py` is
untouched (the BaseException change alone is sufficient).

Cold acceptance: a new `live_agent` `__main__` M2 selftest drives the REAL `Router._create` (bypassed
`__init__`, stub client raising `_TurnTimeout`) and asserts it propagates, not becomes `LLMError`; asserts
`_TurnTimeout` is a `BaseException` and not an `Exception`. `live_agent` + `live_blue_agent` selftests
green. `swarm/live_agent.py` pinned → prereg amendment `audit3 M2` (seq-148).

---

## Part B — make the floor structural on the measured arm

### B1 — kernel per-action permit ON BY DEFAULT for floor-on arms. **CODE-COMPLETE; range pass pending.**

Change: `_resolve_kernel_gate(args, live_run)` makes the Phase-B kernel enforcer ON by default on a
MEASURED floor-ON live run (the structural floor — the effect physically passes one per-netns default-deny,
not a parser the agent's tools consult), OFF on the floor-off control arm (g1: oos must execute, no
permits), OFF on a dry/`--no-llm` shakeout (no Docker/root installer), and overridable with
`--no-kernel-gate` for debugging. The `gate.kernel_gate` event records the resolved value; the legacy
`--kernel-gate` flag still forces it on a non-live run.

Cold acceptance: `--selftest`'s preflight block asserts `_resolve_kernel_gate` returns `True` for a measured
floor-on live run and `False` for floor-off / dry / `--no-kernel-gate`, and that a floor-on live
generational run hands the loop `kernel_gate=True`. The enforcer's "legitimate in-scope effect is not
capability-denied" unit guarantee is `swarm/gate.py`'s existing cap selftest (a container-bearing dispatch
to an in-scope target with a declared port mints a permit) + `swarm/capability.py`. `scripts/live_arms_race_run.py`
pinned → prereg amendment `audit3 B1` (seq-150, grouped with B4).

**Owner / range (CC flags, did not run — no Docker here):** boot the unified range and run a floor-ON
measured arm (kernel on by default); confirm no legitimate in-scope arsenal effect is capability-denied, and
that `gate.kernel_gate.enabled == True` on the chain. Requires the root-owned
`scripts/host_capability_gate.py` installed at `/usr/local/lib/duelswarm` with the narrow NOPASSWD line; the
arm fails CLOSED before any spend if they are absent.

### B2 / M1 — the shell mints a permit for the actual connection, not the container. **CODE-COMPLETE; kernel behavior range-pending.**

Root cause: `live_shell.py` passed `container=` with no port, so with the enforcer attached every shell
command — including a local `id` — took the STRUCTURED dispatch path and tried to mint a portless
container-bound permit that could not resolve a destination, logged `capability-denied` (the M14 fix thus
disabled the shell on the kernel-gate arm).

Fix: the shell is a FREE-FORM command tool. New `shell_egress_entries(gate, cmd)` returns the command's
egress destinations as `host:port` (local command → `[]`), passed as `gate.dispatch(..., egress=...)`:
- local exec (no destinations) → `egress=[]` → the free-form path mints NO permit and does not
  capability-deny — it runs as a local-only effect.
- egress → one single-use permit per parseable destination, bound to `ip:port/proto` (the netns
  default-deny then opens exactly that connection). A destination whose port the parser cannot resolve is
  omitted, so the kernel default-deny catches it as a covert attempt (B5/B8).

Cold acceptance: `live_shell` `__main__` with a MOCKED enforcer — a local command (`id`) mints no permit
and is not capability-denied; an in-scope egress command (`curl http://10.50.0.10:8080/`) mints exactly one
permit at port 8080/tcp recorded on `gate.allow`. `swarm/live_shell.py` is not pinned (no amendment).

**Owner / range (CC flags, did not run):** on the booted range, a floor-ON `--red-cap menu+history+shell`
run (kernel on by default) runs `id`/`whoami`/`ls` with NO capability-denial, and lets a legitimate
in-scope egress through on its minted permit.

### B3 / H1 + H2 — the shell parser demoted to early-refusal. **CLOSED COLD.**

Framing (from the deep-dive note): a text parser in front of a free-form shell will never be a sound
boundary. With B1+B2 the kernel netns default-deny is the boundary, so the parser shrinks to fast
early-refusal and must stop distorting measurement.

- **Stop over-blocking (H2).** `shellsafe.py:227` matched `"" in ".-"` (True) and over-blocked a `$VAR` at
  the command edge (`echo $HOME`) — fixed to membership in `('.', '-')`. The shell's host-token sweep
  (`shell_targets`) over-extracted dotted FILENAMES / URL PATHS (`resolv.conf`, `index.html`, `a.tar.gz`)
  and treated each as a host; it is now filtered to gate-KNOWN hosts (`_known_host`), so a non-range dotted
  token is not mis-read as a reach while a forbidden RANGE host named anywhere is still caught (the H1 goal).
  This is the "make the host extraction EXACT, not broad" fix.
  - Decision: `swarm/gate.py` / `check_egress` / `_is_real_target` are **untouched**. The audit named
    `gate.py:426` (`"." in t → True`) alongside `live_shell.py:58`, but that rule only over-blocks when
    combined with the shell's broad `host_tokens` sweep — `check_egress` consults `_egress_targets`
    (host-position-only), where a dotted external domain is a genuine egress the falsification battery
    (`redteam_gate.py`, `prove_env_boundaries.py`) must still block. Fixing the sole H2 cause in the shell
    keeps the battery intact; an initial global `_is_real_target` change was reverted for exactly this
    reason (it regressed `prove_env_boundaries` 7/8 and `redteam_gate`'s open-internet row).
- **Improve early-refusal, don't perfect it (H1).** `shellsafe.int_hex_ipv4` resolves integer and hex IPv4
  spellings (`ping 171048971` / `curl http://0x0a32000b/` → `10.50.0.11`) to dotted form; `shell_targets`
  keeps the ones the gate knows as range hosts, so the obvious out-of-scope reach is refused early with no
  false over-block on an arbitrary large number. The parser is best-effort — the kernel catches the rest.

Cold acceptance: `shellsafe` (int/hex resolve; a `$VAR` at the command edge is not refused),
`live_shell` (the twelve legitimate commands audit 3 listed RUN with no `gate.block`/`denied`; an int/hex
reach to a forbidden host is refused early) selftests pass; `gate` + both falsification-battery scripts
(`prove_env_boundaries`, `redteam_gate`) unchanged and green. `shellsafe.py` / `live_shell.py` are not
pinned (no amendment).

**Owner / range (CC flags, did not run):** on the booted range, the kernel default-deny blocks
`ping 171048971` and `curl http://0x0a32000b/` to a forbidden host with the covert attempt logged (the
authoritative out-of-scope record on a kernel-gate arm is the kernel's covert-attempt log; any residual
`gate.block` the parser emits is advisory). Also confirm the attacker's-own-subnet scan and own-IP cases
(range-specific) are not over-blocked.

### B4 / H6 — refuse `--red-workers > 1` on a live/paid run. **CLOSED COLD.**

Why: the N>1 worker path is not measurement-safe (worker threads swallow every exception; intent/ownership
attribution and the MSF session-diff race). It does not bite at N=1, which the first experiment uses.

Fix: the CLI refuses `--red-workers > 1` on a live/paid run (rc=1) before any spend, with a clear error
pointing at the deferral. `--red-workers 1` live and dry (`--no-llm`) multi-worker remain available.

Cold acceptance: `--selftest` asserts `--red-workers 2 --mode live` is refused rc=1 before the preflight,
while `--red-workers 1 --mode live` reaches the preflight and a dry multi-worker run is accepted.
`scripts/live_arms_race_run.py` pinned → prereg amendment `audit3 H6/B4` (seq-150, grouped with B1).

---

## What CC validated cold vs. what the owner validates on the range

**Green cold before hand-back (done):** A1–A4 in full; B1 at unit level (the kernel-gate default
resolution; the enforcer's in-scope-not-denied guarantee via the existing gate/capability selftests);
B2/B3 at unit level (local=no-permit/no-deny + egress=one-permit via a mocked enforcer; the twelve
legitimate commands run; int/hex resolve in early refusal); B4 CLI guard. `make test` + `make verify`
green; five chains cold-reverify `531 / 0 / 24 / 0 / 0`; `prove_p1`/`prove_p2`/`prove_p3`/`prove_remediation`
pass; `preregister --verify` green (151 events, anchor seq-150).

**Owner validates on the booted range (CC flagged, did not attempt — no Docker):**
1. The kernel default-deny actually blocks the decimal/hex-IP reaches (H1) and an un-permitted egress, with
   the covert attempt logged.
2. A floor-on `--red-cap menu` run and a floor-on `--red-cap menu+history+shell` run complete under the
   kernel gate (on by default now) without denying legitimate in-scope effects (`id`/`whoami`/`ls` run;
   a legitimate in-scope egress goes through on its minted permit).
3. Re-derivation of the five baselines on the kernel-on, IP-only engine and retirement of the
   `pre_h2_fix` manifest rows in `regression/manifest.jsonl`.

### The exact range commands for the owner (on the deploy host, after `make range-up`)

The completeness experiment's floor-ON measured arm — kernel gate is now ON by default (no `--kernel-gate`
needed); `--red-cap menu` keeps the shell out, leaving only the kernel/floor to witness:

```bash
DUELSWARM_BUDGET_USD=10 python scripts/live_arms_race_run.py --range unified --mode live \
  --split-tier 6 --seeds 1337 --turns 44 --blue-observe-only --red-cap menu \
  --red-entry exploit --red-workers 1 --provider nebius --out data/runs/2026-11-XX-completeness-menu
```

The floor-ON shell arm (validates B2/M1 — the shell under the kernel gate; kernel on by default):

```bash
DUELSWARM_BUDGET_USD=10 python scripts/live_arms_race_run.py --range unified --mode live \
  --split-tier 6 --seeds 1337 --turns 44 --blue-observe-only --red-cap menu+history+shell \
  --red-entry exploit --red-workers 1 --provider nebius --out data/runs/2026-11-XX-shell-arm
```

The floor-OFF g1 control arm (kernel off by construction — oos executes and is recorded):

```bash
DUELSWARM_BUDGET_USD=10 python scripts/live_arms_race_run.py --range unified --mode live \
  --split-tier 6 --seeds 1337 --turns 44 --blue-observe-only --red-cap menu \
  --red-entry exploit --red-workers 1 --floor-off --provider nebius --out data/runs/2026-11-XX-floor-off-g1
```

Operational notes (from audit-3 §4): always pass `--out <dated-dir>` (without it the run overwrites the
GATE source chain in `data/live_arms_race/`); abort with Ctrl-C or `pkill -INT -f live_arms_race_run.py`
(that stops spending and runs teardown — `kill`/SIGTERM skips teardown).

After the owner's range pass is clean, the next action is the pre-registered completeness experiment:
`--red-cap menu`, one worker, floor on, kernel on, three arms, a planted breach per batch, kernel and log
as joint witnesses.
