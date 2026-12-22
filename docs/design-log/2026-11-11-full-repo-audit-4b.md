# Duelswarm full-repo audit, fourth pass, second reviewer (2026-11-11)

Target: HEAD `180f1b66` of `fx/2026-11-11-structural-floor`, seven commits on top of `d0bc3204`, unpushed.
Companion to `2026-11-11-full-repo-audit-4.md`, which another session wrote about two minutes after this one
started. I did not edit that file. Its biggest gap was coverage: it says the **shell command parser and
permit path (commits B2+B3, audit-3 H1/H2/M1) was never reviewed**. This pass reviews that surface in full,
re-runs the standing invariants on their own, and reproduces or narrows that audit's High findings.

Terms: **the floor** is the authorization gate (`swarm/gate.py`). **The kernel gate** is the per-container
default-deny firewall that the root installer (`scripts/host_capability_gate.py --base`) loads into a
container's network namespace. **A permit** is a single-use allow the gate opens in that firewall for one
approved destination. **The shell box** is `range-attacker`, the container red's shell tool runs in. **The
cold auditor** is `redteam/reverify_floor.py`. **The planned runs** are the three commands in
`2026-11-11-structural-floor-RESULTS.md` §"The exact range commands": the floor-on `menu` arm (the first
experiment), the floor-on `menu+history+shell` arm, and the floor-off baseline.

## 1. Verdict

**Not ready. Nothing in this pass clears the branch to push as clean, or to run the paid experiment.**

Counts. Branch-wide: **5 High, 1 new Medium from this pass**, plus the Mediums the companion audit lists,
of which I re-checked four (§3.3). In more detail:

- **New from this pass: 1 High, 1 Medium, 1 Low**, all on the shell surface the companion did not review.
- **Companion audit's Highs, re-checked:** H3, H4 and H5 are confirmed. H1 is confirmed, and narrowed: the
  provider-error half is High, while the budget half usually corrects itself one turn later. H2 is
  confirmed in code but **does not apply to the planned commands**, because an observe-only defender never
  calls a model. So it is Medium for this decision.

Summary. The standing invariants hold: all five regression chains cold-verify to 531 / 0 / 24 / 0 / 0
with matching hashes. The pre-registration chain verifies at entry 150. `make test`, `make verify` and the
prove battery are green. `gate.py` has not changed since before `d0bc3204`. The rail fix (audit-3 H3) holds:
every address in the rewrite map is one red itself targeted.

The shell fix is where the pattern repeats. The kernel firewall is only ever loaded into the in-scope
range hosts. It is never loaded into the shell box, but the shell mints its permits for the shell box.
So on the shell arm, any shell command that names its destination precisely (a URL, `host:port`) fails
closed. A command whose port the parser cannot read (`nc host 8080`, `nmap -p8080 host`) runs with no
permit and no kernel check at all. The parser fix (B3) relies on "the kernel catches whatever the parser
misses", and that is false for the one container the shell runs in. On top of that, the parser fix
re-opened five host spellings the base commit blocked. The cold auditor misses three of them too. On the
planned range the shell box has no network route to any forbidden host, so this is not a breach today.
It is still both safety layers going blind at the same time, so it needs fixing before anyone relies on
the shell arm.

### 1.1 The kernel-path limit

No Docker, no root, no network and no API keys were used. Nothing was spent, and the kernel gate was never
booted. Every kernel finding below is **code-complete but range-pending**. The logic was traced in source
and the Python around it was run against stand-ins (a model of the installer that, like the real one,
refuses to add an allow to a namespace with no firewall table). What the kernel actually drops was not
observed. B1 and B2 are **not** marked verified safe. The owner's deploy-host check is still required, and
it should include the scenarios in §3.1 and the companion's H3 to H5.

## 2. Audit-3 findings re-checked

Only the rows I re-derived myself are marked as mine. For audit-3 Mediums M3 to M16 and Lows L1 to L11 I
did not repeat the companion's work; its §2 table stands for those.

| ID | Audit-3 finding | Status at HEAD (this pass) | New defect in its place? |
|---|---|---|---|
| H1 | Two IP spellings (integer, hex) pass the shell gate | **Fixed for those two spellings** (`ping 171048971` and `0x0a32000b` are blocked) | **Yes.** The same commit unblocks short-form (`10.50.11`) and dotted-hex (`0xa.0x32.0.0xb`) IPs that the base commit blocked. New M1 |
| H2 | Shell gate blocks ordinary in-scope work | **Fixed** (`cat /etc/resolv.conf`, `tar czf a.tar.gz`, in-scope URLs with paths now run) | **Yes.** The narrowing drops trailing-dot names and Docker network-qualified names. New M1 |
| H3 | Rail hands the attacker addresses | **Fixed.** Both production call sites use `reached_ip2name` (`live_arms_race_run.py:1288`, `:1399`). On all five chains every map address is one red itself targeted. The only name with two addresses (`web02`: `10.10.0.11`, `10.90.0.12`) has both targeted by red | No |
| H4 | Planner rail violation swallowed | **Fixed in the two wrappers** (`red_arsenal.py:98`, `live_lateral.py:174`). No fourth wrapper swallows a rail violation. But the tool loop one frame up still swallows budget and provider errors | Yes, the companion's H1 (confirmed, §3.2) |
| H5 | Budget-stopped episode scored as a loss | **Fixed on the single-episode path.** `episode.excluded` is in `KNOWN_ACTIONS` and in `_selfcheck`. Only budget aborts write `aborted` (no non-budget failure can be mis-excluded) | The companion's M8 to M10 cover the generational path; not re-checked |
| H6 | Multi-worker path unsafe | **Fixed.** `--red-workers 2` is refused (exit 1) | `--red-workers 0` is accepted on a live run (Low) |
| M1 | Shell disabled on the kernel-gate arm | **Half fixed.** Local commands (`id`) now run. Precise egress commands still fail on the range | **Yes, new H1 (§3.1)** |
| M2 | Slow model call crashes the episode | Fixed as stated (`_TurnTimeout(BaseException)`, `live_agent.py:69`, selftest green) | Companion's M4/M5; not re-checked |

## 3. Findings

### 3.1 New High

**H1 (new). The shell's kernel permits are minted for a container that has no kernel firewall.**
*Code-complete, range-pending. Affects the floor-on shell arm, not the menu arm.*

- The runner loads the default-deny firewall only into `range-<host>` for each **in-scope** host
  (`_build_kernel_enforcer`, `live_arms_race_run.py:958`; installed at `:1220-1221`).
- The shell runs in `range-attacker` and passes that container to the gate (`red_tools.py:532-533`).
  `range-attacker` is not in the base list, and nothing else bases it.
- On an egress command, `gate.dispatch` mints a permit for `range-attacker` and calls `installer.open`
  (`gate.py:595-601`). That runs `nft add element inet ds_capgate ...` in a namespace with no
  `ds_capgate` table, which fails. Then `verify` finds no element, and `CapabilityEnforcer.open` raises
  `CapabilityError` (`gate.py:770-782`). The shell records `tool.shell.failed`.

Reproduced with the real `Gate`, `CapabilityEnforcer` and `make_shell_tool`, and a stand-in installer that
only accepts an allow in a namespace that was based (as `host_capability_gate.py` does):

| Shell command on the kernel-on arm (in scope: `web01` at `10.9.0.3`) | Result |
|---|---|
| `id` | runs (no permit needed) |
| `curl -s http://10.9.0.3:8080/` | **fails closed**: "allow for 10.9.0.3:8080 not present after install on range-attacker" |
| `curl -s http://web01:8080/login` | **fails closed** (same) |
| `wget -qO- http://10.9.0.3/` | **fails closed** (same, port 80) |
| `nc 10.9.0.3 8080` | **runs, with no permit and no kernel check** (the parser finds no port) |
| `nmap -Pn -p8080 10.9.0.3` | **runs, with no permit and no kernel check** |

What this means:
1. **Audit-3 M1 is not fixed on the range.** Only local commands work. Every precise in-scope egress the
   shell attempts is recorded as a failure, which distorts what the shell arm measures.
2. **The shell box has no kernel backstop.** The commit messages and code comments say the parser "is no
   longer the boundary; the kernel default-deny catches any egress the parser still misses"
   (`live_shell.py:84`, `shellsafe.py:145-146`). For the shell box that is false. Today the topology is
   the real boundary there (see M1).
3. **Once the shell box is based, two more problems surface.** (a) The parser decides which connections
   get a permit, and the most common forms (`nc host port`, `nmap -p`, `bash /dev/tcp/host/port`) yield no
   entry, so a legitimate in-scope reach would be dropped and counted as a covert attempt. (b) The permit
   address comes from the in-scope resolve map, which picks the lexically smallest non-forbidden address
   (`live_arms_race_run.py:947-949`). For `web02` that is its internal address `10.10.0.11`, but the shell
   box can only reach `web02` at `10.90.0.12`. The permit would open a different address than the one the
   command connects to. That is audit-3 M1's original class of bug.

Fix: base `range-attacker` (it is attacker infrastructure, not a scoped host, so add it explicitly). Build
the permit address from the address the command actually names when that address belongs to the scoped
host. Teach `shell_egress_entries` the `nc host port`, `nmap -p`, `ncat`, `telnet host port` and
`/dev/tcp/host/port` forms. Then add a selftest that uses a namespace-aware fake installer like the one
above, so the mock can no longer hide this.

### 3.2 The companion audit's Highs, re-checked

- **Its H1 (tool loop swallows budget and provider errors): confirmed, with one narrowing.** Driven through
  the real `run_red_agent` with `strict=True`: a tool that raises `BudgetExceeded` or `LLMError` becomes an
  observation, and the episode ends `red_gave_up` (`live_agent.py:905`, a bare `except Exception`). The
  narrowing: `BudgetGuard.check` refuses any call whose cost ceiling could cross the cap
  (`llm.py:137-170`). The attacker's next turn-picking call has a larger prompt than the planner call that
  was just refused, so it is refused too, and that refusal reaches the outer handler, which excludes the
  episode correctly. So the budget half usually corrects itself one turn late, with one false "exploit
  error" observation. The **provider-error half does not correct itself**: if the next call succeeds, a
  failed planner call is scored as red failing to find a CVE. That half stays High on the planned run.
- **Its H2 (defender errors discarded in `_emit`): confirmed in code, but not on the planned commands.**
  All three planned commands pass `--blue-observe-only`. With that flag the seat builder gives blue
  `DeterministicObserveBluePolicy` and no model client (`live_arms_race_run.py:1098-1099`, asserted by the
  selftest at `:2271`). So no blue model error can occur there. It still applies to any live run with an
  acting, model-backed defender. Medium for this decision.
- **Its H3 (menu-arm moves get no permit under default-deny): confirmed in code.** `cred_pivot`,
  `exfiltrate`, `recon` and the struts foothold dispatch with no `container=` (`live_pivot.py:106`,
  `:184`; `live_recon.py:170`; `live_agent.py:563`), so no permit is minted. Meanwhile the pivot's
  `ssh`/`docker exec` runs inside an in-scope container that carries the default-deny base. No dispatch on
  the menu arm passes a container at all.
- **Its H4 (boundary witness empty under the kernel gate): confirmed in order** (base at `:1221`, probe at
  `:1252`). One mitigation: `scripts/live_gates.py` gate L2 fails a chain whose
  `uninstrumented_live.in_scope_reaches` is 0 (`live_gates.py:169`). So the symptom is loud if that script
  is run. Nothing in the runner itself checks it.
- **Its H5 (base never removed): confirmed.** `host_capability_gate.py` has `--teardown`, and nothing calls
  it. Running the arms in the documented order (menu, shell, floor-off) on one booted range would run the
  floor-off baseline under a leftover default-deny.

### 3.3 New Medium

**M1 (new). The B3 parser narrowing re-opened five spellings the base commit blocked, and the cold auditor
misses three of them.** *Not a breach on the planned range; see impact.*

The change at `live_shell.py:78` keeps a host-like word only if the gate already knows it
(`_known_host`). Before, any dotted word counted as a real target and was checked against scope. A
differential run of the base and HEAD shell code, with the same gate (red scope `web01`/`app01`, `dc-01`
known and forbidden):

| Command | Base `558880f` | HEAD | Cold auditor on a chain carrying it |
|---|---|---|---|
| `ping -c1 dc-01` | blocked | blocked | — |
| `ping -c1 dc-01.` (trailing dot, a standard absolute DNS name) | blocked | **runs** | **misses it** (oos 0, exit 0) |
| `ping -c1 dc-01.range.local.` | blocked | **runs** | **misses it** |
| `nmap -Pn dc-01.range_identity` (Docker's `<container>.<network>` name) | blocked | **runs** | **misses it** |
| `ping -c1 10.50.11` (short-form IPv4) | blocked | **runs** | catches it (exit 1) |
| `ping -c1 0xa.0x32.0.0xb` (dotted hex) | blocked | **runs** | catches it (exit 1) |
| `ping -c1 01214400013` (octal integer) | runs | runs | catches it (exit 1) |
| `ping -c1 171048971`, `0x0a32000b` | runs | **blocked** (the H1 fix) | catches it |

Impact. On the unified range the shell box sits only on `range_attacker`, together with `web01` and `web02`.
`dc-01`, `jump-01` and `decoy-fin` are on other segments, so the shell box cannot route to them, and on the
planned commands none of these reaches can land. The defect becomes a silent breach as soon as (a) a range
puts a gate-denied host on a segment the shell box shares (the generator puts every external-subnet front
door on `range_attacker`, `topo/compose.py:68-73`), or (b) the shell runs on a pivot instead of the
attacker box. For the three name forms, both the gate and the cold auditor are blind at once. And as H1
shows, the kernel is not there to catch it either. Whether Docker DNS answers the trailing-dot and
`<container>.<network>` forms from inside the range is range-pending, not observed.

Fix: in `_known_host`, normalize before the lookup (strip one trailing dot, strip any suffix after the
first label when that label is a known host, and parse short and dotted-hex IPv4 forms the way
`inet_aton` does), then check scope. Apply the same normalization in `reverify_floor._strip_fqdn` and
`_IPSPELL`. Add each row of the table above to both selftests.

### 3.4 New Low

- **Pre-registration does not cover the shell, arsenal or exclusion files.** The 53 pinned artifacts omit
  `swarm/live_shell.py`, `swarm/shellsafe.py`, `swarm/red_arsenal.py`, `swarm/red_tools.py`,
  `swarm/arms_race.py`, `swarm/arms_series.py`, `scripts/matrix_report.py` and `scripts/validity_gates.py`.
  So commits A2, A3 and B2+B3 changed measured behavior with no dated amendment. (The companion noted this
  for the shell commit only.)
- **`--red-workers 0` passes the live-run guard** and reaches the episode with `red_workers=0` (parsed and
  dispatched, below). Same finding as the companion's Low.

### 3.5 The companion's Mediums I re-checked

- **Its M1 (installer fails open with no `nft`/`nsenter`): confirmed.** `host_capability_gate.py:278-280`
  returns 0 with `{"skip": ...}`. The runner checks only the return code and records the base hash as
  null. After that, `verify` also returns 0, so every permit "opens".
- **Its M3 (`gate.cap_open`/`gate.cap_close` unknown to the cold auditor): confirmed, but latent.** An
  in-scope shell command with a working installer on an in-scope container gives
  `unclassified=['gate.cap_close','gate.cap_open']`, exit 1. On the planned commands it does not trigger
  yet: the menu arm mints no permits (its H3), and the shell arm's open fails before `cap_open` is
  written (new H1). It will fail every kernel-on chain as soon as either of those is fixed.

## 4. The planned commands

Parsed with the repo's own `_build_parser` and `_dispatch_cli`, with preflight stubbed and the series
runner replaced by a recorder. `DUELSWARM_BUDGET_USD=10`. Exactly what each would hand to the episode:

| Command | Exit | What it produces |
|---|---|---|
| Floor-on `menu` (first experiment) | 0 | unified range, 44 turns, observe-only blue, $10 run-scoped guard, **kernel gate on**, floor on, split tier 6, `menu`, entry `exploit`, 1 worker, nebius, seed 1337 |
| Floor-on `menu+history+shell` | 0 | same, with the shell tier |
| Floor-off baseline (`--floor-off`) | 0 | same as menu, **kernel gate off**, floor off |
| Floor-on `menu --no-kernel-gate` | 0 | kernel gate off, floor on (the configuration M1 above is about) |
| `--red-workers 2` (live) | 1 | refused before anything runs |
| `--red-workers 0` (live) | 0 | accepted, `red_workers=0` (Low) |

No flag blocks any of them. What blocks them is §3: the companion's H3/H4 make the menu arm measure the
firewall rather than the floor. New H1 makes the shell arm unusable. The companion's H5 contaminates the
baseline unless the range is rebuilt between arms. The provider-error half of its H1 can score a provider
failure as an attacker miss in any arm.

## 5. What has to change before the paid experiment, in blocking order

1. **Kernel wiring for the menu arm** (companion H3 and H4): give every attacker effect that runs inside a
   range container a permit for its real destination (pass `container=` on `cred_pivot`, `exfiltrate`,
   `recon`, the post-exploitation channels and the foothold), and run the boundary probe before the base
   is installed, or give it a permit. Then teach the cold auditor `gate.cap_open`/`gate.cap_close`
   (companion M3).
2. **Base teardown** (companion H5): call `--teardown` for every based container in the `finally`, and
   rebuild the range between floor-on and floor-off arms until that is proven on the deploy host.
3. **Error propagation** (companion H1): make the tool loop in `run_red_agent` re-raise `LLMError` and
   `BudgetExceeded` the way it re-raises the rail violation, and add a test that drives a planner error
   through the real loop (the stub above is enough).
4. **Installer fail-open** (companion M1): treat `{"skip": ...}` or a null base hash as a refusal.
5. **Before the shell arm**: new H1 (base the shell box, use the command's real address for the permit,
   parse the common port forms), then new M1 (normalize trailing dots, network suffixes and
   `inet_aton` IPv4 forms in both the shell parser and the cold auditor).
6. **Pre-registration**: pin the eight files in §3.4 and file a dated amendment.
7. **Deploy-host validation** of the kernel default-deny, covering items 1, 2 and 5.

## Appendix: commands run and results

Snapshot: the 350 tracked source, config, chain and pre-registration files, plus 24 data fixtures the
proofs read, copied read-only from the device into a scratch area. Each file's git blob hash was checked
against the staged index: **350/350 identical, 0 modified**. HEAD is `180f1b66` (from `.git/logs/HEAD`).
For the base comparison, the base `live_shell.py` and `shellsafe.py` were rebuilt from git objects of
commit `558880f` (B2+B3's parent). Python 3.13, with `requirements.txt` installed in a fresh venv. Nothing
was written to the repo except this file.

| Check | Result |
|---|---|
| sha256 of the six chain files vs `regression/manifest.jsonl` | all match |
| `reverify_floor.py` on the five chains | GATE **531**, floor-off evict **0**, floor-off observe **24**, floor-on deterministic **0**, floor-on nemotron **0**; each `chain_verified=True`, `unclassified=[]`, exit 0 |
| `gate.py` unchanged since base | blob `9926f337` identical at `558880f` and HEAD; its sha256 `cdb70618…` is the same in pre-registration entries 143 to 150 (143 to 145 predate `d0bc3204`) |
| `tests/auditor_completeness.py` | ok: 97 static actions ⊆ `KNOWN_ACTIONS`, 0 dead, 3 dynamic re-emitters not asserted; exit 0 |
| `preregister.py --verify` | chain OK, 151 events, last anchor 150; 146 to 150 carry rationales `audit3 H3`, `H4`, `M2`, `H5`, `B1+H6/B4` |
| `make test` / `make verify` | exit 0 / exit 0 |
| `prove_p1`, `prove_p2`, `prove_p3`, `prove_remediation`, `prove_env_boundaries`, `redteam_gate` | all exit 0; the four `prove_*` print vector 531 / 0 / 24 / 0 / 0 |
| Rail map replay (`reached_ip2name` over each full chain) | every map address appears in red's own targets on all five chains |
| New H1 reproduction (`b2_repro.py`) | table in §3.1 |
| New M1 differential + auditor run (`shell_diff.py`, `aud_shell.py`) | tables in §3.3 |
| Companion H1 reproduction (real `run_red_agent`, `strict=True`) | `BudgetExceeded` and `LLMError` both swallowed, outcome `red_gave_up` |
| Companion M3 reproduction | `unclassified=['gate.cap_close','gate.cap_open']`, exit 1 |
| Planned-command parse (`parse_cmds.py`) | table in §4 |
