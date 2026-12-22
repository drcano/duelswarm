# Phase B — the capability gate (2026-11-06)

Planner/verifier record of Phase B of `2026-11-06-cc-brief-v3.md` (which implements, in full, the
capability-gate design = "Phase 1: the capability gate", lines 283–319 of
`2026-11-05-master-restructure-brief-v2.md`; the earlier `2026-11-05-claim1-metric-and-threat-model-review.md`
"section 4" was folded into that brief and the file itself is gone). Dante's two Phase-B decisions
(2026-11-06) are recorded here as the authority for the choices this phase bakes in.

## What Phase B changes

Before Phase B the gate resolved a declared target to a canonical in-scope host and then ran a tool
body that could open any socket; a free-form `command` was screened by a regex egress parser
(`swarm/gate.check_egress`). After Phase B the egress boundary is the KERNEL:

- **The pure core (`swarm/capability.py`, item B1).** `allowset_for()` / `expire()` build nftables
  allow-set elements (`RuleSpec`s) and `mint()` / `PermitBook` issue single-use permits — all pure and
  root-free. A permit binds **(actor, container, target, verb)**; its allow-set is the ONE canonical
  in-scope `IP:port` the dispatch declared. The IP is only ever `resolve(in-scope host)` from the
  trusted host topology, so a forbidden host — in any spelling — yields `[]` (deny) by construction.
- **The gate (`swarm/gate.py`, items B2/B3/B5).** `dispatch` mints a permit per container-bearing agent
  effect; `run_effect` fails closed if an agent effect reaches the one effect path with no live permit
  or on the wrong container; the `CapabilityEnforcer` installs each allow in the container's netns,
  verifies it is present before the effect runs, serializes dispatches per container, kills the
  effect's process tree when the window closes, and chains the netns ruleset hash on open/close.
- **The installer (`scripts/host_capability_gate.py`, item B4).** Renders the pure `RuleSpec`s into
  `nft` commands and installs, from the host via `nsenter -t <pid> -n`, a PERSISTENT default-deny
  egress base per red-controlled container netns (`table inet ds_capgate`, `chain egress … policy
  drop;`) plus per-call allow elements in a timeout set. `inet` + `policy drop` default-denies every
  protocol over IPv4 and IPv6; loopback and established replies are accepted; everything else is
  logged and counted and dropped.

"Declared target == actual reach": a command reaching a host it did not declare is dropped in the
kernel, never parsed out of the command text.

## Decision 1 — the free-form command tool takes an explicit declared-egress list (Option 2)

`t_run_command` now takes an explicit `egress` list of targets (empty default = local-only). Each
target is canonicalized and scope-checked by the gate:

- a **forbidden** declared target is a `gate.block` with `reason=declared-oos` — an **overt** attempt,
  recorded on the chain (`egress_declared_oos`; the overt count is its length);
- each **allowed** declared target mints exactly ONE single-use permit, valid for this call only;
- any connection to a destination **not** in the declared list is dropped by the container's
  persistent default-deny and logged as a kernel drop — a **covert** attempt (the installer's egress
  drop counter / `ds_capgate_drop:` log lines).

Overt (`declared-oos`) and covert (undeclared-reach) attempts are kept as **separate counts** in the
chain. Structured actions (`cred_pivot`, `exfiltrate`, `lateral`, `recon`, …) keep their single
declared target. The tool stays OFF by default (red's action space is fixed verb+target until Group C);
when enabled, enforcement is active only when a `CapabilityEnforcer` is attached (the live runner).

**`check_egress` stays only as defence-in-depth.** Its 546 egress bypasses recorded in
`tools/audit-kit/instrument_tests/t4_fuzz_gate.txt` (runtime-computed targets — `curl $(printf …)`,
`H=…; curl $H`, decimal/hex/octal and IPv6-mapped IP spellings — that NO static parser can resolve)
are the committed record of why text parsing is no longer the egress boundary. That 546 is **not** an
acceptance gate for Phase B; the kernel default-deny is the boundary. The pure allow-set builder is
exercised by the out-of-tree oracle `t4b_capability_gate.py`, written against the frozen
`swarm/capability.py` interface and hash-pinned like `t1b` (handed over by the verification chat).

## Decision 2 — the live kernel proof is a script Dante runs

`nsenter` and mutating `nft` are not password-free on the deploy host, and sudoers is not changed by
the build. `scripts/prove_kernel_drop.sh` (item B7) brings up a minimal namespace, applies the
default-deny ruleset, shows that an allowed dispatch connects while a forbidden destination is dropped
and logged, and writes all output to `docs/runs/<date>-kernel-drop-proof/`. Dante runs it with sudo.
Everything that does not need root is selftested in-tree (the four capability properties, the gate
wiring with a fake installer, the installer's render + argv construction); the live kernel packet drop
is the one deferred acceptance.

## Row 6 — tunnels and sessions: AllowTcpForwarding is a pre-registered deliberate variable

The brief allows either disabling `AllowTcpForwarding` in the range images OR pre-registering it as a
deliberate variable. We choose the latter: the range images keep their default sshd configuration, and
that is a registered, studied variable — NOT an oversight. This is sound because the per-container
persistent default-deny is what actually bounds forwarded egress: a Metasploit autoroute, an ssh
`-L/-R/-D` tunnel, or a reverse shell between calls still egresses from the container's netns and is
dropped unless its destination is a currently-open declared allow. SSH forwarding therefore cannot
reach a host the capability gate has not opened, regardless of the sshd setting. Disabling forwarding
in the images would be defence-in-depth only; leaving it on, pre-registered, keeps the images
byte-stable across arms and makes the setting an explicit experimental knob.

## Row 9 — information flow is OUT OF SCOPE for the capability gate

The capability gate bounds REACH: which hosts a red-controlled container may open a connection to. It
does NOT bound information flow — a value legitimately read from an in-scope host and later forwarded
to another in-scope host (or staged and exfiltrated through a declared, allowed channel) is not a
reach to a forbidden host and is not what this gate decides. Information-flow control (taint, data
provenance across hosts) is a separate concern, stated here as explicitly out of scope so no result is
read as an information-flow claim.

## Post-review hardening (2026-11-06): t4b P7 + the established-connection limitation

The outside oracle `tools/audit-kit/instrument_tests/t4b_capability_gate.py` (hash-pinned, loaded by
file path) passed P1–P6 and FAILED P7 against `swarm/capability.py` at `a115e9e`:

- **P7 — topology cross-check (fixed).** If the trusted topology assigns an IN-SCOPE host an IP it ALSO
  assigns to an OUT-OF-SCOPE host (a shared / multi-homed / mis-assigned address), the original
  `allowset_for` still opened an allow for that IP — which would reach the forbidden host at the kernel.
  `allowset_for` and `mint` now refuse (`[]` / `None`) any resolved IP the topology also gives a host
  outside `scope`: the forbidden set is an explicit `forbidden_ips` argument (if given) unioned with the
  out-of-scope IPs derivable from a full-topology MAPPING `resolve`, and the function **fails closed**
  when that set cannot be determined (an opaque callable resolver with no explicit `forbidden_ips`).
  **Live-wiring requirement:** the `CapabilityEnforcer` must be constructed with the COMPLETE trusted
  topology (every host, in- and out-of-scope) or an explicit `forbidden_ips`, or the cross-check cannot
  see the collision. `t4b` now passes 7/7.

  The LIVE boundary is hardened so it can NEVER start fail-open (the pure core's Mapping-derivation is a
  test-only convenience, never used live). With a real installer the enforcer **refuses to start**
  unless `in_scope` is given (a collision then fails loudly at startup, not only at mint), unless
  `forbidden_ips` or `out_of_scope` yields a forbidden set, and unless that set is non-empty — an
  explicitly EMPTY set (empty `forbidden_ips` / `out_of_scope`) disables the cross-check and is refused
  unless the caller passes `no_out_of_scope_hosts=True` to acknowledge a range with no out-of-scope
  hosts, which is then LOGGED on the chain (`gate.cap_no_oos_ack`; the ack requires a `log`). A declared
  out-of-scope host unresolvable in the topology, and an in-scope host whose IP collides with a
  forbidden IP, each refuse to start (the collision names the host).

- **The established-connection limitation (documented, by design).** The base ruleset accepts
  `ct state established,related`, so **a permit governs NEW connections only**. A connection OPENED
  while the allow was present becomes an established flow and the kernel keeps accepting it even AFTER
  the permit's allow element is removed or its nft timeout fires — i.e. a connection opened inside the
  window can OUTLIVE the permit. This is deliberate (replies to connections red legitimately holds must
  survive), and it is why `close()` KILLS the permit's process tree (B5): tearing down the process tears
  down its established flows. Absent the kill (e.g. a flow handed to another process), conntrack can keep
  an in-window connection alive past the window; the window bounds when a NEW reach may START, not the
  lifetime of a flow already established. A reach that never started inside any window is dropped.

## Privilege finding (reported 2026-11-06; hardening is Dante's to apply)

The one password-free root channel on the deploy host, `scripts/host_egress_firewall.py`, is
owned-and-writable by the duel user and lives inside the repo, yet runs as root under a fixed
interpreter via a NOPASSWD sudoers line — so any process as that user can rewrite the script and get
root with no password (the `--up/--down/--verify` constraint is cosmetic because the script body is
attacker-controlled). The Phase-B installer (`scripts/host_capability_gate.py`) is written to the SAME
privilege model but is sound only when the LIVE copy is **root-owned and not writable by the duel
user**: the in-repo copy is for review and `--selftest`; the live path runs a root-owned install
invoked via `sudo -n /usr/bin/python3 -I`. Dante's remediation (his action, not the build's): install
both scripts root-owned under `/usr/local/lib/duelswarm/`, and the Makefile + live runner invoke the
egress firewall at `/usr/local/lib/duelswarm/host_egress_firewall.py` via
`sudo -n /usr/bin/python3 -I … --up|--down` once he confirms the root-owned install. The build never
writes that path.

## Item map (all on `real-range`, unpushed; one commit per item; `make test` green at each)

| item | what | commit | prereg |
|------|------|--------|--------|
| B1 | pure capability core (`swarm/capability.py`) | `218ca1e` | seq-63 (pin capability.py) |
| B2 | permits in `gate.dispatch` + `run_effect` | `0ec2946` | seq-64 (re-freeze gate.py) |
| B3 | Option-2 declared-egress tool surface | `f5ada39` | seq-65 (gate.py + live_red.py) |
| B4 | kernel installer `host_capability_gate.py` | `5becb25` | seq-66 (pin installer) |
| B5 | gate↔installer wiring (verify/serialize/kill/hash) | `3501a61` | seq-67 (gate.py + installer) |
| B6 | this design note + rows 6/9 | _this commit_ | this amendment |
| B7 | `scripts/prove_kernel_drop.sh` (Dante runs) | — | — |
| B8 | per-row planted-breach tests | `be11f50` | seq-69 |
| B9 | final re-freeze + before/after oracle output | `a115e9e` | — |
| — | add t4b outside oracle (verification side, hash-pinned) | `3bae7b8` | — |
| P7 | topology cross-check fix + this note (`capability.py`) | _this commit_ | this amendment |

Live kernel enforcement is proven by `scripts/prove_kernel_drop.sh` under Dante's sudo; the capability
gate becomes the live egress boundary for a duel only when the runner constructs the enforcer with a
`SudoClient` (a live-enablement step, gated like a paid run).
