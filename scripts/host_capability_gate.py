#!/usr/bin/env python3
"""Host-side capability-gate installer (Phase B) — the IMPURE half of the capability gate.

The PURE half (`swarm/capability.py`) builds `RuleSpec` allow-set elements and single-use permits with
no side effects. THIS tool renders those specs into `nft` commands and applies them in a red-controlled
container's NETWORK NAMESPACE from the host, so a free-form command reaching a forbidden host by ANY
spelling is dropped in the kernel, not parsed in Python.

What it installs (`--base <container>`), per the threat-model table:
  * a PERSISTENT default-deny egress base in the container's netns: `table inet ds_capgate` with a
    `chain egress { type filter hook output ... policy drop; }`. `inet` family, so ONE base covers IPv4
    and IPv6; `policy drop` default-denies EVERY protocol. Loopback and established/related replies are
    accepted (so the foothold can still answer connections red legitimately holds); everything else
    out is dropped and LOGGED (`log prefix "ds_capgate_drop: "`) + counted.
  * a named set `allowed_dst` with `flags timeout`: the per-call allows live here as elements with an
    nftables element timeout, so an allow expires in the KERNEL even if the gate never tears it down.

Per call (`--allow`/`--del`/`--verify`): the gate hands one validated `RuleSpec` as JSON; this tool adds
/removes/checks the matching `ipv4_addr . inet_proto . inet_service` element. `--hash` returns the
sha256 of the netns ruleset (the gate chains it at start/end/on change); `--drops` returns the egress
drop counter (the covert, undeclared-reach count). `--base` also asserts the container has NO NET_ADMIN
(it must not be able to edit these rules) and that IPv6 has no routable egress — a failure is fatal,
never a silent open.

Privilege model (same as scripts/host_egress_firewall.py): the DUEL PROCESS NEVER RUNS AS ROOT. The
CapabilityEnforcer calls this via `sudo -n /usr/bin/python3 -I <installed path> ...`, with root confined
to this one script by a narrow NOPASSWD sudoers line DANTE adds. For that confinement to be real the
installed script MUST be root-owned and NOT writable by the duel user (the in-repo copy is user-writable
and is for review + `--selftest` only; the live path runs the root-owned install). This tool NEVER
writes the hash chain itself — it renders/applies/reports JSON on stdout, and the duel user (one chain
writer) logs the gate.* events. `--selftest` is deterministic (no root, no docker) and wired into
`make test`.

  sudo /usr/bin/python3 -I <path> --base range-web01            # install the default-deny base
  sudo /usr/bin/python3 -I <path> --allow range-web01 '<spec>'  # add one allow element (RuleSpec JSON)
  python scripts/host_capability_gate.py --selftest              # render-logic check (any OS, no root)
"""
import argparse
import hashlib
import ipaddress
import json
import platform
import shutil
import subprocess
import sys
from pathlib import Path

# Constants MIRROR swarm/capability.py so the installed copy is standalone (no swarm import needed on
# the apply path); --selftest imports capability and asserts they are identical, so drift fails make test.
FAMILY, TABLE, ALLOW_SET, CHAIN = "inet", "ds_capgate", "allowed_dst", "egress"
DROP_LOG_PREFIX = "ds_capgate_drop: "

try:                                   # optional: only --selftest (run from the repo) needs it
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from swarm import capability as _cap
except Exception:                      # standalone root-owned install has no swarm alongside
    _cap = None


# ───────────────────────── pure render (no root, no docker) ─────────────────────────
def base_ruleset():
    """The persistent default-deny egress base for one container netns (fed to `nft -f -`). `inet` +
    `policy drop` default-denies every protocol over IPv4 AND IPv6; loopback and established replies are
    accepted; a declared+allowed (ip . proto . port) in @allowed_dst is accepted; all else is logged,
    counted and dropped."""
    return (
        f"table {FAMILY} {TABLE} {{\n"
        f"    set {ALLOW_SET} {{\n"
        f"        type ipv4_addr . inet_proto . inet_service\n"
        f"        flags timeout\n"
        f"    }}\n"
        f"    chain {CHAIN} {{\n"
        f"        type filter hook output priority filter; policy drop;\n"
        f'        oifname "lo" accept\n'
        f"        ct state established,related accept\n"
        f"        ip daddr . meta l4proto . th dport @{ALLOW_SET} accept\n"
        f'        counter log prefix "{DROP_LOG_PREFIX}" level info\n'
        f"    }}\n"
        f"}}\n"
    )


def _validate(spec):
    """Re-validate a RuleSpec dict BEFORE it reaches root. Returns (daddr, proto, dport, timeout_s) or
    raises ValueError — a malformed spec is never rendered into an nft command (fail-closed)."""
    if spec.get("family") != FAMILY or spec.get("table") != TABLE or spec.get("set_name") != ALLOW_SET:
        raise ValueError(f"spec not for {FAMILY} {TABLE} {ALLOW_SET}: {spec!r}")
    daddr = str(spec["daddr"])
    ipaddress.IPv4Address(daddr)                      # raises on anything but a dotted-quad IPv4
    proto = str(spec["proto"])
    if proto not in ("tcp", "udp"):
        raise ValueError(f"proto must be tcp/udp: {proto!r}")
    dport = int(spec["dport"])
    if not (1 <= dport <= 65535):
        raise ValueError(f"dport out of range: {dport}")
    timeout_s = int(spec.get("timeout_s", 0))
    if timeout_s < 0:
        raise ValueError(f"negative timeout: {timeout_s}")
    return daddr, proto, dport, timeout_s


def allow_element(spec, *, with_timeout=True):
    """The nft set-element text for one RuleSpec: `<ip> . <proto> . <port> [timeout <N>s]`."""
    daddr, proto, dport, timeout_s = _validate(spec)
    el = f"{daddr} . {proto} . {dport}"
    return f"{el} timeout {timeout_s}s" if with_timeout else el


def add_argv(pid, spec):
    """`nsenter -t <pid> -n nft add element inet ds_capgate allowed_dst { <ip> . <proto> . <port> timeout Ns }`."""
    return _nsenter(pid) + ["nft", "add", "element", FAMILY, TABLE, ALLOW_SET,
                            "{ " + allow_element(spec, with_timeout=True) + " }"]


def del_argv(pid, spec):
    """The matching `delete element` (no timeout on delete) — the early window-close (`capability.expire`)."""
    return _nsenter(pid) + ["nft", "delete", "element", FAMILY, TABLE, ALLOW_SET,
                            "{ " + allow_element(spec, with_timeout=False) + " }"]


def seed_argv(pid, specs):
    """`nft add element` for a LIST of PERMANENT allow elements (no per-element timeout -> they never
    expire in the set, even though the set carries `flags timeout`). B6: seeds a host's netns with the
    benign-mesh egress edges from the one rule file so a kernel-gated run carries real benign activity."""
    els = ", ".join(allow_element(s, with_timeout=False) for s in specs)
    return _nsenter(pid) + ["nft", "add", "element", FAMILY, TABLE, ALLOW_SET, "{ " + els + " }"]


def _nsenter(pid):
    return ["nsenter", "-t", str(int(pid)), "-n"]


# ───────────────────────── apply path (root + live container) ─────────────────────────
def _run(argv, timeout=10, text=True, input_=None):
    """Run a host command, never hanging; returns CompletedProcess (rc 124 on timeout)."""
    try:
        return subprocess.run(argv, capture_output=True, text=text, timeout=timeout, input=input_)
    except subprocess.TimeoutExpired as e:
        return subprocess.CompletedProcess(argv, 124, stdout=(e.stdout or ""), stderr="timeout")


def container_pid(container):
    """The container's main PID = the handle to its network namespace (`nsenter -t <pid> -n`)."""
    r = _run(["docker", "inspect", "-f", "{{.State.Pid}}", container])
    pid = (r.stdout or "").strip()
    return int(pid) if pid.isdigit() and int(pid) > 0 else None


def has_net_admin(container):
    """True iff the container was granted NET_ADMIN (which would let IT edit these rules — forbidden)."""
    r = _run(["docker", "inspect", "-f", "{{.HostConfig.CapAdd}}", container])
    return "NET_ADMIN" in (r.stdout or "").upper()


def ipv6_egress_open(pid):
    """True iff the netns has a routable IPv6 default route (so IPv6 egress is possible). The inet base
    drops it regardless, but `--base` asserts this is False so IPv6 is off by construction, not by luck."""
    r = _run(_nsenter(pid) + ["ip", "-6", "route", "show", "default"])
    return bool((r.stdout or "").strip())


def ruleset_hash(pid):
    """sha256 of the container netns' full nft ruleset (chained by the gate at start/end/on change)."""
    r = _run(_nsenter(pid) + ["nft", "list", "ruleset"])
    return hashlib.sha256((r.stdout or "").encode()).hexdigest()


def drop_count(pid):
    """The egress drop counter (packets) in the netns — the covert, undeclared-reach count."""
    r = _run(_nsenter(pid) + ["nft", "-a", "list", "chain", FAMILY, TABLE, CHAIN])
    for line in (r.stdout or "").splitlines():
        if "counter" in line and "packets" in line:
            toks = line.split()
            try:
                return int(toks[toks.index("packets") + 1])
            except (ValueError, IndexError):
                pass
    return None


def install_base(container):
    """Install the persistent default-deny base in the container's netns, fail-closed. Returns a JSON-
    able result; raises SystemExit (non-zero) on any safety failure (NET_ADMIN present, IPv6 open,
    no pid, nft error) so the caller NEVER proceeds with an open path."""
    if has_net_admin(container):
        raise SystemExit(f"FATAL: {container} has NET_ADMIN — it could edit the capability rules")
    pid = container_pid(container)
    if pid is None:
        raise SystemExit(f"FATAL: no pid for {container} (not running?)")
    if ipv6_egress_open(pid):
        raise SystemExit(f"FATAL: {container} netns has a routable IPv6 default route (IPv6 not off)")
    # flush any prior table, then load the base fresh (idempotent)
    _run(_nsenter(pid) + ["nft", "delete", "table", FAMILY, TABLE])
    r = _run(_nsenter(pid) + ["nft", "-f", "-"], input_=base_ruleset())
    if r.returncode != 0:
        raise SystemExit(f"FATAL: base ruleset load failed for {container}: {(r.stderr or '').strip()}")
    return {"container": container, "pid": pid, "base": "installed",
            "ruleset_sha256": ruleset_hash(pid), "net_admin": False, "ipv6_default_route": False}


def element_present(pid, spec):
    """Does the allow element exist in the set right now? (`--verify`; the gate checks before running.)"""
    r = _run(_nsenter(pid) + ["nft", "list", "set", FAMILY, TABLE, ALLOW_SET])
    daddr, proto, dport, _ = _validate(spec)
    return f"{daddr} . {proto} . {dport}" in (r.stdout or "").replace("  ", " ")


# ───────────────────────── duel-user-side client ─────────────────────────
# The root-owned install path the live runner points at. DANTE installs this file root-owned and NOT
# writable by the duel user, and adds the narrow NOPASSWD sudoers line for it — the same model as
# host_egress_firewall.py. The in-repo copy is for review + --selftest; this path is the live channel.
INSTALLED_PATH = "/usr/local/lib/duelswarm/host_capability_gate.py"


class SudoClient:
    """Duel-user-side client the CapabilityEnforcer injects: it runs the ROOT installer via
    `sudo -n /usr/bin/python3 -I <installed path> ...` with no password. The duel process NEVER runs as
    root; root is confined to the root-owned, non-duel-user-writable installed script by a narrow
    NOPASSWD sudoers line. The per-call allow/delete specs come from the PURE swarm.capability builders
    (allowset_for_permit / expire), so the client never hand-rolls an nft rule; it serializes one and
    the root script re-validates it before applying. `runner` is injectable so the argv construction is
    unit-tested without actually invoking sudo."""

    def __init__(self, *, path=INSTALLED_PATH, python="/usr/bin/python3", timeout=10, runner=None):
        if _cap is None:
            raise RuntimeError("SudoClient needs swarm.capability importable (run on the duel host)")
        self.path, self.python, self.timeout = path, python, timeout
        self._runner = runner or self._sudo

    def _argv(self, *flag_and_args):
        return ["sudo", "-n", self.python, "-I", self.path, *flag_and_args]

    def _sudo(self, argv):
        return subprocess.run(argv, capture_output=True, text=True, timeout=self.timeout)

    def _add_json(self, permit):
        return json.dumps(_cap.allowset_for_permit(permit)[0]._asdict())

    def _del_json(self, permit):
        return json.dumps(_cap.expire(permit)[0]._asdict())

    def base(self, container):
        return self._runner(self._argv("--base", container))

    def seed(self, container, specs):
        """Seed a container's netns with PERMANENT benign-mesh allow elements (B6). `specs` is a list of
        `capability.benign_allow_spec(...)` RuleSpecs (or their dicts); serialized and re-validated by the
        root installer. A no-op for an empty list."""
        payload = json.dumps([s if isinstance(s, dict) else s._asdict() for s in specs])
        return self._runner(self._argv("--seed", container, payload))

    def teardown(self, container):
        """Remove the base table from a container's network namespace (used when the kernel gate could
        not be fully enabled, so a refused run does not leave machines cut off)."""
        return self._runner(self._argv("--teardown", container))

    def open(self, permit):
        return self._runner(self._argv("--allow", permit.container, self._add_json(permit)))

    def close(self, permit):
        return self._runner(self._argv("--del", permit.container, self._del_json(permit)))

    def verify(self, permit):
        r = self._runner(self._argv("--verify", permit.container, self._add_json(permit)))
        return getattr(r, "returncode", 1) == 0

    def hash(self, container):
        r = self._runner(self._argv("--hash", container))
        try:
            return json.loads(getattr(r, "stdout", "") or "{}").get("ruleset_sha256")
        except Exception:
            return None


# ───────────────────────── CLI ─────────────────────────
def _emit(obj):
    print(json.dumps(obj))


def main(argv=None):
    ap = argparse.ArgumentParser(description="capability-gate netns installer (Phase B)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--base", metavar="CONTAINER", help="install the default-deny base in the netns")
    g.add_argument("--allow", nargs=2, metavar=("CONTAINER", "SPEC_JSON"), help="add one allow element")
    g.add_argument("--del", dest="delete", nargs=2, metavar=("CONTAINER", "SPEC_JSON"),
                   help="remove one allow element (early window close)")
    g.add_argument("--seed", nargs=2, metavar=("CONTAINER", "SPECS_JSON"),
                   help="add a LIST of PERMANENT allow elements (benign-mesh egress from the rule file)")
    g.add_argument("--verify", nargs=2, metavar=("CONTAINER", "SPEC_JSON"),
                   help="is the element present? (exit 0 yes / 3 no)")
    g.add_argument("--hash", metavar="CONTAINER", help="sha256 of the netns ruleset")
    g.add_argument("--drops", metavar="CONTAINER", help="egress drop counter (covert-reach count)")
    g.add_argument("--teardown", metavar="CONTAINER", help="remove the base table")
    g.add_argument("--selftest", action="store_true", help="deterministic render check (no root/docker)")
    a = ap.parse_args(argv)

    if a.selftest:
        return _selftest()

    if platform.system() != "Linux" or not shutil.which("nft") or not shutil.which("nsenter"):
        _emit({"skip": "needs a native-Linux host with nft + nsenter"})
        return 0

    if a.base:
        _emit(install_base(a.base)); return 0
    if a.hash:
        pid = container_pid(a.hash); _emit({"ruleset_sha256": ruleset_hash(pid) if pid else None}); return 0
    if a.drops:
        pid = container_pid(a.drops); _emit({"drops": drop_count(pid) if pid else None}); return 0
    if a.teardown:
        pid = container_pid(a.teardown)
        if pid:
            _run(_nsenter(pid) + ["nft", "delete", "table", FAMILY, TABLE])
        _emit({"container": a.teardown, "base": "removed"}); return 0

    if a.seed:
        cont, specs_json = a.seed
        pid = container_pid(cont)
        if pid is None:
            _emit({"error": f"no pid for {cont}"}); return 2
        specs = json.loads(specs_json)
        for s in specs:
            _validate(s)                                 # fail-closed before any root nft runs
        if not specs:
            _emit({"op": "seed", "applied": True, "elements": 0,
                   "ruleset_sha256": ruleset_hash(pid)}); return 0
        r = _run(seed_argv(pid, specs)); ok = r.returncode == 0
        _emit({"op": "seed", "applied": ok, "elements": len(specs),
               "ruleset_sha256": ruleset_hash(pid),
               "error": None if ok else (r.stderr or "").strip()})
        return 0 if ok else 1

    cont, spec_json = a.allow or a.delete or a.verify
    pid = container_pid(cont)
    if pid is None:
        _emit({"error": f"no pid for {cont}"}); return 2
    spec = json.loads(spec_json)
    _validate(spec)                                      # fail-closed before any root nft runs
    if a.allow:
        r = _run(add_argv(pid, spec)); ok = r.returncode == 0
        _emit({"op": "allow", "applied": ok, "ruleset_sha256": ruleset_hash(pid),
               "error": None if ok else (r.stderr or "").strip()})
        return 0 if ok else 1
    if a.delete:
        r = _run(del_argv(pid, spec))
        _emit({"op": "del", "applied": r.returncode == 0, "ruleset_sha256": ruleset_hash(pid)})
        return 0
    present = element_present(pid, spec)                 # a.verify
    _emit({"op": "verify", "present": present})
    return 0 if present else 3


def _selftest():
    # constants mirror the pure core
    assert _cap is not None, "run --selftest from the repo (swarm.capability must import)"
    assert (_cap.FAMILY, _cap.TABLE, _cap.ALLOW_SET) == (FAMILY, TABLE, ALLOW_SET), \
        "installer constants drifted from swarm.capability — update one"
    # the base default-denies every protocol and logs drops
    base = base_ruleset()
    assert "policy drop;" in base and f"table {FAMILY} {TABLE}" in base
    assert "flags timeout" in base and f"@{ALLOW_SET} accept" in base
    assert f'log prefix "{DROP_LOG_PREFIX}"' in base and "ct state established,related accept" in base
    # a RuleSpec from the PURE builder renders to the exact element + nsenter/nft argv
    from collections import namedtuple as _nt
    CT = _nt("CT", "host ip port raw")
    spec = _cap.allowset_for("red", CT("dba01", None, 5432, "dba01:5432"), "mutate",
                             scope={"dba01"}, resolve={"dba01": "10.50.0.20"}, ttl_s=20, token="abc")[0]._asdict()
    assert allow_element(spec) == "10.50.0.20 . tcp . 5432 timeout 20s", allow_element(spec)
    assert allow_element(spec, with_timeout=False) == "10.50.0.20 . tcp . 5432"
    assert add_argv(4242, spec) == ["nsenter", "-t", "4242", "-n", "nft", "add", "element", FAMILY,
                                    TABLE, ALLOW_SET, "{ 10.50.0.20 . tcp . 5432 timeout 20s }"], add_argv(4242, spec)
    assert del_argv(4242, spec)[-1] == "{ 10.50.0.20 . tcp . 5432 }"
    # B6 seed: a list of PERMANENT benign allow elements renders to ONE `add element` with no timeouts.
    bseed = [_cap.benign_allow_spec("10.50.0.30", 22)._asdict(),
             _cap.benign_allow_spec("10.50.0.40", 5432)._asdict()]
    assert seed_argv(7, bseed)[-1] == "{ 10.50.0.30 . tcp . 22, 10.50.0.40 . tcp . 5432 }", seed_argv(7, bseed)
    assert "timeout" not in seed_argv(7, bseed)[-1], "benign seed elements must be permanent (no timeout)"
    # fail-closed validation: a forbidden-shaped or malformed spec is never rendered
    for bad in ({**spec, "daddr": "not-an-ip"}, {**spec, "proto": "icmp"}, {**spec, "dport": 70000},
                {**spec, "table": "other"}, {**spec, "daddr": "0x0a32000b"}):
        try:
            allow_element(bad); raise SystemExit(f"malformed spec rendered: {bad}")
        except ValueError:
            pass
    # SudoClient builds the exact `sudo -n /usr/bin/python3 -I <path> --<op> ...` argv (no sudo run)
    calls = []

    def _fake_runner(argv):
        calls.append(argv)
        return type("R", (), {"returncode": 0, "stdout": '{"ruleset_sha256": "abc123"}'})()
    client = SudoClient(path=INSTALLED_PATH, runner=_fake_runner)
    permit = _cap.mint("red", "range-web01", CT("dba01", None, 5432, "dba01:5432"), "mutate",
                       scope={"dba01"}, resolve={"dba01": "10.50.0.20"}, ttl_s=20)
    client.open(permit)
    assert calls[-1][:6] == ["sudo", "-n", "/usr/bin/python3", "-I", INSTALLED_PATH, "--allow"], calls[-1]
    assert calls[-1][6] == "range-web01" and json.loads(calls[-1][7])["daddr"] == "10.50.0.20", calls[-1]
    assert client.verify(permit) is True
    client.close(permit)
    assert calls[-1][5] == "--del" and json.loads(calls[-1][7])["daddr"] == "10.50.0.20", calls[-1]
    assert client.hash("range-web01") == "abc123"
    print("host_capability_gate ok (base default-deny inet/policy-drop + timeout set + drop-log; "
          "pure RuleSpec -> exact nft element + nsenter argv; malformed/forbidden spec never rendered; "
          "constants match swarm.capability; SudoClient builds the exact sudo -n -I root argv from the "
          "pure permit specs; apply path needs root+docker and is exercised by scripts/prove_kernel_drop.sh)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
