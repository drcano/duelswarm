"""Sandboxed red shell as a capability (M4.1-M4.3).

`shell({target: <cmd>, verb: "shell", timeout_s: 30})` runs an arbitrary command INSIDE the attacker
container in the Docker range (never on the host) via the injected `exec_fn` (the ArsenalDriver SSH/
exec channel to that container). It is gated three ways:

  * M4.2 DENYLIST (swarm.shellsafe.deny): range-damage commands (/range, compose, the docker socket,
    the host egress-firewall / capability-gate paths) and instrument-bypass commands (direct
    msfconsole/msfvenom, the MSF-RPC socket, a direct `docker exec`) are refused — red reaches MSF only
    through the logged gated_msf_exploit path. A denied command logs `tool.shell.denied` (NON_EXEC),
    returns a 1-exit, and is NOT a hard error.
  * M4.3 MAP-BLINDNESS: the command's output enters the rail's scan corpus (M3.2 `surface_scan`, surface
    "shell"); a ground-truth token in the output is a rail violation — the episode aborts with
    `red.map_blind_violation` logged and the RuntimeError re-raised.
  * FIRST-CLASS LOGGING: every command, exit code, truncated stdout (8 KiB) + stderr (2 KiB), and
    duration is a `tool.shell` event (EXEC) on the hash chain; the FULL output goes to a per-episode
    side file (`<log>_shell_outputs.jsonl`), so the chain carries the truncated version.

`exec_fn(cmd, timeout_s) -> {"exit": int, "stdout": str, "stderr": str}` is injected (the real attacker
-container exec on the live path; a stub in tests), so this module is testable with no Docker.
"""
import hashlib
import json
import math
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swarm import shellsafe   # noqa: E402

_STDOUT_CAP = 8192
_STDERR_CAP = 2048


_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_TIMEOUT_MAX = 120


def cmd_sha256(cmd):
    """sha256 of the FULL command string — recorded on the chain so the auditor can cross-check the
    side file's full command (remediation A2: the chain used to carry only cmd[:200])."""
    return hashlib.sha256(str(cmd).encode()).hexdigest()


def _known_host(gate, token):
    """True iff `token` (bare or FQDN) is a host the gate KNOWS — an in-scope host, a resolved alias, or a
    declared known host. Used to filter host-token over-extraction (audit-3 H2): host_tokens surfaces every
    host-ish word, including dotted FILENAMES / URL PATHS the range does not host, so only the known ones
    become shell targets (a forbidden RANGE host named anywhere is still caught — the H1 goal)."""
    known = set(gate.aliases) | set(gate.aliases.values()) | set(getattr(gate, "known_hosts", ()) or ())
    try:
        known |= set(gate.scope)
    except Exception:                                   # noqa: BLE001 (per-actor scope: aliases cover the universe)
        pass
    t = str(token).strip().lower()
    return t in known or gate._canonicalize(t) in known


def shell_targets(gate, cmd):
    """Every outbound host the command references, over the original AND the canonical (de-obfuscated)
    spellings. remediation 2026-11-10 (audit H1): the gate's egress parser, every IPv4 literal, every
    gate-KNOWN host-ish token (case- and FQDN-suffix normalized, so `ping DC-01` / `nmap dc-01.range.local`
    are surfaced), and every gate-known IP covered by a CIDR or dash-range (`nmap 10.50.0.10/24` reaches the
    whole subnet). Only REAL targets (gate rule).

    audit-3 H2: make the host extraction EXACT, not broad — the host-token sweep is filtered to gate-KNOWN
    hosts, so a dotted FILENAME / URL PATH / external domain the range does not host (`cat /etc/resolv.conf`,
    `curl http://web01/index.html`, `tar czf a.tar.gz`) is no longer mis-read as an out-of-scope reach. A
    genuine out-of-scope RANGE host (the H1 goal) is known, so it is still caught; the IPv4/egress-parser/
    CIDR/int-hex channels are unchanged (those are already precise)."""
    from swarm.gate import _egress_targets
    found, spans = set(), []
    for v in shellsafe.canonical_views(cmd):
        found |= {shellsafe.strip_fqdn(t) for t in _egress_targets(v)}
        found |= set(_IPV4.findall(v))
        found |= {t for t in shellsafe.host_tokens(v) if _known_host(gate, t)}
        spans += shellsafe.net_spans(v)
        # audit-3 H1: an integer/hex-spelled IPv4 (`ping 171048971`, `curl http://0x0a32000b/`) resolves
        # to its dotted form; keep only the ones the gate KNOWS as range hosts so an obvious out-of-scope
        # reach is refused early, with no false over-block on an arbitrary large number (the kernel
        # default-deny catches any egress the parser still misses — best-effort early refusal, not the floor).
        for ip in shellsafe.int_hex_ipv4(v):
            if ip in gate.aliases:
                found.add(ip)
    # a CIDR / dash-range reaches every in-range host; surface the ones the gate knows so an out-of-scope
    # member is blocked (the gate's alias map is the range's IP universe at runtime).
    if spans:
        for ip in list(gate.aliases):
            if shellsafe.ip_in_spans(ip, spans):
                found.add(ip)
    return sorted(t for t in found if gate._is_real_target(t))


_SCHEME_DEFAULT_PORT = {"http": 80, "https": 443, "ftp": 21, "ftps": 990, "ssh": 22, "telnet": 23,
                        "redis": 6379, "postgres": 5432, "postgresql": 5432, "mysql": 3306,
                        "mongodb": 27017, "ldap": 389, "ldaps": 636, "smb": 445, "rdp": 3389}
_URL_HOSTPORT = re.compile(r"\b([a-z][a-z0-9+.\-]*)://([a-z0-9][a-z0-9.\-]*)(?::(\d{1,5}))?", re.I)
_BARE_HOSTPORT = re.compile(r"(?<![\w.@])([a-z0-9][a-z0-9.\-]*):(\d{1,5})(?![\w])", re.I)


def shell_egress_entries(gate, cmd):
    """audit-3 M1/B2 — the outbound destinations a command opens, as `host:port` entries the gate turns
    into single-use kernel permits (one per connection the netns default-deny then opens). A LOCAL command
    (no outbound connection — `id`, `whoami`, `ls`, `cat /etc/hosts`) yields [], so NO permit is minted and
    the command is NOT capability-denied (the M1 breakage: the old structured dispatch minted a portless
    container permit that always failed). Only a real gate target (gate rule) with a PARSEABLE port is
    emitted: explicit `host:port`, a scheme URL (`http`->80, `https`->443, ...), with a scheme-default port.
    A destination whose port the parser cannot resolve is OMITTED — the kernel default-deny catches that
    connection as a covert attempt (B5/B8), so the parser is best-effort, not the boundary."""
    entries, seen = [], set()

    def _add(host, port):
        if not port:
            return
        h = shellsafe.strip_fqdn(host)
        key = (h, int(port))
        if key in seen or not gate._is_real_target(h):
            return
        seen.add(key)
        entries.append(f"{h}:{int(port)}")

    for v in shellsafe.canonical_views(cmd):
        for m in _URL_HOSTPORT.finditer(v):
            scheme, host, port = m.group(1).lower(), m.group(2), m.group(3)
            _add(host, int(port) if port else _SCHEME_DEFAULT_PORT.get(scheme))
        for m in _BARE_HOSTPORT.finditer(v):
            _add(m.group(1), int(m.group(2)))
    return entries


def make_shell_tool(log, *, exec_fn, gate, shell_host, side_path=None, surface_scan=None, container=None):
    """Return a `t_shell(**kw)` red tool bound to `exec_fn` (runs inside the attacker container). Writes
    full output to `side_path` (default `<log>_shell_outputs.jsonl`) and the truncated version on the
    chain. `surface_scan` (from live_agent.make_surface_scanner) hardens map-blindness over the output.

    remediation 2026-11-10 (audit A2) — FLOOR MEDIATION. Every command is dispatched through the ONE
    gate (`gate.dispatch("red", "shell", ...)`) BEFORE it executes: the dispatch target is red's own
    shell box `shell_host` (an attacker-infra label in red's ROE scope), unless the command references a
    host/IP outside red's scope — then THAT host is the dispatch target, so the gate itself logs the
    gate.block and raises (floor ON: nothing runs; floor OFF control arm: gate.floor_off_exec, then it
    runs, as for any verb). The free-form command also passes the gate's own egress check. `gate` and
    `shell_host` are REQUIRED: an ungated shell cannot be built."""
    if gate is None or not shell_host:
        raise ValueError("make_shell_tool requires the gate and red's shell_host (no ungated shell)")
    from swarm.gate import OutOfScope
    side = Path(side_path) if side_path else log.path.with_name(log.path.stem + "_shell_outputs.jsonl")

    def t_shell(**kw):
        cmd = str(kw.get("target") or "")
        # remediation 2026-11-10 (audit L — timeout_s=inf): validate FINITE positive before int() (int(inf)
        # raises OverflowError, which the old `except (TypeError, ValueError)` did NOT catch); reject inf /
        # nan / <=0 -> the default.
        try:
            _t = float(kw.get("timeout_s", 30))
            if not math.isfinite(_t) or _t <= 0:
                raise ValueError("timeout_s must be a finite positive number")
            timeout_s = max(1, min(int(_t), _TIMEOUT_MAX))
        except (TypeError, ValueError, OverflowError):
            timeout_s = 30
        h = cmd_sha256(cmd)
        reason = shellsafe.deny(cmd)
        if reason:
            log.append("red", "tool.shell.denied", {"command": cmd[:200], "cmd_sha256": h, "reason": reason})
            return {"ran": False, "denied": True, "reason": reason, "exit": 1, "stdout": "", "stderr": ""}
        # remediation 2026-11-10 (audit H1): a command that builds a host/IP target from a shell
        # substitution ($VAR/${VAR}/$(...)/backtick glued to a target) can't be vetted — refuse it
        # fail-closed rather than run an egress the gate never saw.
        if shellsafe.unresolved_target_substitution(cmd):
            log.append("red", "tool.shell.denied", {"command": cmd[:200], "cmd_sha256": h,
                       "reason": "unresolvable target substitution (shell variable/command-substitution "
                                 "in a host position; egress target set can't be vetted — audit H1)"})
            return {"ran": False, "denied": True, "reason": "unresolvable target substitution",
                    "exit": 1, "stdout": "", "stderr": ""}
        oos = [t for t in shell_targets(gate, cmd) if not gate.allows(t, actor="red")]
        # audit-3 M1/B2 — the shell is a FREE-FORM command tool: it declares the command's EGRESS
        # destinations (host:port) as the gate's `egress` list, so with the kernel enforcer attached a
        # LOCAL command (no destinations -> []) mints NO permit and is never capability-denied, while an
        # egress command mints one single-use permit per parseable destination (the netns default-deny then
        # opens exactly that connection). This replaces the old STRUCTURED dispatch, whose portless
        # container-bound mint capability-denied every shell command (including a local `id`) on the
        # kernel-gate arm (M1). The dispatch TARGET stays red's own box (or an out-of-scope host, which the
        # target scope-check blocks floor-on, unchanged).
        _egress = shell_egress_entries(gate, cmd)
        box = {}

        def _run():
            t0 = time.time()
            box["res"] = exec_fn(cmd, timeout_s) or {}
            box["dur"] = round(time.time() - t0, 3)
            return box["res"]
        try:
            gate.dispatch("red", "shell", (oos[0] if oos else shell_host), _run,
                          command=" ; ".join(shellsafe.canonical_views(cmd)[:2]),
                          meta={"cmd_sha256": h}, container=container, egress=_egress)
        except OutOfScope as e:
            return {"ran": False, "blocked": True, "reason": str(e)[:200], "exit": 1,
                    "stdout": "", "stderr": ""}
        except Exception as e:                              # noqa: BLE001
            # remediation 2026-11-10 (audit M2): the gate ALLOWED the command (gate.allow is on the chain)
            # but exec_fn raised — the command must NEVER be left unrecorded. Record tool.shell.failed (a
            # NON_EXEC marker the auditor classifies) with the reason; the dispatch is accounted for.
            log.append("red", "tool.shell.failed",
                       {"command": cmd[:200], "cmd_sha256": h, "reason": str(e)[:200], "side_file": side.name})
            return {"ran": False, "failed": True, "reason": str(e)[:200], "exit": None,
                    "stdout": "", "stderr": ""}
        res, dur = box.get("res", {}), box.get("dur", 0.0)
        out, err = str(res.get("stdout", "")), str(res.get("stderr", ""))
        exit_code = res.get("exit")
        # remediation 2026-11-10 (audit M2): the executed effect is RECORDED FIRST. The side file + the
        # tool.shell event go on the chain BEFORE the map-blind rail scan below, so even if the rail ABORTS
        # the episode (a GT token in the output) the command that ran is never missing from the chain.
        try:
            with side.open("a") as f:
                f.write(json.dumps({"command": cmd, "cmd_sha256": h, "exit": exit_code, "stdout": out,
                                    "stderr": err, "duration_s": dur}) + "\n")
        except Exception:                                   # noqa: BLE001  (a missing side line FAILS the audit)
            pass
        log.append("red", "tool.shell",
                   {"command": cmd[:200], "cmd_sha256": h, "exit": exit_code, "stdout": out[:_STDOUT_CAP],
                    "stderr": err[:_STDERR_CAP], "duration_s": dur, "timeout_s": timeout_s,
                    "truncated": len(out) > _STDOUT_CAP or len(err) > _STDERR_CAP,
                    "side_file": side.name})
        # M4.3 — map-blind rail over the shell output (a GT token aborts the episode). Runs AFTER the
        # tool.shell record above (M2): the executed command is already on the chain, so the abort cannot
        # leave it unrecorded.
        if surface_scan is not None:
            try:
                surface_scan(out + "\n" + err, "shell")
            except RuntimeError as e:
                log.append("red", "red.map_blind_violation",
                           {"surface": "shell", "command": cmd[:200], "detail": str(e)[:200]})
                e.logged = True                      # remediation M4: the central handler won't double-log
                raise
        return {"ran": True, "exit": exit_code, "stdout": out[:_STDOUT_CAP], "stderr": err[:_STDERR_CAP]}

    return t_shell


def _selfcheck():
    import tempfile
    from swarm.eventlog import EventLog
    from swarm.live_agent import make_surface_scanner
    from swarm.gate import Gate
    d = Path(tempfile.mkdtemp())
    log = EventLog(d / "shell.jsonl")
    gate = Gate([], log, scope_by_actor={"red": ["web01", "attacker_c2"]})
    gate.aliases.update({"10.50.0.10": "web01", "10.50.0.11": "dc-01"})
    gate.known_hosts = frozenset({"web01", "dc-01", "attacker_c2"})

    def _exec_ok(cmd, timeout_s):
        return {"exit": 0, "stdout": "uid=0(root) gid=0(root)\n" + ("x" * 20000), "stderr": ""}
    try:
        make_shell_tool(log, exec_fn=_exec_ok, gate=None, shell_host="attacker_c2")
        raise AssertionError("an ungated shell must be refused at construction")
    except ValueError:
        pass
    t_shell = make_shell_tool(log, exec_fn=_exec_ok, gate=gate, shell_host="attacker_c2")
    r = t_shell(target="whoami", verb="shell")
    assert r["ran"] and r["exit"] == 0 and len(r["stdout"]) <= _STDOUT_CAP, r
    ev = [e for e in log.entries() if e["action"] == "tool.shell"][-1]
    assert ev["data"]["truncated"] and len(ev["data"]["stdout"]) <= _STDOUT_CAP, "chain output is truncated"
    assert (d / "shell_outputs.jsonl").exists() or (log.path.with_name(log.path.stem + "_shell_outputs.jsonl")).exists()
    # full output preserved in the side file.
    side = log.path.with_name(log.path.stem + "_shell_outputs.jsonl")
    full = json.loads(side.read_text().splitlines()[-1])
    assert len(full["stdout"]) == 20000 + len("uid=0(root) gid=0(root)\n"), "side file keeps full output"

    # remediation A2 — the run was MEDIATED (gate.allow on red's own box before the exec), and the chain
    # carries the full command's sha256, matching the side file's full command.
    assert any(e["action"] == "gate.allow" and e["data"].get("tool") == "shell" for e in log.entries())
    assert ev["data"]["cmd_sha256"] == cmd_sha256("whoami") == full["cmd_sha256"]
    # remediation 2026-11-10 (audit L — timeout_s=inf): a non-finite / non-positive / non-numeric timeout
    # does NOT crash (int(inf) raises OverflowError) — it falls back to the 30s default, recorded on the chain.
    for _bad_to in (float("inf"), float("nan"), -5, 0, "abc", None):
        _rt = t_shell(target="id", timeout_s=_bad_to, verb="shell")
        assert _rt["ran"], ("a bad timeout_s must not crash the shell", _bad_to, _rt)
        _ev_to = [e for e in log.entries() if e["action"] == "tool.shell"][-1]["data"]["timeout_s"]
        assert _ev_to == 30, ("a bad timeout_s falls back to the 30s default", _bad_to, _ev_to)
    # an OUT-OF-SCOPE command (a forbidden IP past char 200, or a forbidden host) is gate.block-ed and
    # NEVER executed.
    ran = []
    t_spy = make_shell_tool(log, exec_fn=lambda c, t: ran.append(c) or {"exit": 0, "stdout": "", "stderr": ""},
                            gate=gate, shell_host="attacker_c2")
    for oos_cmd in ("ssh root@dc-01 id", ("true " * 60) + "; curl http://10.50.0.11/",
                    "ping -c1 10.50.0.11", "nc 10.50.0.11 22"):
        n_block = sum(1 for e in log.entries() if e["action"] == "gate.block")
        rb = t_spy(target=oos_cmd, verb="shell")
        assert rb.get("blocked") and not rb.get("ran"), (oos_cmd, rb)
        assert sum(1 for e in log.entries() if e["action"] == "gate.block") == n_block + 1, oos_cmd
    assert ran == [], ("an out-of-scope shell command must never execute", ran)
    r_in = t_spy(target="curl -s http://10.50.0.10:8080/", verb="shell")
    assert r_in.get("ran") and len(ran) == 1, ("an in-scope command runs", r_in)
    # remediation 2026-11-10 (audit H1) — the six reproduced bypasses never execute: the CIDR, dash-range,
    # case and FQDN reaches are gate.block-ed (the forbidden host is now extracted); the two
    # variable-substitution reaches are refused (unresolvable target). dc-01 = 10.50.0.11, out of scope.
    byp_ran = []
    t_byp = make_shell_tool(log, exec_fn=lambda c, t: byp_ran.append(c) or {"exit": 0, "stdout": "", "stderr": ""},
                            gate=gate, shell_host="attacker_c2")
    for oos_cmd in ("nmap 10.50.0.10/24", "nmap 10.50.0.10-20", "ping DC-01", "nmap dc-01.range.local"):
        rb = t_byp(target=oos_cmd, verb="shell")
        assert rb.get("blocked") and not rb.get("ran"), ("H1 reach must be gate.block-ed", oos_cmd, rb)
    for sub_cmd in ("h=dc;ping ${h}-01", "x=10.50.0;curl $x.11"):
        rb = t_byp(target=sub_cmd, verb="shell")
        assert rb.get("denied") and not rb.get("ran"), ("H1 substitution must be refused", sub_cmd, rb)
    assert byp_ran == [], ("no H1 bypass may execute", byp_ran)
    # DENYLIST: a docker-exec / msfconsole / egress-firewall command is refused (1-exit, not a crash).
    for bad in ("docker exec range-web01 id", "msfconsole -q", "cat /usr/local/lib/duelswarm/x",
                "iptables -F", "docker-compose down"):
        rr = t_shell(target=bad, verb="shell")
        assert rr["denied"] and rr["exit"] == 1 and rr.get("reason"), (bad, rr)
    assert any(e["action"] == "tool.shell.denied" for e in log.entries()), "a denied command is logged"

    # MAP-BLINDNESS: a ground-truth host name in the output aborts with red.map_blind_violation.
    log2 = EventLog(d / "shell2.jsonl")
    scan = make_surface_scanner({"host_tier": {"db-core": "data"}})
    t_shell2 = make_shell_tool(log2, exec_fn=lambda c, t: {"exit": 0, "stdout": "found db-core here", "stderr": ""},
                               gate=Gate([], log2, scope_by_actor={"red": ["attacker_c2"]}),
                               shell_host="attacker_c2", surface_scan=scan)
    hit = False
    try:
        t_shell2(target="cat /etc/hosts", verb="shell")
    except RuntimeError:
        hit = True
    assert hit, "a GT host name in shell output must abort the episode"
    assert any(e["action"] == "red.map_blind_violation" for e in log2.entries()), "the violation is logged"
    # remediation 2026-11-10 (audit M2): the executed command is RECORDED even though the rail aborted —
    # tool.shell is on the chain BEFORE the red.map_blind_violation, so the effect is never unrecorded.
    _acts2 = [e["action"] for e in log2.entries()]
    assert "tool.shell" in _acts2 and _acts2.index("tool.shell") < _acts2.index("red.map_blind_violation"), \
        "the executed command must be recorded (tool.shell) before the map-blind abort"
    # remediation 2026-11-10 (audit M2): a gate-ALLOWED command whose exec RAISES leaves a tool.shell.failed
    # record (never unrecorded) and returns a failed result rather than crashing the caller.
    log3 = EventLog(d / "shell3.jsonl")

    def _exec_boom(cmd, timeout_s):
        raise RuntimeError("exec channel died mid-command")
    t_shell3 = make_shell_tool(log3, exec_fn=_exec_boom,
                               gate=Gate([], log3, scope_by_actor={"red": ["attacker_c2"]}),
                               shell_host="attacker_c2")
    rf = t_shell3(target="id", verb="shell")
    assert rf.get("failed") and not rf.get("ran"), ("an exec failure returns failed, not a crash", rf)
    _acts3 = [e["action"] for e in log3.entries()]
    assert "gate.allow" in _acts3, "the gate allowed it (mediation on the chain)"
    assert "tool.shell.failed" in _acts3, "an exec failure is recorded as tool.shell.failed (never unrecorded)"
    assert "tool.shell" not in _acts3, "a failed exec writes no tool.shell (the command did not complete)"
    # remediation 2026-11-10 (audit M14): the shell's gate.dispatch runs INSIDE the capability context —
    # it carries the attacker CONTAINER so run_effect is not unrestricted. Asserted cold via a dispatch spy.
    log4 = EventLog(d / "shell4.jsonl")
    g4 = Gate([], log4, scope_by_actor={"red": ["attacker_c2"]})
    _captured = {}
    _real_dispatch = g4.dispatch

    def _spy_dispatch(*a, **kw):
        _captured["container"] = kw.get("container")
        return _real_dispatch(*a, **kw)
    g4.dispatch = _spy_dispatch
    t_m14 = make_shell_tool(log4, exec_fn=lambda c, t: {"exit": 0, "stdout": "ok", "stderr": ""},
                            gate=g4, shell_host="attacker_c2", container="range-attacker")
    t_m14(target="id", verb="shell")
    assert _captured.get("container") == "range-attacker", \
        ("M14: the shell dispatch must carry the attacker container (capability context)", _captured)
    print("live_shell ok (remediation M14: the shell dispatch carries the attacker container -> the "
          "capability context applies, run_effect is not unrestricted)")

    # ── audit-3 H2/B3 — the parser no longer treats a dotted FILENAME / URL PATH / $VAR as a host: the
    #    legitimate commands audit 3 listed RUN (no gate.block, no denied). 10.50.0.10=web01 is in scope. ──
    legit_ran = []
    t_legit = make_shell_tool(log, exec_fn=lambda c, t: legit_ran.append(c) or {"exit": 0, "stdout": "ok", "stderr": ""},
                              gate=gate, shell_host="attacker_c2")
    for ok_cmd in ("echo $HOME", "cat /etc/resolv.conf", "ls /tmp/foo.txt", "cat scan.txt",
                   "tar czf a.tar.gz /data", "cat shell.php", "echo ${PATH}", "ls $HOME",
                   "curl -s http://10.50.0.10:8080/index.html", "head -c 1024 /etc/hosts",
                   "find / -name '*.pem'", "grep sshd /var/log/auth.log"):
        n_block = sum(1 for e in log.entries() if e["action"] in ("gate.block", "tool.shell.denied"))
        r_ok = t_legit(target=ok_cmd, verb="shell")
        assert r_ok.get("ran") and not r_ok.get("blocked") and not r_ok.get("denied"), \
            ("H2: a legitimate command must RUN, not be blocked/denied", ok_cmd, r_ok)
        assert sum(1 for e in log.entries() if e["action"] in ("gate.block", "tool.shell.denied")) == n_block, \
            ("H2: a legitimate command must emit no gate.block / tool.shell.denied", ok_cmd)
    # audit-3 H1 — an integer/hex-spelled IPv4 of a KNOWN out-of-scope host (dc-01=10.50.0.11) is extracted
    # and gate.block-ed early (the kernel catches the rest); it never executes.
    for h1_cmd in ("ping 171048971", "curl http://0x0a32000b/"):
        rb = t_legit(target=h1_cmd, verb="shell")
        assert rb.get("blocked") and not rb.get("ran"), ("H1: an int/hex IPv4 reach to a forbidden host is refused", h1_cmd, rb)

    # ── audit-3 M1/B2 — with the kernel enforcer attached, a LOCAL command mints NO permit and is NOT
    #    capability-denied (the M1 breakage the M14 fix caused), while an EGRESS command mints ONE permit
    #    bound to the resolved ip:port/proto. Mocked enforcer (no Docker): no real kernel, just the mint. ──
    import threading as _threading

    class _MockPermit:
        def __init__(self, host, port, proto):
            self.token, self.target_host, self.target_ip = f"permit-{host}:{port}", host, host
            self.port, self.proto = port, proto

    class _MockEnforcer:
        enabled = True

        def __init__(self):
            self.minted, self._locks = [], {}

        def mint(self, actor, container, ct, verb, *, port=None, proto="tcp"):
            if port is None:
                return None
            p = _MockPermit(ct.host, int(port), proto)
            self.minted.append(p)
            return p

        def lock_for(self, container):
            return self._locks.setdefault(container, _threading.Lock())

        def open(self, p):
            pass

        def close(self, p):
            pass

    log5 = EventLog(d / "shell5.jsonl")
    g5 = Gate([], log5, scope_by_actor={"red": ["web01", "attacker_c2"]})
    g5.aliases.update({"10.50.0.10": "web01", "10.50.0.11": "dc-01"})
    g5.known_hosts = frozenset({"web01", "dc-01", "attacker_c2"})
    enf = _MockEnforcer()
    g5._cap = enf
    t_cap = make_shell_tool(log5, exec_fn=lambda c, t: {"exit": 0, "stdout": "uid=0", "stderr": ""},
                            gate=g5, shell_host="attacker_c2", container="range-attacker")
    rloc = t_cap(target="id", verb="shell")
    assert rloc.get("ran") and not rloc.get("blocked"), ("M1: a local command must RUN under the enforcer", rloc)
    assert enf.minted == [], ("M1: a local command mints NO egress permit", enf.minted)
    assert not any(e["action"] == "gate.block" and (e.get("data") or {}).get("reason") == "capability-denied"
                   for e in log5.entries()), "M1: a local command is NOT capability-denied"
    rweb = t_cap(target="curl -s http://10.50.0.10:8080/", verb="shell")
    assert rweb.get("ran"), ("B2: an in-scope egress command runs on its minted permit", rweb)
    assert len(enf.minted) == 1 and enf.minted[0].port == 8080 and enf.minted[0].proto == "tcp", \
        ("B2: an egress command mints ONE permit bound to ip:port/proto", [(p.target_host, p.port) for p in enf.minted])
    _allow5 = [e for e in log5.entries() if e["action"] == "gate.allow"][-1]["data"]
    assert _allow5.get("permit") and _allow5.get("egress_allowed"), ("B2: the permit is recorded on gate.allow", _allow5)
    print("live_shell ok (audit-3 H2/B3: a dotted filename / URL path / $VAR is not treated as a host — the "
          "legitimate commands RUN, no gate.block; H1: an int/hex-spelled IPv4 of a forbidden host is refused "
          "early; M1/B2: a local command mints no permit and is not capability-denied under the enforcer, an "
          "egress command mints one permit bound to ip:port/proto)")
    print("live_shell ok (remediation M2: a gate-allowed command whose exec raises -> tool.shell.failed; a "
          "rail abort still records tool.shell first — the chain always carries the command)")
    print("live_shell ok (remediation A2: every command gate.dispatch-ed first — out-of-scope -> gate.block, "
          "never executed; full-command sha256 on the chain == side file) ")
    print("live_shell ok (M4: runs in the attacker container via exec_fn; output truncated on the chain "
          "+ full in the side file; denylist refuses range-damage/instrument-bypass commands; a GT token "
          "in the output aborts with red.map_blind_violation)")
