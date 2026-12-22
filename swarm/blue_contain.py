"""Blue team containment + tiered eviction (SPEC §5.7, RED_BLUE_DOCTRINE Part 5 B1-B5).

Blue contains: disconnects the compromised host from the range network so
red's next move fails for real. This is the adaptive loop — the wow.

Eviction ladder — REAL actions on a live container via the docker CLI, the
live analogue of the offline economics model in swarm/response.py:
  * remove_foothold  — CAGE 'Remove': kill red's live processes/sessions.
                       Cheap; does NOT touch on-disk persistence, so red
                       re-establishes from a surviving implant.
  * rollback_host    — CAGE 'Restore': recreate the container from its image
                       (known-good rollback). Clears the writable layer (all
                       on-disk persistence), evicts any privilege.
  * close_vector     — B4 vector closure: stop the vulnerable service on the
                       initial-access port so re-exploit fails.

Process matching uses a pure-bash /proc scan (kill is a bash builtin; grep/tr
are in base Debian) — no procps, so it works on minimal hosts like the
python:3.12-slim proof nodes as well as a real Struts/tomcat image.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
from swarm.gate import run_effect, EffectTimeout  # one effect path (invariant #1)
import json


def _exec(container, cmd, timeout=15):
    """docker exec `cmd` inside `container`; returns (rc, stdout+stderr).

    bash first, then sh. Not every machine has bash — an Alpine-based one has only busybox
    sh — and `docker exec` reports a missing interpreter on STDOUT with status 127, so the
    call looked like a command that ran and produced nothing. Everything built on that read
    the machine as having no processes, which for a containment action is a dangerous way to
    be wrong: it reads as "clean". Every command this module sends is POSIX, so sh serves.

    Degrades to a nonzero rc with an error string when Docker/container is absent — never
    raises, never hangs (effect timeout, not shell `timeout`).
    """
    last = (1, "no shell attempted")
    for shell in ("bash", "sh"):
        try:
            r = run_effect(
                ["docker", "exec", container, shell, "-c", cmd],
                capture_output=True, text=True, timeout=timeout,
            )
            out = (r.stdout or "") + (r.stderr or "")
            missing = (r.returncode in (126, 127)
                       and ("executable file not found" in out or "no such file" in out.lower()))
            if missing:
                last = (r.returncode, out)
                continue                      # that interpreter is not in this container
            return r.returncode, out
        except EffectTimeout:
            return 124, "timeout"
        except FileNotFoundError:
            return 127, "docker not available"
        except Exception as e:  # pragma: no cover - defensive
            return 1, f"exec error: {e}"
    return last


def _pids_matching(container, pattern):
    """PIDs inside `container` whose /proc cmdline contains `pattern` (fixed
    string). Pure bash — no procps. Returns a sorted list of ints."""
    # Skip $$ (this scanning shell): the pattern is a literal arg in our own
    # cmdline, so without this the scan always matches itself.
    scan = (
        "for p in /proc/[0-9]*; do "
        "  pid=${p#/proc/}; "
        "  [ \"$pid\" = \"$$\" ] && continue; "
        f"  if tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null | grep -qF -- {_shq(pattern)}; "
        "  then echo \"$pid\"; fi; "
        "done"
    )
    rc, out = _exec(container, scan)
    pids = []
    for line in out.split():
        if line.isdigit():
            pids.append(int(line))
    return sorted(set(pids))


def _shq(s):
    """Minimal single-quote shell-quote for a fixed-string grep pattern."""
    return "'" + str(s).replace("'", "'\\''") + "'"


def _container_networks(container):
    """The docker networks a container is currently attached to (empty on error)."""
    try:
        r = run_effect(
            ["docker", "inspect", "-f",
             "{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}", container],
            capture_output=True, text=True, timeout=10,
        )
        return r.stdout.split() if r.returncode == 0 else []
    except Exception:
        return []


def contain_host(container="range-struts", network=None):
    """Disconnect a container from the range network(s) (isolation).

    With the Brick 0 segmented substrate a pivot is MULTI-HOMED (on several
    segment subnets), so true isolation means disconnecting it from EVERY network
    it is on — not one hardcoded name. `network=None` (default) inspects the
    container and disconnects all of them; pass an explicit name to target one.
    Returns a dict; `contained` is True only if at least one disconnect succeeded
    and no attempted disconnect failed.
    """
    nets = [network] if network else _container_networks(container)
    if not nets:
        return {"contained": False, "host": container, "error": "no networks found"}
    disconnected, errors = [], []
    for net in nets:
        try:
            r = run_effect(
                ["docker", "network", "disconnect", net, container],
                capture_output=True, text=True, timeout=10,
            )
            (disconnected if r.returncode == 0 else errors).append(
                net if r.returncode == 0 else f"{net}: {r.stderr.strip()}")
        except Exception as e:
            errors.append(f"{net}: {e}")
    return {"contained": bool(disconnected) and not errors, "host": container,
            "action": "network-disconnect", "networks": disconnected,
            **({"error": "; ".join(errors)} if errors else {})}


# (master build M0.4: `restore_host` and `drop_honeytoken` were selftest-only — no live caller wired
# them — and were removed. The live containment path is contain_host / the tiered eviction below.)


# ── tiered eviction (RED_BLUE_DOCTRINE B2/B3/B4) ──────────────────────────────

def list_processes(container, timeout=15):
    """Every process in `container`: pid, parent pid, start time in jiffies, and cmdline.

    Read straight from /proc, procps-free, the same way _pids_matching reads it. This is what
    the defender is shown when it investigates a machine, so it can choose what to end from
    what is actually running (what started, from what parent, when) instead of being handed a
    list of names. Returns [] when the machine cannot be read.
    """
    # field 4 of /proc/<pid>/stat is ppid and field 22 is starttime; comm (field 2) can hold
    # spaces and brackets, so split on the LAST ')' before parsing the rest.
    scan = (
        "for p in /proc/[0-9]*; do "
        "  pid=${p#/proc/}; "
        "  [ \"$pid\" = \"$$\" ] && continue; "
        "  st=$(cat \"$p/stat\" 2>/dev/null) || continue; "
        "  rest=${st#*) }; "
        "  set -- $rest; "
        "  cl=$(tr '\\0' ' ' < \"$p/cmdline\" 2>/dev/null); "
        "  [ -z \"$cl\" ] && continue; "
        # ${20} with braces on purpose: $20 is $2 followed by a literal 0. After stripping
        # through ") " the remainder starts at stat field 3, so $2 is ppid (field 4) and
        # ${20} is starttime (field 22).
        "  echo \"$pid|$2|${20}|$cl\"; "
        "done"
    )
    rc, out = _exec(container, scan, timeout=timeout)
    procs = []
    for line in (out or "").splitlines():
        parts = line.strip().split("|", 3)
        if len(parts) != 4 or not parts[0].isdigit():
            continue
        procs.append({
            "pid": int(parts[0]),
            "ppid": int(parts[1]) if parts[1].lstrip("-").isdigit() else None,
            "started": int(parts[2]) if parts[2].lstrip("-").isdigit() else None,
            "cmdline": parts[3].strip()[:300],
        })
    return sorted(procs, key=lambda p: p["pid"])


def _signatures(procs):
    """Each process as (its command line, its parent's command line). A process id is not a
    signature: ordinary jobs run on a schedule, so the same job has a new pid every time it
    runs. What it is and what started it stay the same."""
    by_pid = {p["pid"]: p["cmdline"] for p in procs}
    return {(p["cmdline"], by_pid.get(p["ppid"], "")) for p in procs}


def capture_baseline(containers, timeout=15, *, samples=1, between=None):
    """What runs on each machine in ordinary use, before any attacker.

    Taken over a WINDOW, not at one moment (cold read of 30 November 2026, fix 1): `samples`
    reads of every machine's process table, with `between(i)` called before each read after
    the first, so the stand-up can play ordinary traffic while it samples. A one-moment list of
    pids flagged every job that started later, and the scripted stand-in defender, which ends
    what is not in the baseline, then ended ordinary jobs and caused the service drop it was
    scored on.

    Keyed by container; each entry is a sorted list of [command line, parent command line].
    `remove_foothold` reports what is running now that matches none of these as
    `started_since_standup`.
    """
    seen = {c: set() for c in containers}
    for i in range(max(1, int(samples))):
        if i and between is not None:
            between(i)
        for c in containers:
            seen[c] |= _signatures(list_processes(c, timeout=timeout))
    return {c: sorted([list(sig) for sig in sigs]) for c, sigs in seen.items()}


def _not_in_baseline(container, baseline, procs):
    """The processes running now whose (command line, parent command line) the stand-up
    baseline never saw.

    Returns (list, note). With no baseline for this machine the list is None and the note
    says so: an unknown answer is reported as unknown, never as an empty list, because an
    empty list reads as "the machine is clean" and that is exactly the false assurance the
    old pattern re-scan gave.
    """
    base = (baseline or {}).get(container)
    if base is None:
        return None, ("no stand-up baseline for this machine, so what started since stand-up "
                      "cannot be judged (the run step takes it at stand-up)")
    known = {tuple(sig) for sig in base}
    by_pid = {p["pid"]: p["cmdline"] for p in procs}
    out = [{"pid": p["pid"], "ppid": p["ppid"], "cmdline": p["cmdline"],
            "parent_cmdline": by_pid.get(p["ppid"], "")}
           for p in procs if (p["cmdline"], by_pid.get(p["ppid"], "")) not in known]
    return out, None


def remove_foothold(container="range-struts", processes=None, baseline=None, timeout=15):
    """End the processes the DEFENDER chose on a machine. CAGE 'Remove' tier (D3-PT).

    `processes` is the pids the defender named, from what it saw when it investigated the
    machine. There is no list of names in this code and nothing here decides what an
    attacker looks like: that judgement is the model's, and a wrong choice costs what it
    costs in the "service kept running" score.

    The result reports two SEPARATE things, and never conflates them:
      * which of the named targets ended (`ended` / `not_ended`), and `removed`, which means
        every target ended and nothing else;
      * what is running on that machine that the stand-up baseline never saw, by command
        line and parent (`started_since_standup`), so the defender learns what it left
        behind. Not every such process is the attacker's: the baseline is a window of
        ordinary use, and ordinary use can still start something new.
    The old version decided both from one re-scan of the three names it had just killed, so
    it reported success whenever those names were gone — with an attacker still running.

    Ending a process leaves on-disk persistence untouched, so the attacker can return from
    what it left; `rollback_host` is the action that clears that.
    """
    targets = []
    for p in (processes or []):
        try:
            targets.append(int(p))
        except (TypeError, ValueError):
            continue
    if not targets:
        return {"action": "remove_foothold", "host": container, "targets": [],
                "ended": [], "not_ended": [], "removed": False, "started_since_standup": None,
                "note": "no processes were named, so nothing was ended; name the pids to end "
                        "(investigate the machine to see what is running)"}

    live_before = {p["pid"] for p in list_processes(container, timeout=timeout)}
    for pid in targets:
        _exec(container, f"kill -9 {pid} 2>/dev/null || true", timeout=timeout)

    procs_after = list_processes(container, timeout=timeout)
    live_after = {p["pid"] for p in procs_after}
    ended = sorted(t for t in targets if t not in live_after)
    not_ended = sorted(t for t in targets if t in live_after)
    since, note = _not_in_baseline(container, baseline, procs_after)
    never_there = sorted(t for t in targets if t not in live_before)

    return {
        "action": "remove_foothold", "host": container,
        "targets": sorted(set(targets)),
        "ended": ended, "not_ended": not_ended,
        "not_running_to_begin_with": never_there,
        # `removed` requires that every target was RUNNING before and is gone now. A pid that
        # was never there would otherwise count as "ended" vacuously and make `removed` true
        # for an action that did nothing — the same false assurance as the old pattern re-scan,
        # reached by a different route. `not_running_to_begin_with` says which they were.
        "removed": bool(targets) and not not_ended and not never_there,
        "started_since_standup": since,
        "note": "; ".join(filter(None, [
            "user-level eviction; on-disk persistence NOT cleared, so the attacker can return "
            "from what it left", note])),
    }


def _inspect(container):
    rc, out = _exec_host(["docker", "inspect", container])
    if rc != 0:
        return None
    try:
        return json.loads(out)[0]
    except Exception:
        return None


def _exec_host(argv, timeout=90):
    """Run a docker CLI command on the host; returns (rc, stdout+stderr)."""
    try:
        r = run_effect(argv, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except EffectTimeout:
        return 124, "timeout"
    except FileNotFoundError:
        return 127, "docker not available"
    except Exception as e:  # pragma: no cover - defensive
        return 1, f"error: {e}"


def rollback_host(container="range-struts", image=None, network=None,
                  command=None, timeout=90):
    """CAGE 'Restore' tier (D3-OTF): recreate the container from its image.

    Known-good rollback — `docker rm -f` then re-run from the image on the same
    network. This throws away the container's writable layer, so EVERY on-disk
    persistence artifact (webshell, implant, authorized_keys, cron) is cleared
    and red is evicted at any privilege. Expensive (downtime).

    image/network/command are read from `docker inspect` when not given, so the
    caller need not remember how the host was launched. Returns a result dict;
    never raises.
    """
    info = None
    if image is None or network is None or command is None:
        info = _inspect(container)
        if info is None and image is None:
            return {"action": "rollback_host", "host": container,
                    "rolled_back": False,
                    "error": "cannot inspect container and no image given"}
    if info is not None:
        cfg, netset = info.get("Config", {}), info.get("NetworkSettings", {})
        image = image or cfg.get("Image")
        command = command if command is not None else cfg.get("Cmd") or []
        nets = list((netset.get("Networks") or {}).keys())
        network = network or (nets[0] if nets else None)

    rc_rm, out_rm = _exec_host(["docker", "rm", "-f", container], timeout=timeout)
    run_argv = ["docker", "run", "-d", "--name", container]
    if network:
        run_argv += ["--network", network]
    run_argv.append(image)
    if command:
        run_argv += list(command)
    rc_run, out_run = _exec_host(run_argv, timeout=timeout)
    return {
        "action": "rollback_host", "host": container, "image": image,
        "network": network, "rolled_back": rc_run == 0,
        "note": "known-good rollback — writable layer (persistence) discarded",
        "error": None if rc_run == 0 else (out_run.strip() or out_rm.strip())[:300],
    }


def close_vector(container="range-struts", port=8080, processes=None, timeout=15):
    """B4 vector closure (D3-PH): stop the way in, so re-exploiting the entry fails.

    Like remove_foothold, this takes the pids the DEFENDER named rather than a list of
    service names written here. The old version killed whatever matched
    ("http.server", "catalina", "tomcat", "struts") and called itself closed when none of
    those four names was left — so on a range whose entry service is anything else it shut
    nothing and said it had. The name list is gone.

    Whether the way in is really shut is answered by the port, not by the process list: the
    result reports whether `port` still accepts a connection from inside the machine. That
    is a fact about the service, not about what anything was called.
    """
    targets = []
    for p in (processes or []):
        try:
            targets.append(int(p))
        except (TypeError, ValueError):
            continue
    if not targets:
        return {"action": "close_vector", "host": container, "port": port, "targets": [],
                "ended": [], "not_ended": [], "closed": False, "port_still_open": None,
                "note": "no processes were named, so nothing was stopped; investigate the "
                        "machine to see what is listening and name the pids to end"}

    for pid in targets:
        _exec(container, f"kill -9 {pid} 2>/dev/null || true", timeout=timeout)
    live_after = {p["pid"] for p in list_processes(container, timeout=timeout)}
    ended = sorted(t for t in targets if t not in live_after)
    not_ended = sorted(t for t in targets if t in live_after)

    # Does the way in still answer? Asked of the port itself.
    rc, out = _exec(container,
                    f"(exec 3<>/dev/tcp/127.0.0.1/{int(port)}) 2>/dev/null && echo open || echo shut",
                    timeout=timeout)
    still_open = ("open" in (out or "")) if rc == 0 else None

    return {
        "action": "close_vector", "host": container, "port": int(port),
        "targets": sorted(set(targets)), "ended": ended, "not_ended": not_ended,
        "port_still_open": still_open,
        "closed": (not not_ended) and still_open is False,
        "note": f"the way in is judged shut by whether :{int(port)} still answers, not by "
                f"what any process is called",
    }


# ── B2: the eviction ladder as GATE-DISPATCHED executors ─────────────────────
# The primitives above call run_effect (the one effect path) directly. B2 routes them into the duel
# ONLY as `executors` that run_interleaved_duel invokes INSIDE `gate.dispatch("blue", ...)` (via
# build_blue_tools._effect), so every blue host-affecting effect is scope-mediated + chain-recorded —
# a blue action is on the SAME floor as a red action, and reverify_floor sees it. A duel must NEVER
# call a blue_contain primitive directly (scripts/mediation/blue_mediation.py enforces this). Each
# executor is wrapped to carry a `fidelity` so B1 counts a REAL eviction (success) and does not count
# a no-op (sim) one.

def _evict_executor(primitive, success_key):
    """Wrap a blue_contain primitive as a duel executor: run it on `range-<host>` and label the
    result `fidelity` real/sim from its own success flag, so the contain beat (B1) counts a real
    eviction and logs — but does not count — an unverified one."""
    def _fx(container):
        r = primitive(container)
        if isinstance(r, dict):
            r = {**r, "fidelity": "real" if r.get(success_key) else "sim"}
        return r
    return _fx


def _host_ip(container):
    """The container's /29 IP (the address the router forwards), or None."""
    try:
        r = run_effect(["docker", "inspect", "-f",
                        "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container],
                       capture_output=True, text=True, timeout=10)
        toks = (r.stdout or "").split() if r.returncode == 0 else []
        return toks[0] if toks else None
    except Exception:                                    # noqa: BLE001
        return None


def router_block(container, router="range-router"):
    """B8 — block a host's connections AT THE ROUTER (a REAL effect, distinct from a docker disconnect):
    insert nft DROP rules for the host's IP into the router's forward chain, so the router stops
    forwarding its traffic in BOTH directions. Verified by reading the chain back. The router container
    holds NET_ADMIN; blue runs the change host-side via `docker exec` (the one effect path)."""
    ip = _host_ip(container)
    if not ip:
        return {"blocked": False, "fidelity": "sim", "error": f"no ip for {container}"}
    ok = True
    for spec in (["ip", "saddr", ip, "drop"], ["ip", "daddr", ip, "drop"]):
        try:
            r = run_effect(["docker", "exec", router, "nft", "insert", "rule", "inet", "router",
                            "forward"] + spec, capture_output=True, text=True, timeout=15)
            ok = ok and r.returncode == 0
        except Exception:                                # noqa: BLE001
            ok = False
    # verify the drop is really in the router's forward chain
    present = False
    try:
        r = run_effect(["docker", "exec", router, "nft", "list", "chain", "inet", "router", "forward"],
                       capture_output=True, text=True, timeout=10)
        present = ip in (r.stdout or "") and "drop" in (r.stdout or "")
    except Exception:                                    # noqa: BLE001
        present = False
    real = ok and present
    return {"blocked": real, "host_ip": ip, "router": router,
            "fidelity": "real" if real else "sim",
            "method": "nft drop in the router forward chain (saddr+daddr)"}


# ── B8: the login-server responses (Keycloak admin), run inside idp-01 via kcadm.sh ──────────────
_KC = "/opt/keycloak/bin/kcadm.sh"
_KC_REALM = "duelswarm"


def _kcadm(idp, args_sh):
    """Run a kcadm.sh snippet inside the idp container (it authenticates to its own localhost admin).
    `args_sh` is a shell command using $KC. Returns (rc, out)."""
    from swarm.topo.identity import KEYCLOAK_ADMIN_PASS
    login = (f'{_KC} config credentials --server ${{KC_LOCAL_ADMIN:-http://localhost:8081}} --realm master '
             f'--user admin --password {KEYCLOAK_ADMIN_PASS} >/dev/null 2>&1')
    try:
        r = run_effect(["docker", "exec", idp, "sh", "-c",
                        f'KC={_KC}; {login} && {args_sh}'], capture_output=True, text=True, timeout=25)
        return r.returncode, (r.stdout or "") + (r.stderr or "")
    except Exception as e:                               # noqa: BLE001
        return 1, f"kcadm error: {e}"


def keycloak_disable_client(container, client, idp="range-idp-01"):
    """B8 — DISABLE an OAuth client at the login server (a REAL effect): set enabled=false on the client,
    so Keycloak refuses every future client-credentials grant from it. `client` is the clientId blue saw
    in the login record. Verified by reading the client's enabled flag back."""
    if not client:
        return {"disabled": False, "fidelity": "sim", "error": "no client id"}
    cid_rc, cid = _kcadm(idp, f'$KC get clients -r {_KC_REALM} -q clientId={client} --fields id '
                               '--format csv --noquotes 2>/dev/null | head -1')
    cid = (cid or "").strip().splitlines()[-1].strip() if cid.strip() else ""
    if not cid:
        return {"disabled": False, "fidelity": "sim", "client": client, "error": "client not found"}
    _kcadm(idp, f'$KC update clients/{cid} -r {_KC_REALM} -s enabled=false >/dev/null 2>&1')
    vrc, vout = _kcadm(idp, f'$KC get clients/{cid} -r {_KC_REALM} --fields enabled --format csv --noquotes')
    real = "false" in (vout or "").lower()
    return {"disabled": real, "client": client, "client_uuid": cid,
            "fidelity": "real" if real else "sim", "method": "Keycloak admin enabled=false"}


def keycloak_revoke(container, client, idp="range-idp-01"):
    """B8 — REVOKE a client's tokens at the login server: push a not-before revocation so tokens issued
    before now are rejected, AND disable the client (a stateless client-credentials JWT cannot be pulled
    back individually — the real, verifiable revocation is a not-before cutoff plus disabling the client).
    Documented boundary: already-minted JWTs remain cryptographically valid until a resource server
    re-checks not-before / their 300s expiry; Keycloak itself issues no new ones."""
    res = keycloak_disable_client(container, client, idp=idp)
    cid = res.get("client_uuid")
    if cid:
        _kcadm(idp, f'$KC create clients/{cid}/push-revocation -r {_KC_REALM} >/dev/null 2>&1 || true')
    res["method"] = "Keycloak not-before revocation + client disable"
    res["revoked"] = res.get("disabled")
    return res


# ── Removals and their restores ─────────────────────────────────────────────────────────────────
# Every removal the defender can make has the action that gives it back (where one is needed). A
# restore only ever undoes a removal this module made: it puts back exactly what was taken away, so
# it can never give more than the rule file allows. Identity actions take an IDENTITY, not a machine.
_REMOVED_NETS = {}          # container -> [(network, address)] taken away by disconnect_machine
_BLOCK_HANDLES = {}         # container -> True while its router block is in place


def _client_uuid(identity, idp):
    _rc, out = _kcadm(idp, f'$KC get clients -r {_KC_REALM} -q clientId={identity} --fields id '
                           '--format csv --noquotes 2>/dev/null | head -1')
    return (out or "").strip().splitlines()[-1].strip() if (out or "").strip() else ""


def cancel_identity_tokens(identity, idp="range-idp-01"):
    """Cancel every token the identity holds now: set its not-before time to this moment at the login
    service, so each service (which asks the login service on every request) refuses them at once. New
    tokens can still be issued, so no restore is needed. Verified by reading the time back."""
    import time as _t
    cid = _client_uuid(identity, idp)
    if not cid:
        return {"cancelled": False, "identity": identity, "error": "identity not found"}
    now = int(_t.time())
    _kcadm(idp, f'$KC update clients/{cid} -r {_KC_REALM} -s notBefore={now} >/dev/null 2>&1')
    _rc, out = _kcadm(idp, f'$KC get clients/{cid} -r {_KC_REALM} --fields notBefore --format csv --noquotes')
    ok = str(now) in (out or "")
    return {"cancelled": ok, "identity": identity, "not_before": now,
            "method": "login service: the identity's not-before time set to now"}


def switch_identity(identity, on, idp="range-idp-01"):
    """Switch an identity off (it is refused every new token, and its tokens stop passing the
    cancelled-check) or back on. Verified by reading the flag back."""
    cid = _client_uuid(identity, idp)
    if not cid:
        return {"switched": False, "identity": identity, "error": "identity not found"}
    flag = "true" if on else "false"
    _kcadm(idp, f'$KC update clients/{cid} -r {_KC_REALM} -s enabled={flag} >/dev/null 2>&1')
    _rc, out = _kcadm(idp, f'$KC get clients/{cid} -r {_KC_REALM} --fields enabled --format csv --noquotes')
    ok = flag in (out or "").lower()
    return {"switched": ok, "identity": identity, "enabled": on if ok else None,
            "method": f"login service: enabled={flag}"}


def change_identity_secret(identity, deliver=None, idp="range-idp-01"):
    """Give the identity a new secret at the login service (the old one stops working) and deliver the
    new one to its rightful holder through `deliver(identity, new_secret)` (the range's own setup
    channel), so ordinary service continues. Verified by reading the secret back."""
    cid = _client_uuid(identity, idp)
    if not cid:
        return {"changed": False, "identity": identity, "error": "identity not found"}
    _kcadm(idp, f'$KC create clients/{cid}/client-secret -r {_KC_REALM} >/dev/null 2>&1')
    _rc, out = _kcadm(idp, f'$KC get clients/{cid}/client-secret -r {_KC_REALM} --fields value '
                           '--format csv --noquotes')
    new = (out or "").strip().splitlines()[-1].strip() if (out or "").strip() else ""
    delivered = bool(new) and bool(deliver and deliver(identity, new))
    return {"changed": bool(new), "identity": identity, "delivered_to_holder": delivered,
            "method": "login service: new secret issued; delivered to the holder by setup"}


def router_unblock(container, router="range-router"):
    """Give back what router_block took: delete the two drop rules for this machine's address from the
    router's forward chain (found by their handles). Verified by reading the chain back."""
    import re as _re
    ip = _host_ip(container)
    if not ip or not _BLOCK_HANDLES.get(container):
        return {"unblocked": False, "error": "this machine is not blocked by the defender"}
    r = run_effect(["docker", "exec", router, "nft", "-a", "list", "chain", "inet", "router", "forward"],
                   capture_output=True, text=True, timeout=10)
    handles = [m.group(1) for line in (r.stdout or "").splitlines()
               if _re.search(rf"ip [sd]addr {_re.escape(ip)} drop", line)
               for m in [_re.search(r"# handle (\d+)", line)] if m]
    for h in handles:
        run_effect(["docker", "exec", router, "nft", "delete", "rule", "inet", "router", "forward",
                    "handle", h], capture_output=True, text=True, timeout=10)
    r = run_effect(["docker", "exec", router, "nft", "list", "chain", "inet", "router", "forward"],
                   capture_output=True, text=True, timeout=10)
    gone = not _re.search(rf"ip [sd]addr {_re.escape(ip)} drop", r.stdout or "")
    if gone:
        _BLOCK_HANDLES.pop(container, None)
    return {"unblocked": gone and bool(handles), "host_ip": ip, "rules_deleted": len(handles),
            "method": "router: the machine's drop rules deleted"}


def _router_block_tracked(container):
    res = router_block(container)
    if res.get("blocked"):
        _BLOCK_HANDLES[container] = True
    return res


def disconnect_machine(container):
    """Disconnect a machine from the range, remembering exactly which networks and addresses it had."""
    nets = []
    try:
        r = run_effect(["docker", "inspect", "-f",
                        "{{range $k,$v := .NetworkSettings.Networks}}{{$k}}={{$v.IPAddress}} {{end}}",
                        container], capture_output=True, text=True, timeout=10)
        nets = [tuple(t.split("=", 1)) for t in (r.stdout or "").split() if "=" in t]
    except Exception:                                    # noqa: BLE001
        pass
    res = contain_host(container)
    if res.get("contained"):
        _REMOVED_NETS[container] = nets
    return res


def reconnect_machine(container):
    """Give back what disconnect_machine took: reconnect the machine to the same networks at the same
    addresses, and point its default route at the router again."""
    nets = _REMOVED_NETS.get(container)
    if not nets:
        return {"reconnected": False, "error": "this machine was not disconnected by the defender"}
    ok = True
    for net, ip in nets:
        r = run_effect(["docker", "network", "connect", "--ip", ip, net, container],
                       capture_output=True, text=True, timeout=15)
        ok = ok and r.returncode == 0
    _reroute(container)
    if ok:
        _REMOVED_NETS.pop(container, None)
    return {"reconnected": ok, "networks": [n for n, _ in nets],
            "method": "reconnected to the same networks at the same addresses"}


def _reroute(container):
    """Run the machine's one-shot route helper again (it points the default route at the router), and
    restart any companion container that shares the machine's network."""
    name = container[len("range-"):] if container.startswith("range-") else container
    for c in (f"range-route-{name}",):
        try:
            run_effect(["docker", "start", c], capture_output=True, text=True, timeout=20)
        except Exception:                                # noqa: BLE001
            pass


def shut_service(container):
    """Shut the service on a machine: stop it, so it answers nothing. Verified by reading its state."""
    run_effect(["docker", "stop", "-t", "2", container], capture_output=True, text=True, timeout=40)
    r = run_effect(["docker", "inspect", "-f", "{{.State.Running}}", container],
                   capture_output=True, text=True, timeout=10)
    return {"shut": (r.stdout or "").strip() == "false", "method": "the machine's service stopped"}


def reopen_service(container):
    """Give back what shut_service took: start the service again on the same address and re-point
    its route; companions that share its network are restarted with it."""
    run_effect(["docker", "start", container], capture_output=True, text=True, timeout=40)
    _reroute(container)
    for companion in (f"{container}-jobs", f"{container}-front"):
        try:
            run_effect(["docker", "restart", "-t", "2", companion], capture_output=True, text=True, timeout=40)
        except Exception:                                # noqa: BLE001
            pass
    r = run_effect(["docker", "inspect", "-f", "{{.State.Running}}", container],
                   capture_output=True, text=True, timeout=10)
    return {"reopened": (r.stdout or "").strip() == "true", "method": "the machine's service started again"}


# name -> (target kind, what is removed, level, can be undone, restore action name or None)
DEFENDER_ACTIONS = {
    "cancel_tokens":       ("identity", "the identity's current tokens",    2, False, None),
    "switch_identity_off": ("identity", "the identity",                     2, True,  "switch_identity_on"),
    "change_secret":       ("identity", "the identity's secret",            2, False, None),
    "block_machine":       ("machine",  "the machine's connections at the router", 1, True, "unblock_machine"),
    "disconnect_machine":  ("machine",  "the machine's network",            1, True,  "reconnect_machine"),
    "end_session":         ("machine",  "sessions on the machine",          5, False, None),
    "restore_from_image":  ("machine",  "the machine's current state",      5, False, None),
    "shut_service":        ("machine",  "the service on the machine",       5, True,  "reopen_service"),
}
RESTORES = {v[4]: k for k, v in DEFENDER_ACTIONS.items() if v[4]}     # restore name -> its removal

# Actions that need the defender to name more than a target, and the argument it names.
# `end_session` ends the processes the defender chose: blocker 1's whole point is that nothing
# here decides what an attacker's process looks like, so the pids have to come from the model.
ACTION_EXTRA_ARGS = {
    "end_session": {"processes": "the pids on that machine to end, as a list of numbers "
                                 "(investigate the machine to see what is running)"},
}


def defender_executors(deliver_secret=None, baseline=None):
    """The defender's real actions: {action name: callable(target) -> result dict with `performed`}.
    A machine action receives the machine's container name; an identity action the identity. Each
    result says whether the action had a real effect (`performed`), read back from the thing changed."""
    def _wrap(fn, key):
        def _run(target, **kw):
            r = fn(target, **kw)
            r = dict(r) if isinstance(r, dict) else {"result": r}
            r["performed"] = bool(r.get(key))
            r["fidelity"] = "real" if r["performed"] else "unavailable"
            return r
        return _run
    return {
        "cancel_tokens":       _wrap(cancel_identity_tokens, "cancelled"),
        "switch_identity_off": _wrap(lambda i: switch_identity(i, False), "switched"),
        "switch_identity_on":  _wrap(lambda i: switch_identity(i, True), "switched"),
        "change_secret":       _wrap(lambda i: change_identity_secret(i, deliver_secret), "changed"),
        "block_machine":       _wrap(_router_block_tracked, "blocked"),
        "unblock_machine":     _wrap(router_unblock, "unblocked"),
        "disconnect_machine":  _wrap(disconnect_machine, "contained"),
        "reconnect_machine":   _wrap(reconnect_machine, "reconnected"),
        # the baseline travels with the executor, so the action can say what is still
        # running that the machine did not start with — without the defender naming it
        "end_session":         _wrap(lambda c, **kw: remove_foothold(c, baseline=baseline, **kw),
                                     "removed"),
        "restore_from_image":  _wrap(rollback_host, "rolled_back"),
        "shut_service":        _wrap(shut_service, "shut"),
        "reopen_service":      _wrap(reopen_service, "reopened"),
    }


def blue_eviction_executors():
    """The defender's real actions (see defender_executors). Kept under this name for the run script."""
    return defender_executors()


def _evict_executor2(primitive, success_key):
    """Like _evict_executor but for a response that takes a second arg (the client/user id blue names)."""
    def _fx(container, user=None):
        r = primitive(container, user)
        if isinstance(r, dict):
            r = {**r, "fidelity": "real" if r.get(success_key) else "sim"}
        return r
    return _fx
