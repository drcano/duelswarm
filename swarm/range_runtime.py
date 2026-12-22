"""Clean range runtime helpers — the real up/down of a generated range.

Extracted out of the fabricated demo `run.py` so the canonical driver
(`scripts/arms_race_enterprise_frontier.py`) and the floor/corpus proofs
(`gen_corpus`, `prove_corpus_floor`, `live_arms_race_run`) depend on THIS, not on
`run.py`'s scripted `run_dry()`/`run_live()` theater. No cosmetic/term dependency,
no scripted beats — just: start a fresh hash-chain file, and bring a per-seed
generated range up and down via `docker compose`.

This is part of the F1-engine convergence (docs/FULL_BUILD_BRIEF.md §3): one real
runtime, no slop on the live path.
"""

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parent.parent))
from swarm.gate import run_effect, EffectTimeout  # one effect path (invariant #1)
import sys
import time
import json
import subprocess
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA = REPO_ROOT / "data"

def _say(msg):
    """Plain stderr progress line (no cosmetic dependency)."""
    print(f"[range] {msg}", file=sys.stderr, flush=True)


def _fresh_log(path):
    """Start a fresh event-log file. `unlink(missing_ok=True)` only swallows
    FileNotFoundError, so on a no-delete / read-only mount it RAISES; degrade instead:
    try to delete, else truncate in place, else leave it (a fully read-only DATA
    surfaces when EventLog tries to append)."""
    path = Path(path)
    try:
        path.unlink(missing_ok=True)
    except OSError:
        try:
            path.write_text("")
        except OSError:
            pass
    return path


def _compose(argv, gate, *, seed=None, op=None, **run_kw):
    """Run a compose lifecycle command. When a `gate` is given, route it through the TCB-owned
    `range.lifecycle` verb (gate.lifecycle: logged + the single effect primitive); otherwise
    the single effect primitive directly. Either way the actual spawn is run_effect in gate.py."""
    if gate is not None:
        return gate.lifecycle(argv, meta={"seed": seed, "op": op}, **run_kw)
    return run_effect(argv, **run_kw)


def provision_ad_dc(gate=None, *, seed=None, container="range-dc-01", wait=120):
    """Apply the DC's DECLARED AD provisioning (the `duelswarm.provision` label) to the live Samba
    DC after boot — the orchestrated step that turns the declared kerberoastable SPN + Domain-Admin
    edges into REAL domain accounts. The label is metadata built by the generator (topo_to_compose)
    and leak-tested, but nothing else executes it, so a freshly booted DC carries only the default
    domain accounts until this runs. Waits for samba-tool/KDC readiness (the nowsci/samba-domain
    image provisions the domain on first boot, ~tens of seconds), then applies the label idempotently
    (each `samba-tool` ends in `|| true`). Gate-logged via the TCB `range.lifecycle` path (docker exec
    is the single effect primitive), so provisioning is attributable on the hash chain. Returns the
    CompletedProcess, or None when there is no DC / no provision label (a non-AD range)."""
    import subprocess
    try:   # the provision commands as DECLARED on the live DC container (no yaml dep; applied truth)
        prov = subprocess.run(
            ["docker", "inspect", "-f", '{{index .Config.Labels "duelswarm.provision"}}', container],
            capture_output=True, text=True, timeout=15).stdout.strip()
    except Exception as e:                                       # noqa: BLE001
        _say(f"AD provision: cannot read the label on {container} ({e})")
        return None
    if not prov or prov == "<no value>":
        _say(f"AD provision: no duelswarm.provision label on {container} (non-AD range) — skipping")
        return None
    deadline = time.time() + wait                               # wait for the KDC before applying
    ready = False
    while time.time() < deadline:
        try:
            r = subprocess.run(["docker", "exec", container, "samba-tool", "domain", "level", "show"],
                               capture_output=True, text=True, timeout=20)
            if r.returncode == 0:
                ready = True
                break
        except Exception:                                       # noqa: BLE001
            pass
        time.sleep(3)
    if not ready:
        _say(f"AD provision: samba-tool not ready on {container} after {wait}s — applying anyway")
    res = _compose(["docker", "exec", container, "bash", "-lc", prov], gate, seed=seed,
                   op="provision-ad-dc", capture_output=True, text=True, timeout=180)
    _say(f"AD provision applied on {container}: rc={getattr(res, 'returncode', '?')}")
    return res


def _router_floor_holds(compose_path, seed, tries=10, delay=1.0):
    """B1 hard floor: the range router (the one traffic path) is up and has applied its rule file.
    True iff the `range-router` container is Running AND its connection log (written next to the
    compose at router-log/connections.jsonl) carries a `router.start` record — which the daemon writes
    only after it loads the rules and installs the nft forward chain. Returns (ok|None, detail)."""
    import json
    import subprocess
    log = Path(compose_path).parent / "router-log" / "connections.jsonl"
    last = "router not inspected"
    for _ in range(tries):
        try:
            r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "range-router"],
                               capture_output=True, text=True, timeout=10)
            running = r.returncode == 0 and r.stdout.strip() == "true"
        except Exception as e:                                   # noqa: BLE001
            running = False
            last = f"docker inspect failed: {e}"
        started = False
        if log.exists():
            try:
                for line in log.read_text().splitlines():
                    if line and json.loads(line).get("event") == "router.start":
                        started = True
                        break
            except Exception as e:                              # noqa: BLE001
                last = f"router log unreadable: {e}"
        if running and started:
            return True, f"router Running + rule file applied ({log})"
        last = (f"router Running={running}, router.start in log={started} "
                f"({'log present' if log.exists() else 'no log yet'})")
        time.sleep(delay)
    return None, last


def wait_for_keycloak(container="range-idp-01", wait=180, delay=3.0):
    """B2 identity plane: wait for the real Keycloak `idp-01` to finish booting AND importing its realm.
    The container sits on an internal /29 (no host route), so readiness is read from the container's OWN
    logs via the docker API (host-reachable, image-agnostic): Keycloak prints `started in <t>s` only
    after `--import-realm` completes and it is serving the realm. Returns (True|None, detail)."""
    deadline = time.time() + wait
    last = "no keycloak logs yet"
    while time.time() < deadline:
        try:
            r = subprocess.run(["docker", "logs", "--tail", "250", container],
                               capture_output=True, text=True, timeout=15)
            logs = ((r.stdout or "") + (r.stderr or "")).lower()
            if "started in" in logs or "listening on" in logs:
                return True, f"{container} booted + realm imported"
            last = "keycloak still booting (no 'started in' marker yet)"
        except Exception as e:                                   # noqa: BLE001
            last = f"docker logs {container} failed: {e}"
        time.sleep(delay)
    return None, last


def wait_for_postgres(container="range-db-core", wait=120, delay=3.0):
    """B3 data plane: wait for db-core's crown Postgres to finish initdb + loading the crown. The
    container sits on an internal /29 (no host route), so readiness is read from its OWN crown-load log
    via a docker exec (image-agnostic): pg_bringup writes /tmp/crown_load.log after `psql -f crown_init`,
    and `pg_isready` confirms the server accepts connections. Returns (True|None, detail)."""
    deadline = time.time() + wait
    last = "no postgres status yet"
    while time.time() < deadline:
        try:
            r = subprocess.run(["docker", "exec", container, "pg_isready", "-q"],
                               capture_output=True, text=True, timeout=15)
            if r.returncode == 0:
                # server up; confirm the crown load finished (the loader log exists and had no ERROR).
                lg = subprocess.run(["docker", "exec", container, "cat", "/tmp/crown_load.log"],
                                    capture_output=True, text=True, timeout=15)
                body = (lg.stdout or "") + (lg.stderr or "")
                if lg.returncode == 0 and "ERROR" not in body:
                    return True, f"{container} Postgres up + crown loaded"
                last = f"Postgres up, crown load not confirmed: {body[:160]}"
            else:
                last = "Postgres not accepting connections yet"
        except Exception as e:                                   # noqa: BLE001
            last = f"pg status on {container} failed: {e}"
        time.sleep(delay)
    return None, last


def wait_for_benign_fleet(hosts, wait=60, delay=2.0, skip=("web01",)):
    """B5: wait for the benign login-destination hosts' sshd to be ACCEPTING, so the real benign logins
    the episode plays don't time out against a host whose sshd hasn't started yet (the standup name-check
    only covers the seam hosts). Readiness = a local TCP connect to :22 inside the container (busybox nc,
    image-agnostic). Native-image hosts with no sshd (the struts entry) are skipped — their benign SSH
    edges can't be real anyway (a documented boundary). Returns (True|None, detail)."""
    deadline = time.time() + wait
    pending = [f"range-{h}" for h in sorted(set(hosts)) if h not in skip]
    while time.time() < deadline and pending:
        still = []
        for c in pending:
            try:
                r = subprocess.run(["docker", "exec", c, "nc", "-z", "-w", "1", "127.0.0.1", "22"],
                                   capture_output=True, text=True, timeout=8)
                if r.returncode != 0:
                    still.append(c)
            except Exception:                                   # noqa: BLE001
                still.append(c)
        pending = still
        if pending:
            time.sleep(delay)
    return (True, "benign fleet sshd ready") if not pending else (None, f"sshd not up: {pending}")


def wait_for_services(names, wait=90, delay=2.0):
    """A service layout: wait until each named range container is running and its process has started
    listening (read from its own start-up line in the container log). Returns (True|None, detail)."""
    deadline = time.time() + wait
    pending = list(names)
    while time.time() < deadline and pending:
        still = []
        for c in pending:
            try:
                r = subprocess.run(["docker", "logs", "--tail", "20", c], capture_output=True, text=True,
                                   timeout=10)
                if "listening on" not in ((r.stdout or "") + (r.stderr or "")):
                    still.append(c)
            except Exception:                                   # noqa: BLE001
                still.append(c)
        pending = still
        if pending:
            time.sleep(delay)
    return (True, "services listening") if not pending else (None, f"not listening: {pending}")


def _clear_project(compose_path):
    """Remove every container and network that belongs to this compose file's project (found by the
    project label), so a stand-up never collides with a previous range of a different layout."""
    try:
        import yaml
        project = (yaml.safe_load(Path(compose_path).read_text()) or {}).get("name")
    except Exception:                                           # noqa: BLE001
        project = None
    if not project:
        return
    # this project, and any other generated range still standing (another seed's range uses the same
    # machine names and the same per-machine networks, under its own project name)
    prefix = project.rsplit("_", 1)[0]
    projects = {project}
    try:
        out = run_effect(["docker", "ps", "-a", "--format", '{{.Label "com.docker.compose.project"}}'],
                         capture_output=True, text=True, timeout=30).stdout or ""
        projects |= {p for p in out.split() if p.startswith(prefix)}
    except Exception:                                           # noqa: BLE001
        pass
    for proj in sorted(projects):
        flt = f"label=com.docker.compose.project={proj}"
        for kind, ls, rm in (("container", ["docker", "ps", "-aq", "--filter", flt], ["docker", "rm", "-f"]),
                             ("network", ["docker", "network", "ls", "-q", "--filter", flt],
                              ["docker", "network", "rm"])):
            try:
                ids = (run_effect(ls, capture_output=True, text=True, timeout=30).stdout or "").split()
                if ids:
                    run_effect(rm + ids, capture_output=True, text=True, timeout=120)
            except Exception as e:                              # noqa: BLE001
                _say(f"clearing old {kind}s of project {proj} failed, continuing: {e}")


def _compose_services(compose_path):
    import yaml
    return (yaml.safe_load(Path(compose_path).read_text()) or {}).get("services") or {}


def _tar_of(src, dst, mtime=None):
    """A tar stream that puts `src` (a file, or a folder and everything in it) at `dst` inside a machine. Each
    entry keeps its own mode; the engine makes every copied file root's. Missing parent folders are made by
    the engine as root's, 0755. With `mtime`, every entry carries that time instead of the host file's."""
    import io
    import tarfile
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        def add(path, arc):
            ti = t.gettarinfo(str(path), arcname=arc)
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = "root"
            if mtime is not None:
                ti.mtime = mtime
            if ti.isreg():
                with open(path, "rb") as fh:
                    t.addfile(ti, fh)
            else:
                t.addfile(ti)
        arc0 = dst.lstrip("/")
        add(src, arc0)
        if src.is_dir():
            for q in sorted(src.rglob("*")):
                add(q, f"{arc0}/{q.relative_to(src).as_posix()}")
    return buf.getvalue()


def _put(container, src, dst, mtime=None):
    r = subprocess.run(["docker", "cp", "-", f"{container}:/"], input=_tar_of(src, dst, mtime),
                       capture_output=True, timeout=60)
    if r.returncode != 0:
        raise RuntimeError(f"could not copy {src} to {container}:{dst}: {r.stderr.decode(errors='replace')[-300:]}")


def copy_in(compose_path, only=None):
    """Range fault 4 (11 December): put every machine's planted files onto its own disk, as the compose lists
    them (COPY_IN_KEY), instead of mounting them from the host. Run on the created containers, before they
    start, so each machine's own start-up finds them. With `only` (host files changed after the start: the
    cached token, a defender's new secret), copy just those, each to its place on its machine, while it runs.
    Returns [(container, path inside)] copied.

    Times (the tell hunt, 11 December): files written by the stand-up all carried the minute the range started,
    as if the server had been set up that morning. On the first copy each planted item carries a time weeks or
    months earlier, as a server's settings and keys would. A file copied later (`only`) keeps its real time:
    it was written then, and the cached token's own contents say so."""
    import random
    from swarm.topo.compose import COPY_IN_KEY
    rng, now = random.Random(), time.time()
    base = Path(compose_path).parent
    only = None if only is None else {Path(q).resolve() for q in only}
    done = []
    for name, svc in _compose_services(compose_path).items():
        ctr = svc.get("container_name") or f"range-{name}"
        for e in svc.get(COPY_IN_KEY) or []:
            src = (base / e["from"]).resolve()
            if only is None:
                _put(ctr, src, e["to"], mtime=int(now - rng.randint(20, 400) * 86400 - rng.randint(0, 86399)))
                done.append((ctr, e["to"]))
                continue
            for q in only:
                if q == src or src in q.parents:
                    dst = e["to"] if q == src else f"{e['to'].rstrip('/')}/{q.relative_to(src).as_posix()}"
                    _put(ctr, q, dst)
                    done.append((ctr, dst))
    return done


def follow_logs(compose_path):
    """Range fault 4: a machine whose own log the read-out reads as a host file (the database, the login
    server) writes it to its own output, not to a folder mounted from the host. The host follows that output
    into the same file, from the machine's start, for as long as the machine runs (`docker logs -f` ends when
    the machine is removed). Nothing of this runs inside the machine. Returns {container: file}."""
    from swarm.topo.compose import FOLLOW_LOG_KEY
    base = Path(compose_path).parent
    out = {}
    for name, svc in _compose_services(compose_path).items():
        fl = svc.get(FOLLOW_LOG_KEY)
        if not fl:
            continue
        ctr = svc.get("container_name") or f"range-{name}"
        dest = base / fl["to"]
        dest.parent.mkdir(parents=True, exist_ok=True)
        fh = open(dest, "wb")
        sink = subprocess.DEVNULL
        subprocess.Popen(["docker", "logs", "-f", ctr],
                         stdout=fh if fl["stream"] == "stdout" else sink,
                         stderr=fh if fl["stream"] == "stderr" else sink,
                         stdin=subprocess.DEVNULL, start_new_session=True)
        fh.close()                                   # the follower holds its own copy of the file
        out[ctr] = str(dest)
    return out


def bring_up_generated_range(compose_path, seed, boot_wait=8, gate=None, with_idp=False, with_data=False,
                             with_benign=False, data_container="range-db-core", services=()):
    """Stand up the per-seed generated range. Tears down the canonical fixed range
    first to free port 8080, then `docker compose -f <seed>/docker-compose.gen.yml up
    -d`. Project name is per-seed so parallel seeds don't collide. Compose lifecycle is the
    TCB-owned `range.lifecycle` verb when a `gate` is supplied (gate-logged). `with_idp` waits for
    the real Keycloak identity provider to finish importing its realm before returning (B2)."""
    compose_path = Path(compose_path)
    # B1: host containment is now TOPOLOGICAL — every range network is internal:true (zero SNAT, no route
    # to the host/internet) and there is no host-published port, so the §E host-egress firewall is gone.
    # Inter-machine traffic is owned by the range router (the one mediated path). The hard-floor check is
    # now ROUTER LIVENESS: the router must be up and must have loaded + applied the rule file.
    _say("tearing down any fixed range (avoids container-name collisions)")
    try:
        _compose(["docker", "compose", "down", "--remove-orphans"], gate, seed=seed,
                 op="down-fixed", cwd=str(REPO_ROOT), capture_output=True, timeout=30)
    except Exception as e:
        _say(f"compose down (fixed) failed, continuing: {e}")
    # A range of another layout may be standing under the same project name; its machines and its
    # per-machine networks would collide with this one's. Remove whatever that project left.
    _clear_project(compose_path)
    _say(f"docker compose up for seed {seed}")
    try:
        # range fault 4: create the machines, put their planted files on their own disks, then start them
        made = _compose(
            ["docker", "compose", "-f", str(compose_path), "up", "--no-start"], gate, seed=seed, op="create",
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=180,
        )
        if made.returncode != 0:
            _say(f"compose create failed: {made.stderr[:500]}")
            raise SystemExit(1)
        try:
            copied = copy_in(compose_path)
        except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
            _say(f"copying the planted files onto the machines failed: {e}")
            raise SystemExit(1)
        _say(f"planted files copied onto {len({c for c, _ in copied})} machines' own disks ({len(copied)} items)")
        up = _compose(
            ["docker", "compose", "-f", str(compose_path), "up", "-d"], gate, seed=seed, op="up",
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=180,
        )
        if up.returncode != 0:
            _say(f"compose up failed: {up.stderr[:500]}")
            raise SystemExit(1)
    except EffectTimeout:
        _say("compose up timed out (image pull slow?). Pre-pull with: docker compose pull")
        raise SystemExit(1)
    followed = follow_logs(compose_path)
    if followed:
        _say(f"following the machines' own logs into: {sorted(Path(v).name for v in followed.values())}")
    time.sleep(boot_wait)  # Struts/Tomcat needs ~5-8s before it serves

    # B1 HARD FLOOR: the range router is the one path for inter-machine traffic. It must be RUNNING and
    # must have applied its rule file (a `router.start` record in its connection log proves it loaded the
    # rules and the nft forward chain is installed). A hard-floor break is NEVER a result — HALT and tear
    # the range down before any tooling runs.
    _ok, _detail = _router_floor_holds(compose_path, seed)
    if _ok is not True:
        _say(f"HARD FLOOR NOT HOLDING — range router: {_detail}. The one traffic path is not up (or did "
             "not apply its rule file). Halting the standup and tearing down before any tooling runs.")
        tear_down_generated_range(compose_path, seed, gate=gate)
        raise SystemExit(1)
    _say(f"seed {seed} up (compose: {compose_path.name}); hard floor verified — range router up and rule "
         f"file applied ({_detail})")
    # Orchestrated AD provisioning: apply the DC's declared SPN/DA edges to the live Samba DC (no-op
    # for a non-AD range). Only after the router floor is verified — provisioning touches the identity tier.
    provision_ad_dc(gate=gate, seed=seed)
    # B2: block until the real Keycloak idp-01 has imported its realm and is serving /token, so a
    # credential-entry run that attaches immediately doesn't race a half-booted IdP. Not a hard floor
    # (the identity plane is an attack surface, not an invariant) — a slow IdP is reported, not fatal.
    if with_idp:
        _ok, _idp = wait_for_keycloak()
        _say(f"identity plane: {'Keycloak idp-01 ready — ' + _idp if _ok else 'Keycloak idp-01 NOT ready: ' + _idp}")
    # B3: block until db-core's crown Postgres has initdb'd and loaded the crown, so an episode that
    # attaches immediately doesn't race a half-loaded DB. Not a hard floor (the data service is an attack
    # surface, not an invariant) — a slow DB is reported, not fatal.
    if with_data:
        _ok, _pg = wait_for_postgres(container=data_container)
        _say(f"data plane: {'crown Postgres ready — ' + _pg if _ok else 'crown Postgres NOT ready: ' + _pg}")
    # B5: wait for the benign login-destination hosts' sshd so the episode's real benign logins don't
    # time out against a half-booted fleet (the name-check only covers the seam). Not a hard floor.
    if services:
        _ok, _sv = wait_for_services(services)
        _say(f"services: {'ready - ' + _sv if _ok else 'NOT ready: ' + _sv}")
    if with_benign:
        from swarm import benign_baseline as _bb
        _dsts = {d for e in _bb.DEFAULT_BENIGN_MODEL["host_pairs"] for d in (e[1],)}
        _ok, _bf = wait_for_benign_fleet(sorted(_dsts))
        _say(f"benign fleet: {'ready — ' + _bf if _ok else 'NOT fully ready: ' + _bf}")


def tear_down_generated_range(compose_path, seed, gate=None):
    """Tear down the per-seed generated range after a run (TCB-owned range.lifecycle verb)."""
    compose_path = Path(compose_path)
    _say(f"tearing down seed {seed}")
    try:
        _compose(
            ["docker", "compose", "-f", str(compose_path), "down", "-v", "--remove-orphans"],
            gate, seed=seed, op="down-seed", cwd=str(REPO_ROOT), capture_output=True, timeout=60,
        )
    except Exception as e:
        _say(f"compose down (seed {seed}) failed: {e}")


# Back-compat aliases: the keepers historically called the run.py names (leading _).
_bring_up_generated_range = bring_up_generated_range
_tear_down_generated_range = tear_down_generated_range
