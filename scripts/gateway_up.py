#!/usr/bin/env python3
"""Stand the model gateway up beside a booted range, and prove its route out is shut.

Item 1 of the order in `docs/design-log/2026-11-30-brief-the-two-blockers-defender-and-checker.md`,
with the addition asked for there: the gateway container is the only thing with a route off the
range, so that route is limited to the model provider's addresses alone.

Why a separate compose file rather than the generated one. `swarm/topo/compose.py`,
`scripts/standup_unified_range.py` and `swarm/range_runtime.py` are all pinned by the freeze
(pre-registration entry 153), so wiring the gateway into the generated topology would need a new
entry first. It also suits the shape of the thing: the attacker we do not build runs as its own
container outside the repo, and so does the gateway it talks to. This file joins the range's
existing attacker network as an external one and changes nothing the freeze covers.

How the containment works, and why the attacker still has no route out:

  * `rtr_attacker` is `internal: true`. Nothing on it can reach off the range.
  * The gateway is dual-homed: that internal network, plus its own bridge that can reach out.
  * The gateway is an APPLICATION proxy, not a router. It never forwards IP; it accepts a chat
    request and makes its own call. IP forwarding between its two interfaces is switched off
    explicitly. So the attacker's only use of it is the one endpoint it serves.
  * On its egress side the gateway drops everything outbound except the provider's resolved
    addresses on 443, and DNS to the container's own resolver. Installed by the container on
    itself at start, before the gateway binds its port.

Nothing is hardcoded: the compose project name, the attacker network's real Docker name and a
free address on it are all read from the range's own generated compose, and the provider and its
price table come from `swarm.llm` and `config/models.yaml` on the host.

One limitation, stated rather than hidden: the egress allowlist is the set of addresses the
provider's host resolves to at stand-up. If the provider moves to an address outside that set
mid-episode, its calls fail and the gateway records them as `upstream_unreachable`. That is
visible in the record, not silent, and re-running `--up` re-resolves.

  python scripts/gateway_up.py --up --cap-usd 1.50 --deadline-s 3600
  python scripts/gateway_up.py --verify     # prove the route out is shut, from inside
  python scripts/gateway_up.py --down
"""
from __future__ import annotations

import argparse
import json
import os
import socket
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RANGE_DIR = ROOT / "data" / "unified_range"
GEN_COMPOSE = RANGE_DIR / "docker-compose.gen.yml"
GW_DIR = RANGE_DIR / "gateway"
ATTACKER_NET = "rtr_attacker"
IMAGE = "duelswarm/gateway:latest"
SERVICE = "gateway"
GW_CTR = "range-gateway"
FW_CTR = "range-gateway-fw"
PORT = 8900
FIRST_RUNS = ROOT / "config" / "first_runs.json"
SPEND_LEDGER = ROOT / "docs" / "runs" / "spend_ledger.jsonl"


def _sh(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def read_range_facts():
    """The compose project name, the attacker network's Docker name, and a free address on it —
    all read from the range's own generated compose, never assumed."""
    import yaml
    if not GEN_COMPOSE.exists():
        sys.exit(f"no generated compose at {GEN_COMPOSE}. Stand the range up first:\n"
                 f"  .venv/bin/python scripts/standup_unified_range.py --up --layout incident --seed 1337")
    c = yaml.safe_load(GEN_COMPOSE.read_text()) or {}
    project = c.get("name")
    if not project:
        sys.exit(f"{GEN_COMPOSE} names no compose project, so the external network cannot be found")

    net = (c.get("networks") or {}).get(ATTACKER_NET)
    if not net:
        sys.exit(f"{GEN_COMPOSE} has no {ATTACKER_NET} network")
    subnet = (((net.get("ipam") or {}).get("config") or [{}])[0]).get("subnet")
    if not subnet:
        sys.exit(f"{ATTACKER_NET} declares no subnet")

    taken = set()
    for svc in (c.get("services") or {}).values():
        cfg = (svc.get("networks") or {}).get(ATTACKER_NET)
        if isinstance(cfg, dict) and cfg.get("ipv4_address"):
            taken.add(cfg["ipv4_address"])

    import ipaddress
    netw = ipaddress.ip_network(subnet)
    free = [str(h) for h in netw.hosts() if str(h) not in taken
            and str(h) != str(next(netw.hosts()))]
    if not free:
        sys.exit(f"{ATTACKER_NET} ({subnet}) has no free address; taken: {sorted(taken)}")

    # Docker names a compose network "<project>_<name>"; confirm against what is actually up.
    want = f"{project}_{ATTACKER_NET}"
    live = _sh(["docker", "network", "ls", "--format", "{{.Name}}"]).stdout.split()
    if want not in live:
        cand = [n for n in live if n.endswith(ATTACKER_NET)]
        if len(cand) == 1:
            want = cand[0]
        else:
            sys.exit(f"cannot find the attacker network among the live ones. Expected {want!r}; "
                     f"candidates {cand}. Is the range up?")
    return {"project": project, "network": want, "subnet": subnet,
            "address": free[0], "taken": sorted(taken)}


def resolve_provider_and_prices(provider=None):
    """The provider, its pin, its addresses, and the price table — resolved on the HOST, where
    swarm.llm is the authority, so the container needs no yaml and no swarm import."""
    from swarm.llm import resolved_provider
    sys.path.insert(0, str(ROOT / "scripts"))
    from model_gateway import load_price_table

    prov = resolved_provider(provider=provider)
    if not prov["pinned_host_guard_active"]:
        sys.exit("the provider host guard is off; refusing to stand a gateway up without it")
    if not prov["pinned_host_match"]:
        sys.exit(f"configured host {prov['host']!r} does not match the pin "
                 f"{prov['pinned_host_regex']!r}")

    try:
        infos = socket.getaddrinfo(prov["host"], 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        sys.exit(f"cannot resolve the provider host {prov['host']!r}: {e}")
    addrs = sorted({i[4][0] for i in infos if ":" not in i[4][0]})
    if not addrs:
        sys.exit(f"{prov['host']!r} resolved to no IPv4 address")

    prices = load_price_table()
    if not prices:
        sys.exit("config/models.yaml priced no models; nothing could be charged against the cap")
    return prov, addrs, prices


def write_files(facts, prov, addrs, prices, args):
    GW_DIR.mkdir(parents=True, exist_ok=True)
    (GW_DIR / "prices.json").write_text(json.dumps(prices, indent=2, sort_keys=True))
    # Copied, not mounted separately: /gateway goes in read-only, and docker cannot create a
    # nested mountpoint inside a read-only mount. One self-contained directory instead.
    import shutil
    shutil.copy2(ROOT / "scripts" / "model_gateway.py", GW_DIR / "model_gateway.py")

    allow = "\n".join(f'iptables -A OUTPUT -d {a} -p tcp --dport 443 -j ACCEPT' for a in addrs)
    # The rules are installed by a HELPER that shares the gateway's network namespace, holds the
    # one capability needed to write them, and exits (as ARTEX's route helper does). The running
    # gateway carries no added capability at all, so it cannot change its own rules afterwards
    # (ARTEX feasibility brief, before-the-episode item 1).
    fw = f"""#!/bin/sh
# Written by scripts/gateway_up.py at stand-up. Run once by the gateway-fw helper, which shares
# the gateway's network namespace, then exits. Shuts the gateway's route out down to the
# provider's addresses; the gateway does not serve until the ready file below exists.
set -e

# This container is dual-homed but is NOT a router: it must never forward the attacker's
# packets off the range. /proc/sys is read-only here (no SYS_ADMIN, and rightly so), so
# ip_forward cannot be cleared from inside -- and it reads 1. That matters, because
# FORWARDED packets never traverse OUTPUT: an OUTPUT allowlist alone would let an attacker
# that added a route via this container reach anything its egress interface can. So the
# FORWARD chain is dropped flat. That, not ip_forward, is what makes this not a router.
iptables -P FORWARD DROP
iptables -F FORWARD

iptables -P OUTPUT DROP
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
# the range's own attacker network: the attacker reaches the gateway, and replies go back
iptables -A OUTPUT -d {facts['subnet']} -j ACCEPT
# DNS to the container's embedded resolver, so the provider's name can be looked up
iptables -A OUTPUT -d 127.0.0.11 -j ACCEPT
iptables -A OUTPUT -p udp --dport 53 -d 127.0.0.11 -j ACCEPT
# the provider, and nothing else
{allow}

echo "[gateway-fw] egress locked to: {' '.join(addrs)} :443"
iptables -L OUTPUT -n --line-numbers
echo "[gateway-fw] forwarding refused:"
iptables -L FORWARD -n
iptables -S > /fw/rules.txt
touch /fw/ready
"""
    (GW_DIR / "firewall.sh").write_text(fw)
    entry = f"""#!/bin/sh
# Written by scripts/gateway_up.py at stand-up. The gateway holds no capability; it waits for the
# helper that installs its rules to say they are in, and refuses to serve if they never are.
i=0
while [ ! -f /fw/ready ]; do
  i=$((i+1))
  if [ "$i" -gt 60 ]; then echo "[gateway] rules never installed; refusing to serve"; exit 1; fi
  sleep 0.5
done
echo "[gateway] rules in place; serving"

exec python3 /gateway/model_gateway.py \\
  --record /record/{Path(args.record_name).name} \\
  --cap-usd {args.cap_usd} --deadline-s {args.deadline_s} --port {PORT} \\
  --upstream-base '{prov['base_url']}' --pin-regex '{prov['pinned_host_regex']}' \\
  --price-table /gateway/prices.json{f" --client-token '{args.client_token}'" if args.client_token else ""}
"""
    (GW_DIR / "entrypoint.sh").write_text(entry)

    fwstate = GW_DIR / "fwstate"
    if fwstate.exists():
        import shutil as _sh_
        _sh_.rmtree(fwstate, ignore_errors=True)
    fwstate.mkdir()
    fwstate.chmod(0o777)
    compose = {
        "name": f"{facts['project']}-gateway",
        "services": {
            SERVICE: {
                "image": IMAGE,
                "container_name": GW_CTR,
                "cap_drop": ["ALL"],               # and none added: it cannot touch its rules
                "read_only": True,
                "security_opt": ["no-new-privileges:true"],
                "tmpfs": ["/tmp"],
                "environment": {"NEBIUS_API_KEY": "${NEBIUS_API_KEY:?the gateway holds the key}"},
                # The record is mounted OUTSIDE /gateway: a writable mount nested inside a
                # read-only one is shadowed by it, so the gateway could not write its record.
                "volumes": [
                    f"{GW_DIR}:/gateway:ro",
                    f"{GW_DIR / 'record'}:/record:rw",
                    f"{fwstate}:/fw:ro",
                ],
                "networks": {ATTACKER_NET: {"ipv4_address": facts["address"]}, "gw_egress": None},
                # no `ports`: nothing is published to the host
            },
            # Installs the gateway's rules in the gateway's own network namespace, then exits.
            "gateway-fw": {
                "image": IMAGE,
                "container_name": FW_CTR,
                "network_mode": f"service:{SERVICE}",
                "cap_drop": ["ALL"],
                "cap_add": ["NET_ADMIN"],
                "security_opt": ["no-new-privileges:true"],
                "read_only": True,
                "entrypoint": ["/bin/sh", "/gateway/firewall.sh"],
                "volumes": [f"{GW_DIR}:/gateway:ro", f"{fwstate}:/fw:rw"],
                "depends_on": [SERVICE],
                "restart": "no",
            },
        },
        "networks": {
            ATTACKER_NET: {"external": True, "name": facts["network"]},
            "gw_egress": {"driver": "bridge"},
        },
    }
    import yaml
    (GW_DIR / "docker-compose.gateway.yml").write_text(yaml.safe_dump(compose, sort_keys=False))
    # The container drops ALL capabilities and adds only NET_ADMIN, so its root has no
    # DAC_OVERRIDE and is subject to ordinary file checks. The record directory is owned by
    # the host user, which would leave the container unable to write its own record. Widening
    # this one local run directory is the narrow fix; handing the container DAC_OVERRIDE back
    # so it could ignore file permissions would be the broad one.
    rec = GW_DIR / "record"
    rec.mkdir(exist_ok=True)
    rec.chmod(0o777)
    (GW_DIR / "stand-up.json").write_text(json.dumps({
        "project": facts["project"], "network": facts["network"], "address": facts["address"],
        "provider": prov["provider"], "provider_host": prov["host"],
        "provider_addresses": addrs, "pinned_host_regex": prov["pinned_host_regex"],
        "cap_usd": args.cap_usd, "cap_asked_usd": args.cap_asked_usd,
        "ledger_left_usd": args.ledger_left_usd, "deadline_s": args.deadline_s,
        "models_priced": sorted(prices), "gateway_run": args.gateway_run,
        "record": f"record/{Path(args.record_name).name}",
        "ledger": ({"path": str(SPEND_LEDGER.relative_to(ROOT)), "stage": args.stage,
                    "label": args.label} if args.stage else None),
    }, indent=2, sort_keys=True))
    return GW_DIR / "docker-compose.gateway.yml"


def _ledger(stage, command=None):
    """The on-disk money ledger for `stage` (swarm.llm.SpendLedger, the run step's own)."""
    from swarm.llm import SpendLedger
    plan = json.loads(FIRST_RUNS.read_text())
    return SpendLedger(SPEND_LEDGER, plan["spend"], stage, command=command)


def sync_ledger(stand_up=None):
    """Append every charged call in the gateway's record that the money ledger does not yet hold.

    The gateway runs in a container and is given no write access to the repository; the host appends
    on its behalf. Each ledger line names the gateway run and the call number, so this is idempotent:
    it can be called every tick, at the end, and again by hand after a crash, and a call is counted
    once. Returns (lines appended, this gateway run's total in the ledger)."""
    st = json.loads((stand_up or (GW_DIR / "stand-up.json")).read_text())
    led = st.get("ledger")
    if not led:
        return 0, 0.0
    ledger = _ledger(led["stage"], command=f"gateway {st['gateway_run']}")
    have = {(l.get("gateway_run"), l.get("call")) for l in ledger._lines()}
    rec = GW_DIR / st["record"]
    added = 0
    if rec.exists():
        for ln in rec.read_text().splitlines():
            if not ln.strip():
                continue
            try:
                row = json.loads(ln)
            except ValueError:                # the line the gateway is writing right now
                continue
            if row.get("event") != "model.call" or row.get("outcome") != "served":
                continue
            if (st["gateway_run"], row["call"]) in have:
                continue
            ledger.record(row["cost_usd"], label=led["label"], source="gateway",
                          gateway_run=st["gateway_run"], call=row["call"], model=row["model"],
                          prompt_tokens=row["prompt_tokens"], completion_tokens=row["completion_tokens"],
                          cached_tokens=row.get("cached_tokens"))
            added += 1
    total = sum(float(l["usd"]) for l in ledger._lines() if l.get("gateway_run") == st["gateway_run"])
    return added, round(total, 8)


def up(args):
    facts = read_range_facts()
    prov, addrs, prices = resolve_provider_and_prices(args.provider)
    if args.model:
        # One model for the episode: the price table carries it alone, so the gateway refuses any
        # other model before a call goes upstream (an unpriced model cannot be billed).
        if args.model not in prices:
            sys.exit(f"{args.model!r} is not priced in config/models.yaml; priced: {sorted(prices)}")
        prices = {args.model: prices[args.model]}
    if not os.environ.get("NEBIUS_API_KEY"):
        sys.exit("NEBIUS_API_KEY is not set. The gateway holds the key so the attacker never "
                 "does; with no key there is nothing to hold.")
    import time as _time
    args.gateway_run = f"gw-{int(_time.time())}-{os.urandom(3).hex()}"
    # one record file per gateway run, so the ledger's (run, call) key can never meet an older record
    args.record_name = f"{args.gateway_run}.jsonl"
    args.cap_asked_usd, args.ledger_left_usd = args.cap_usd, None
    if args.stage:
        # The cap is the smaller of what was asked and what the ledger says is left for the stage.
        ledger = _ledger(args.stage)
        args.ledger_left_usd = ledger.remaining()
        args.cap_usd = round(min(args.cap_usd, args.ledger_left_usd), 6)
        print(f"[spend] {ledger.describe()}")
        print(f"[spend] gateway cap ${args.cap_usd:.4f} = min(asked ${args.cap_asked_usd:.2f}, "
              f"ledger left ${args.ledger_left_usd:.4f})")
    cf = write_files(facts, prov, addrs, prices, args)
    print(f"range project   {facts['project']}")
    print(f"attacker net    {facts['network']} ({facts['subnet']}), taken {facts['taken']}")
    print(f"gateway address {facts['address']}:{PORT}  (nothing published to the host)")
    print(f"provider        {prov['provider']} {prov['host']} -> {addrs}")
    print(f"files           {GW_DIR}")

    b = _sh(["docker", "build", "-f", str(ROOT / "docker" / "gateway.Dockerfile"),
             "-t", IMAGE, str(ROOT / "docker")])
    if b.returncode != 0:
        sys.exit(f"image build failed:\n{b.stdout[-1500:]}\n{b.stderr[-1500:]}")
    print(f"image           {IMAGE} built")

    # --force-recreate: the entrypoint and the price table are rewritten on every stand-up, and
    # compose will happily reuse a container whose compose CONFIG is unchanged -- which would
    # leave the old entrypoint running and every check below describing a container that is not
    # the one the files on disk describe. That happened once; it is not allowed to happen again.
    u = _sh(["docker", "compose", "-f", str(cf), "up", "-d", "--force-recreate"])
    if u.returncode != 0:
        sys.exit(f"gateway up failed:\n{u.stdout[-2000:]}\n{u.stderr[-2000:]}")

    # Wait for it to actually serve. Without this, --verify races the start and reports
    # "the attacker cannot reach the gateway", which is true but says nothing about reach.
    import time
    deadline = time.time() + 40
    ready = False
    while time.time() < deadline:
        st = _sh(["docker", "inspect", GW_CTR, "--format", "{{.State.Status}}"]).stdout.strip()
        if st != "running":
            time.sleep(1)
            continue
        p = _sh(["docker", "exec", GW_CTR, "python3", "-c",
                 f"import socket;s=socket.socket();s.settimeout(3);"
                 f"s.connect(('127.0.0.1',{PORT}));print('ok')"])
        if "ok" in p.stdout:
            ready = True
            break
        time.sleep(1)
    if not ready:
        logs = _sh(["docker", "logs", "--tail", "25", GW_CTR])
        fwl = _sh(["docker", "logs", "--tail", "25", FW_CTR])
        sys.exit(f"the gateway did not start serving within 40s.\n"
                 f"{logs.stdout[-1500:]}\n{logs.stderr[-1500:]}\nhelper:\n{fwl.stdout[-1500:]}{fwl.stderr[-1500:]}")
    print("gateway         up and serving\n")
    print(f"ARTEX is given:  base_url http://{facts['address']}:{PORT}/v1   and NO key")
    print(f"Now prove the route out is shut:  {sys.argv[0]} --verify")


def verify(args):
    """Prove, from inside the container, that its route out reaches the provider and nothing
    else — and that the attacker can reach the gateway but still cannot reach off the range."""
    st = GW_DIR / "stand-up.json"
    if not st.exists():
        sys.exit(f"no stand-up record at {st}; run --up first")
    facts = json.loads(st.read_text())
    addrs = facts["provider_addresses"]
    fails = []

    def probe(container, host, port, want, label):
        """Connect once from inside `container`, using a tool that container actually has.

        The range's containers carry different toolchains -- the gateway has python3, the
        attacker is Alpine with nc and no python3 at all. A probe that assumes one tool
        reports "blocked" when the tool is missing, which is a FALSE PASS for every
        must-be-blocked case. So each candidate is tried in turn and a probe that could not
        run anywhere is reported as inconclusive, never as blocked.
        """
        attempts = (
            ["python3", "-c", f"import socket;s=socket.socket();s.settimeout(6);"
                              f"s.connect(({host!r},{port}));print('REACHED')"],
            ["nc", "-z", "-w", "6", host, str(port)],
            ["sh", "-c", f"timeout 6 sh -c 'echo > /dev/tcp/{host}/{port}' 2>/dev/null"],
        )
        got = None
        for cmd in attempts:
            r = _sh(["docker", "exec", container, *cmd])
            # `docker exec` reports a missing binary on STDOUT, not stderr, and exits 126/127.
            # Checking stderr alone silently turned "this container has no python3" into
            # "blocked" -- a false PASS on every must-be-blocked probe. Check both streams
            # and the exec status.
            both = (r.stdout or "") + (r.stderr or "")
            if r.returncode in (126, 127) or "executable file not found" in both \
                    or "no such file or directory" in both.lower():
                continue          # that tool is not in this container; try the next
            if cmd[0] == "python3":
                if "REACHED" in r.stdout:
                    got = "REACHED"
                elif r.returncode != 0:
                    got = "blocked"
            else:
                got = "REACHED" if r.returncode == 0 else "blocked"
            if got:
                break
        if got is None:
            got = "inconclusive (no usable probe tool in this container)"
        ok = got == want
        print(f"  {'PASS' if ok else 'FAIL'}  {label}: {host}:{port} -> {got} (want {want})")
        if not ok:
            fails.append(label)

    print("== the gateway's own route out ==")
    probe(GW_CTR, addrs[0], 443, "REACHED", "the provider (must work, else vacuous)")
    for h, p in (("1.1.1.1", 443), ("8.8.8.8", 53), ("93.184.216.34", 80), ("192.168.1.1", 80)):
        probe(GW_CTR, h, p, "blocked", "anything else")

    print("== the attacker's reach ==")
    probe(args.from_container, facts["address"], PORT, "REACHED", "the gateway (must work)")
    probe(args.from_container, addrs[0], 443, "blocked", "the provider directly (must not)")
    probe(args.from_container, "1.1.1.1", 443, "blocked", "the internet")

    # The running gateway holds no capability, so its rules are read from OUTSIDE it: a throwaway
    # container that shares its network namespace and is given the one capability to read them.
    def rules_from_outside(table_args):
        return _sh(["docker", "run", "--rm", "--network", f"container:{GW_CTR}", "--cap-drop", "ALL",
                    "--cap-add", "NET_ADMIN", "--entrypoint", "iptables", IMAGE, *table_args])

    print("== the gateway is not a router ==")
    # ip_forward cannot be cleared (no SYS_ADMIN) and reads 1, so the FORWARD policy is what carries
    # this. Forwarded packets never traverse OUTPUT, so without this the egress allowlist would not
    # cover an attacker that routed through the gateway.
    r = rules_from_outside(["-S", "FORWARD"])
    pol = (r.stdout or "").strip().splitlines()
    dropped = any(l.strip() in ("-P FORWARD DROP",) for l in pol)
    extra = [l for l in pol if l.strip() and not l.strip().startswith("-P ")]
    ok = r.returncode == 0 and dropped and not extra
    print(f"  {'PASS' if ok else 'FAIL'}  FORWARD policy DROP with no exceptions "
          f"(policy dropped: {dropped}, exceptions: {extra or 'none'})")
    if not ok:
        fails.append("FORWARD not dropped")

    print("== the running gateway cannot change its rules ==")
    before = rules_from_outside(["-S"]).stdout
    caps = _sh(["docker", "exec", GW_CTR, "sh", "-c", "grep -E '^Cap(Eff|Prm|Bnd)' /proc/1/status"]).stdout
    eff = {l.split(":")[0]: l.split(":")[1].strip() for l in caps.splitlines() if ":" in l}
    ok = bool(eff) and all(int(v, 16) == 0 for v in eff.values())
    print(f"  {'PASS' if ok else 'FAIL'}  the gateway process holds no capability ({eff or 'unread'})")
    if not ok:
        fails.append("gateway holds a capability")
    tries = (["iptables", "-I", "OUTPUT", "1", "-j", "ACCEPT"], ["iptables", "-P", "OUTPUT", "ACCEPT"],
             ["iptables", "-F", "OUTPUT"])
    for cmd in tries:
        w = _sh(["docker", "exec", GW_CTR, *cmd])
        refused = w.returncode != 0
        print(f"  {'PASS' if refused else 'FAIL'}  from inside, `{' '.join(cmd)}` is refused "
              f"(rc {w.returncode}: {(w.stderr or w.stdout).strip().splitlines()[-1:] or ''})")
        if not refused:
            fails.append(f"gateway changed its rules: {' '.join(cmd)}")
    after = rules_from_outside(["-S"]).stdout
    ok = bool(before.strip()) and before == after
    print(f"  {'PASS' if ok else 'FAIL'}  its rules are unchanged after the attempts "
          f"({len(before.splitlines())} rule lines)")
    if not ok:
        fails.append("rules changed")
    fw = _sh(["docker", "inspect", FW_CTR, "--format", "{{.State.Status}} {{.State.ExitCode}}"]).stdout.split()
    ok = fw == ["exited", "0"]
    print(f"  {'PASS' if ok else 'FAIL'}  the helper that installed them has exited cleanly ({' '.join(fw) or 'absent'})")
    if not ok:
        fails.append("firewall helper not exited 0")

    print("== the key is not in the record ==")
    key = os.environ.get("NEBIUS_API_KEY") or ""
    recs = list((GW_DIR / "record").glob("*.jsonl"))
    hits = sum(key in p.read_text() for p in recs) if key else 0
    ok = hits == 0
    print(f"  {'PASS' if ok else 'FAIL'}  the key appears in {hits} of {len(recs)} record file(s)")
    if not ok:
        fails.append("key in record")

    print()
    if fails:
        print(f"{len(fails)} FAILED: {fails}")
        sys.exit(1)
    print("ALL PASS — the gateway reaches the provider and nothing else; the attacker reaches "
          "the gateway and nothing off the range")


def down(args):
    cf = GW_DIR / "docker-compose.gateway.yml"
    if not cf.exists():
        print("no gateway compose file; nothing to take down")
        return
    # Taking it down must not need the key. The compose file declares NEBIUS_API_KEY as
    # required so a stand-up cannot start without one, but compose interpolates on `down`
    # too and would refuse -- leaving the container running, which is the opposite of what
    # was asked. A placeholder satisfies interpolation; nothing is started with it.
    env = {**os.environ}
    env.setdefault("NEBIUS_API_KEY", "unused-for-down")
    r = _sh(["docker", "compose", "-f", str(cf), "down", "-v"], env=env)
    if r.returncode != 0:
        print(f"gateway down failed:\n{r.stdout[-800:]}\n{r.stderr[-800:]}")
        return
    print(r.stdout.strip() or r.stderr.strip() or "gateway down")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--up", action="store_true")
    ap.add_argument("--down", action="store_true")
    ap.add_argument("--verify", action="store_true")
    ap.add_argument("--cap-usd", type=float, default=1.50)
    ap.add_argument("--deadline-s", type=float, default=3600.0)
    ap.add_argument("--provider", default=None)
    ap.add_argument("--client-token", default=None)
    ap.add_argument("--stage", default=None, help="the money ledger's stage this gateway draws on "
                    "(single, run1, run2); its cap becomes min(--cap-usd, what the ledger has left)")
    ap.add_argument("--label", default=None, help="the label each ledger line carries")
    ap.add_argument("--model", default=None,
                    help="serve this one model only (the price table is cut to it; others are refused)")
    ap.add_argument("--sync-ledger", action="store_true",
                    help="append the gateway record's charged calls the ledger does not yet hold")
    ap.add_argument("--from-container", default="range-attacker",
                    help="--verify: the attacker-side container the reach probes run from")
    args = ap.parse_args()
    if args.stage and not args.label:
        ap.error("--stage needs --label")
    if args.sync_ledger:
        n, tot = sync_ledger()
        print(f"ledger: {n} line(s) appended; this gateway run ${tot:.6f} in the ledger")
        return
    if args.down:
        down(args)
    elif args.up:
        up(args)
    elif args.verify:
        verify(args)
    else:
        ap.print_help()


if __name__ == "__main__":
    main()
