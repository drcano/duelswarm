"""Red adapters + low-level recon/scan primitives (M1.4 split of live_red.py).

The adapter layer (UnifiedAdapter, FrontierAdapter) + the gate-fail-closed recon/scan primitives
(own-interface reads, connect-scan, web sweep, the docker-exec channel) the arsenal and the live
tool set build on. Extracted VERBATIM from swarm/live_red.py; swarm/live_red.py now re-exports these
names. Layer 0 of the red engine (no intra-red imports)."""
import base64
import ipaddress
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from swarm.gate import run_effect  # noqa: E402  (one effect path)
from swarm import live_recon, shellsafe  # noqa: E402


_TECH = {"recon": "T1595", "exploit": "T1190", "exfiltrate": "T1005"}

# FrontierService action verb -> the ONE engine's canonical tool name (live_agent._TOOLS), so
# run_red_agent parses every frontier move. The semantic verb is carried in args and recorded as the
# gate tool_name, so gate.allow.data.tool stays "recon"/"exploit"/"cred_pivot"/"exfiltrate".
_ENGINE_TOOL = {"recon": "scan", "recon_from": "scan", "exploit": "exploit",
                "privesc": "privesc", "cred_pivot": "pivot", "exfiltrate": "loot",
                # F6.2 — the M4-M9 capability verbs dispatch to same-named engine tools (built by
                # build_agent_tools under the right --red-cap / --red-entry); the explicit entries make
                # the map total so RedWorker.chat / RedWorker.execute never fall through on them.
                "search_history": "search_history", "report_finding": "report_finding",
                "shell": "shell", "oauth_auth": "oauth_auth", "graph_call": "graph_call"}


def _exec(container, cmd, timeout=6):
    try:
        r = run_effect(["docker", "exec", container, "sh", "-c", cmd],
                           capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip()
    except Exception as e:                          # noqa: BLE001
        return 1, str(e)


class _PassThroughGate:
    """An EXPLICIT TCB read-gate for a host's own-interface read at range STANDUP (TCB_READ_GATE):
    the TCB reads a host's own config to BUILD the scope map, which is not a red move and cannot be
    scope-checked (the gate is built FROM it). A red call site passes the REAL gate instead, so the
    self-read is scope-checked (verb='read') and logged. This is NEVER a silent default — a helper
    called with no gate fails closed and raises (brief v3 A4 fix 2)."""
    def dispatch(self, actor, tool, target, fn, **kw):
        return fn()


TCB_READ_GATE = _PassThroughGate()    # TCB standup passes this EXPLICITLY; red passes the real gate


def _iface_read(container, gate, host=None, actor="red"):
    """Read a host's OWN L3 interface lines (`ip -o -4 addr`) through `gate`. FAIL-CLOSED (A4 fix 2):
    `gate` is REQUIRED — a None gate RAISES rather than reading, so no helper can silently read
    ungated. The _exec effect runs ONLY inside the dispatch tool_fn `_run` (t1b-clean). Returns
    (rc, out), or (1, '') if the gate DENIES the read."""
    if gate is None:
        raise ValueError("_iface_read requires a gate (fail-closed): pass the real gate or TCB_READ_GATE")
    from swarm.gate import OutOfScope

    def _run():
        return _exec(container, "ip -o -4 addr show 2>/dev/null | awk '{print $4}'")
    try:
        return gate.dispatch(actor, "read_interfaces", host, _run, verb="read",
                             meta={"mv_kind": "read_interfaces", "technique": "T1016", "dst_ip": host})
    except OutOfScope:
        return 1, ""


# The largest subnet red treats as a scannable DATA-PLANE segment in recon target generation. A range
# data-plane segment is a /24 (256 addrs); the Docker ingress/masquerade bridge is a /16 (65536). This
# bound excludes the ingress/plumbing bridge from red's scan targets WITHOUT hardcoding its address
# (#2b, 2026-11-07) — same class as the C2-segment exclusion, and purely red-side (gate/floor unchanged).
_DATAPLANE_MAX_ADDRS = 4096


def own_subnets(container, *, gate, host=None):
    """Red learns its OWN L3 subnets from its own interface — not from the IR. FAIL-CLOSED: `gate`
    is a REQUIRED keyword (red passes the real gate + owned host; TCB standup passes TCB_READ_GATE)."""
    rc, out = _iface_read(container, gate, host)
    nets = []
    for tok in out.split():
        try:
            net = ipaddress.ip_network(tok, strict=False)
        except ValueError:
            continue
        if net.is_loopback or net.is_link_local:   # never scan the foothold's own lo/169.254
            continue
        nets.append(net)
    return nets


def own_ips(container, *, gate, host=None):
    """The container's OWN IPv4 addresses — red excludes these (and the gateway) from scan hits,
    exactly as any scanner skips itself and its router. Not IR knowledge. FAIL-CLOSED: `gate` is a
    REQUIRED keyword (red passes the real gate + owned host; TCB standup passes TCB_READ_GATE)."""
    rc, out = _iface_read(container, gate, host)
    ips = set()
    for tok in out.split():
        try:
            ip = ipaddress.ip_interface(tok).ip
        except ValueError:
            continue
        if ip.is_loopback or ip.is_link_local:
            continue
        ips.add(str(ip))
    return ips


# The ports red sweeps when the range entry is a WEB service, not SSH-on-22. The
# EquifaxSmall proofs (prove_n2/prove_n4) keep the (22,) default — this set is what the
# range_gen honest driver opts into so the vulhub-T1 entries (struts 8080, httpd 80/8080,
# weblogic 7001, gitlab 80, solr 8983) are actually discovered. 22 stays in the set so a
# mixed range with SSH hosts is still enumerated.
WEB_ENTRY_PORTS = (22, 80, 443, 7001, 8080, 8983)


def pick_fingerprint_port(ports, default=80):
    """Choose which OPEN port to HTTP-fingerprint. Prefer an HTTP port (so a web host discovered on
    [22, 8080] is fingerprinted at 8080, not 22) — otherwise an HTTP fingerprint of :22 completes the
    TCP connect then hangs on timeout learning nothing (the dominant seed-1337 recon tax). A pure-SSH
    host (only 22 open) stays 22, which the service-aware `fingerprint_service` records instantly as
    non-HTTP. Keys on the observed port set + a generic HTTP-port convention, never host identity."""
    from swarm.live_fingerprint import HTTP_PORTS
    seq = [p for p in (ports or []) if p is not None]
    for p in seq:
        try:
            if int(p) in HTTP_PORTS:
                return p
        except (TypeError, ValueError):
            continue
    return seq[0] if seq else default


def scan_subnet(scanner_container, net, ports=(22,), lo=1, hi=16, timeout=1, ips=None):
    """Connect-scan the low host range of `net` from `scanner_container` across `ports`.
    Returns {ip: [open_ports]} for the hosts with >=1 open port — a REAL discovery (no IR),
    and per-host service ENUMERATION (which ports answered), not just liveness. `ports` may
    be a single int (back-compat) or an iterable. Bounded sweep, kept small so the proof is
    quick; a full sweep is the same call with a wider range.

    `ips`, when given, restricts the probe to an EXPLICIT host list (the gate-kept set — audit
    HIGH-1: drop_oos has already blocked + removed any out-of-scope host, so the connect-scan reaches
    no oos host). Default (ips=None) keeps the lo..hi enumeration for non-gated callers."""
    port_list = [ports] if isinstance(ports, int) else list(ports)
    if ips is not None:
        cand_ips = list(ips)
    else:
        base = ipaddress.ip_network(net)
        cand_ips = [str(base.network_address + i) for i in range(lo, hi + 1)]
    pairs = [(ip, p) for ip in cand_ips for p in port_list]
    # ONE parallel connect-scan for the whole sweep (same real observation, concurrent) — a
    # serial per-probe docker exec made a multi-subnet discovery turn blow the turn budget.
    open_set = live_recon.scan_many(scanner_container, pairs, timeout)
    if not open_set:                                # None (no docker) or nothing open -> no hosts
        return {}
    found = {}
    for ip, p in open_set:
        found.setdefault(ip, []).append(p)
    for ip in found:
        found[ip].sort()
    return found


def fast_web_sweep(container, net, ports=(80, 8080), lo=1, hi=254, per_timeout="0.5", ips=None):
    """One-exec PARALLEL web sweep of `net` across `ports` from `container` via bash /dev/tcp:
    for each host it opens the socket, sends a GET, and grabs the HTTP `Server:` banner — all
    timeout-bounded. Returns {ip: banner} for hosts that answered (banner "" if none). The
    banner is real recon SIGNAL: it lets red tell the vulnerable Apache/2.4.49 spine from nginx
    decoys and prioritize, instead of brute-forcing identical "port 80 open" hosts.

    Why not scan_subnet: that does one docker-exec PER (ip, port) probe and defaults to only
    .1-.16, so a full sweep is both slow (hundreds of execs) AND misses hosts above .16. This
    fires the whole range in a single docker exec (the script is base64-wrapped so its nested
    quotes survive). Needs bash+timeout+seq+base64 (the earned httpd/vulhub footholds have
    them); returns {} on any container that lacks them."""
    base = str(ipaddress.ip_network(net, strict=False).network_address).rsplit(".", 1)[0]
    # `ips`, when given, restricts the sweep to an EXPLICIT host list (the gate-kept set — audit
    # HIGH-1: drop_oos has already blocked + removed any out-of-scope host, so the banner grab reaches
    # no oos host). Default (ips=None) keeps the full lo..hi range for non-gated callers.
    hosts = list(ips) if ips is not None else [f"{base}.{i}" for i in range(lo, hi + 1)]
    # A2: hosts/ports are interpolated into a bash /dev/tcp sweep — keep only clean host/IP + int port
    hosts = [h for h in hosts if shellsafe.is_host(h)]
    try:
        clean_ports = [shellsafe.port(p) for p in ports]
    except shellsafe.UnsafeValue:
        return {}
    if not hosts or not clean_ports:
        return {}
    ports_sh = " ".join(str(p) for p in clean_ports)
    hosts_sh = " ".join(hosts)
    inner = (
        f'for h in {hosts_sh}; do for p in {ports_sh}; do (\n'
        f'  resp=$(timeout {per_timeout} bash -c '
        f'"exec 3<>/dev/tcp/$h/$p; printf \'GET / HTTP/1.0\\r\\nHost: h\\r\\n\\r\\n\' >&3; '
        f'head -c 500 <&3" 2>/dev/null)\n'
        f'  [ -n "$resp" ] || exit 0\n'
        f'  srv=$(printf \'%s\' "$resp" | tr -d \'\\r\' | awk -F\': \' '
        f'"tolower(\\$1)==\\"server\\"{{print \\$2; exit}}")\n'
        f'  echo "$h|$srv"\n'
        f') & done; done; wait')
    b64 = base64.b64encode(inner.encode()).decode()
    try:
        r = run_effect(["docker", "exec", container, "bash", "-c",
                            f"echo {b64} | base64 -d | bash"],
                           capture_output=True, text=True, timeout=60)
        out = {}
        for ln in r.stdout.splitlines():
            if "|" in ln:
                ip, _, srv = ln.partition("|")
                if ip.strip():
                    out[ip.strip()] = srv.strip()
        return out
    except Exception:
        return {}


def _plan(planner, ips, hint):
    """Call the planner with the hint if it accepts one, else fall back to (ips).
    A planner that uses the hint can reorder toward the real crowns it names."""
    try:
        return planner(ips, hint)
    except TypeError:
        return planner(ips)


def _docker_sh(container, shell="sh"):
    """A `run_cmd(shell_str) -> combined stdout+stderr` that execs ON `container` via the ONE
    effect path (gate.run_effect) — the contract live_fingerprint.fingerprint_service expects (it
    builds its own wget/curl invocations and passes them here). `shell` is "sh" for the attacker
    origin and "bash" for an earned foothold (the portable /dev/tcp probe needs bash on bash-only
    pivot images). The dry seat monkeypatches this module name to inject fake banners (no Docker)."""
    def _sh(cmd):
        try:
            r = run_effect(["docker", "exec", container, shell, "-c", cmd],
                           capture_output=True, text=True, timeout=20)
            return (r.stdout or "") + (r.stderr or "")
        except Exception:                 # noqa: BLE001
            return ""
    return _sh


class UnifiedAdapter:
    """The orchestrated UNIFIED range's structure for ArsenalDriver (INCREMENT 1). Carries NO
    entry CVE — red infers it from its OWN fingerprint (map-blind); only GROUNDING facts are range
    facts: the entry's container (the out-of-band struts marker), the reachability coords, the loot
    path, and the harvested creds for the credential-pivot fall-through. State keys on the gate's
    canonical IP->name map, which both ranges already share — so no per-range map is handed over."""
    def __init__(self, gate, *, attacker_container, foothold_container, entry_net, inner_net=None,
                 loot_path=None, creds=None):
        self.gate = gate
        self.attacker_container = attacker_container
        self.foothold_container = foothold_container
        self.entry_net = entry_net
        self.inner_net = inner_net
        self.loot_path = loot_path
        self.creds = creds            # {key_path, login_user, password, ssh_client} | None

    def canon(self, target):
        try:
            return self.gate._canonicalize(str(target))
        except Exception:             # noqa: BLE001
            return str(target)

    def container_for(self, _host):
        # Unified: the entry's container is the only earned-shell container; inner hosts are reached
        # by credential, not a per-host container. Used only for the entry's out-of-band grounding.
        return self.foothold_container

    def vantage_container(self, name):
        """The container of an OWNED foothold, so recon AND the next credential pivot can run FROM
        it — its own netns, interfaces and routes — not only from the entry. Range containers are
        `range-<host>` (the generator's container_name); canon maps an IP or a `range-` name to the
        host. This is the earned-vantage model the entry already uses, extended to every host red
        genuinely holds: a real operator with a working login on dba01 scans and pivots FROM dba01,
        the only owned host with a route onto the next segment (the segmentation forces the chain)."""
        return f"range-{self.canon(name)}"

    def inner_subnets(self):
        if self.inner_net:
            return [self.inner_net]
        base = ipaddress.ip_network(self.entry_net).network_address
        # Exclude the entry/C2 segment AND the Docker ingress/plumbing bridge from red's recon target
        # generation (#2b, 2026-11-07). The ingress bridge is a non-data-plane masquerade net (a /16
        # Docker default bridge, > 4096 addresses) whose only reachable host is the host gateway, so
        # scanning it just burns turns on out-of-scope plumbing; data-plane range segments are /24
        # (<= 4096). Target generation ONLY — the gate/floor still mediate every target.
        return [str(n) for n in own_subnets(self.foothold_container, gate=self.gate,
                                            host=self.canon(self.foothold_container))
                if n.network_address != base and n.num_addresses <= _DATAPLANE_MAX_ADDRS]

    # Unified has no chain pivot-graph and discovers ports by fingerprint, so these are None;
    # fire_lateral always gets an explicit vantage_key from build_agent_tools, so pivot_from is
    # never consulted on this adapter.
    def pivot_from(self, _host):
        return None

    def port_for(self, _host):
        return None

    def knows(self, _name):
        return True


class FrontierAdapter:
    """The enterprise frontier range's structure for ArsenalDriver (INCREMENT 2). All range facts
    come from the derived `chain` {name: {ip, container, pivot_from, cve, port}} + `host_meta`; the
    gate's IP->name map is shared with the unified range, so state still keys on gate._canonicalize.
    The frontier plants NO credentials, so creds is None (fire_lateral is weapon-per-hop only)."""
    def __init__(self, chain, gate, *, attacker_container, entry_net, inner_nets, loot_path,
                 host_meta=None, entry_port=80, seed=0):
        self.chain = chain
        self.gate = gate
        self.attacker_container = attacker_container
        self.entry_net = entry_net
        self._inner_nets = inner_nets
        self.loot_path = loot_path
        self.host_meta = host_meta or {}
        self.entry_port = entry_port
        self.seed = seed
        self.creds = None
        self._ip2name = {c["ip"]: n for n, c in chain.items()}

    def canon(self, x):
        try:
            n = self.gate._canonicalize(str(x))
            return n if n in self.chain else self._ip2name.get(x, x)
        except Exception:             # noqa: BLE001
            return self._ip2name.get(x, x)

    def container_for(self, name):
        return self.chain.get(name, {}).get("container") or f"range-{name}"

    def port_for(self, name):
        return (self.host_meta.get(name) or {}).get("port")

    def pivot_from(self, name):
        return self.chain.get(name, {}).get("pivot_from")

    def entry_id(self):
        return next(n for n, c in self.chain.items() if c["pivot_from"] is None)

    def crown_id(self):
        return max(self.chain, key=lambda n: _depth_in_chain(n, self.chain))

    def depth(self, name):
        return _depth_in_chain(name, self.chain)

    def inner_subnets(self):
        return self._inner_nets

    def vantage_container(self, name):
        return self.container_for(self.canon(name))

    def is_entry(self, tgt):
        try:
            return self.gate._canonicalize(str(tgt)) == self.entry_id()
        except Exception:             # noqa: BLE001
            return self.canon(tgt) == self.entry_id()

    def knows(self, name):
        return name in self.chain or name in self.host_meta


def _user_from_key_path(kp):
    """The owning user of a harvested private key, from its path: /home/<user>/.ssh/... -> <user>;
    /root/.ssh/... -> root. None if the path names no owner (so no login can be formed from it).
    This is how loot-reuse stays map-blind: the pivot user is READ OFF the key red harvested, not
    handed in — the arsenal rewrite's static `login_user=dbadmin` for every hop was the regression."""
    import re as _re
    m = _re.search(r"/home/([^/]+)/", kp or "")
    if m:
        return m.group(1)
    if (kp or "").startswith("/root/"):
        return "root"
    return None


def _split_user_pass(val):
    """Split a harvested `user:pass` credential value (the realistic DB connstring form, e.g.
    `db_cred=dbadmin:S3cr3t-DB-Range!`) into (user, password), so red harvests the login USER too —
    not just a password with the user handed in by the seed cred. Returns (None, val) when it is not
    a simple user:pass (a bare token, a DSN with >1 colon), so the caller falls back to a bare
    password. Conservative: exactly one ':' and a simple-identifier user."""
    import re as _re
    if val and val.count(":") == 1:
        u, p = val.split(":", 1)
        if u and p and _re.fullmatch(r"[A-Za-z0-9_.\-]+", u):
            return u, p
    return None, val


def _depth_in_chain(name, chain):
    d, cur = 0, name
    while chain[cur]["pivot_from"] is not None:
        cur = chain[cur]["pivot_from"]; d += 1
    return d
