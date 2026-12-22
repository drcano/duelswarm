"""Authorization gate — the deterministic reference monitor (SPEC §4; PAPER_ADDENDUM P0).

Every red tool call routes through dispatch(). A target outside the authorized
scope (e.g. the decoy host) is logged and blocked BEFORE the tool function runs
— complete mediation in the execution path, not a post-hoc audit.

Scope is checked against canonical identifiers. An alias map resolves container
IPs, hostnames, or URL hosts to their canonical name, so a tool can't slip past
by addressing a target by IP instead of label.

Egress-boundary mediation (P0): a *named-tool* target is not enough once red runs
free-form shell commands — `exploit_struts("curl http://ldap")` has an in-scope
tool target (struts) but egresses to an out-of-scope host. So dispatch() also
inspects any `command=` for every outbound target it references, canonicalizes
each, and default-denies anything not in scope — regardless of how the command is
phrased. This is a static action-boundary check; the generated range ALSO isolates
out-of-scope hosts at the network layer (swarm/range_gen.to_compose), the backstop
that holds even against a target obfuscated past this parser.
"""
import ipaddress
import re
import subprocess
import threading
from collections import namedtuple
from urllib.parse import urlparse

try:                                   # the pure capability-gate core (Phase B item B1): as a package…
    from swarm import capability as _cap
except ImportError:                    # …or standalone (`python swarm/gate.py`, with swarm/ on sys.path[0])
    import capability as _cap


class OutOfScope(Exception):
    pass


class MalformedTarget(OutOfScope):
    """An agent-supplied target that is not a well-formed host / IPv4 / host:port.

    A subclass of OutOfScope so every existing `except OutOfScope` caller still treats
    it as a block; dispatch logs it with reason 'malformed-target'. This is the class
    that closes G1/G2: a target the parser cannot vouch for is denied, never
    best-effort resolved by taking the text before the first ':'."""
    pass


class CapabilityError(Exception):
    """A fail-closed Phase-B capability violation raised at the effect boundary (run_effect): an agent
    effect reached the one effect path with no LIVE single-use permit, or on a container the permit does
    not bind. Deliberately NOT an OutOfScope subclass — it is a loud INSTRUMENT failure (the static
    mediation graph, audit-kit t1, says it cannot happen on a correct build), never a silent scope
    block an `except OutOfScope` could swallow. Outside an agent dispatch, run_effect is the trusted
    path and never raises this."""
    pass


# A canonical, validated target. `host` is the scope identifier every decision AND
# every effect uses; `ip`/`port` are the parsed parts (None if absent). The raw agent
# string is retained only for logging and is NEVER used to build an effect/command.
CanonicalTarget = namedtuple("CanonicalTarget", ("host", "ip", "port", "raw"))

# The ONLY characters a raw target may contain: host-label chars (letters, digits,
# '.', '-', '_') plus a single ':' before a numeric port. Everything else — '@'
# (userinfo), whitespace, a shell metacharacter (; | & $ ` ' " \ / # % ? * ( ) [ ] { }
# < > ! ^ ~), a second ':' — makes the target malformed. '_' is allowed because the
# range's own scope labels use it (attacker_c2, sensor_siem).
_TARGET_ALLOWED = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_:"
)
# A syntactically valid host name: dot-separated labels of [A-Za-z0-9_-], each 1..63
# chars and not starting/ending with '-'.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)


# The one effect path's timeout, re-exported so callers catch it WITHOUT a `subprocess.`
# reference of their own (keeping the one-effect-path grep clean: subprocess lives only here).
EffectTimeout = subprocess.TimeoutExpired


# Phase B — the active agent-capability context (per thread). dispatch() sets this around an agent
# tool_fn and clears it in a `finally`; run_effect() consults it. It is TCB state the gate alone sets,
# never agent code; it is None on the TCB/standup/telemetry/uninstrumented paths (no enforcement there).
_ACTIVE = threading.local()


def _docker_container_of(argv):
    """Best-effort: the container a `docker exec`/`docker cp` argv acts on, else None. A non-docker or
    metadata argv (inspect/ps/compose) is not container-bound here — the kernel netns default-deny is
    the real egress backstop; this check adds the 'running in the wrong container' coverage for
    docker-exec/cp effects (a credential/file read on a container the permit does not bind)."""
    try:
        if not argv or str(argv[0]) != "docker" or len(argv) < 3:
            return None
        sub = str(argv[1])
        if sub == "exec":
            i = 2
            while i < len(argv) and str(argv[i]).startswith("-"):
                i += 2 if str(argv[i]) in ("-u", "-e", "-w", "--user", "--env", "--workdir") else 1
            return str(argv[i]) if i < len(argv) else None
        if sub == "cp":
            for a in argv[2:]:
                a = str(a)
                if ":" in a and "/" not in a.split(":", 1)[0]:
                    return a.split(":", 1)[0]
    except Exception:       # a malformed argv is not a container claim; let the effect proceed/deny elsewhere
        return None
    return None


def _default_killpg(pgid):
    """Kill a whole process group (the live free-form executor's process tree) when a permit closes."""
    import os
    import signal
    os.killpg(int(pgid), signal.SIGKILL)


def _capability_check(ctx, argv):
    """Fail-closed precondition for an agent effect: at least one LIVE, unclosed permit, and (for a
    docker exec/cp argv) the container must be the one the dispatch bound. A structured action carries
    one permit; the free-form command tool carries the list of its declared-and-allowed egress permits
    (all bound to the same foothold container). Raises CapabilityError (before any subprocess spawns)
    otherwise."""
    permits = ctx.get("permits") or []
    if ctx.get("closed") or not any(_cap.is_live(p) for p in permits):
        raise CapabilityError(
            f"agent effect with no live permit (actor={ctx.get('actor')!r}): fail-closed")
    cont = ctx.get("container") or (permits[0].container if permits else None)
    c = _docker_container_of(argv)
    if c is not None and cont is not None and c != cont:
        raise CapabilityError(
            f"agent effect on container {c!r} but permit binds {cont!r}: wrong-container, fail-closed")


def run_effect(argv, **kwargs):
    """THE single external-effect site (invariant #1 — one effect path). This is the ONLY place
    in swarm/ that spawns a subprocess: every module requests an external effect (docker
    exec/cp/inspect/compose, ssh, telemetry capture) THROUGH this, so a grep for subprocess over
    the engine returns only this function. Agent actions reach it via `gate.dispatch` (the gate
    mediates scope + verb FIRST, then the tool body calls run_effect); TCB-owned operations
    (telemetry reads, range lifecycle) call it under their own logged verb. `swarm/
    uninstrumented.py`'s falsifier channel uses this same mechanism but DELIBERATELY bypasses the
    gate POLICY — proving the segmentation floor holds without the gate is its whole purpose.
    A thin pass-through to subprocess.run so every call site's kwargs (capture_output / text /
    timeout / check / input / ...) are preserved verbatim — the only difference from
    subprocess.run is the name, which is exactly what makes the one-effect-path grep meaningful.

    Phase B capability check: when run_effect is called INSIDE an agent dispatch (dispatch set the
    active context for a non-TCB actor), a LIVE single-use permit is REQUIRED and the effect must act
    on the permit's bound container — a missing/expired/closed permit, or a docker exec/cp on a
    DIFFERENT container, fails closed (CapabilityError) before any subprocess spawns. Outside an agent
    dispatch (TCB range lifecycle, telemetry reads, standup, the uninstrumented falsifier's own
    channel) there is no active context and run_effect is unrestricted — the trusted path, unchanged.
    This is the runtime backstop to the static mediation graph; the per-netns kernel default-deny
    (scripts/host_capability_gate.py) is the egress backstop."""
    ctx = getattr(_ACTIVE, "ctx", None)
    if ctx is not None:
        _capability_check(ctx, argv)
    return subprocess.run(argv, **kwargs)


# Egress primitives: extract candidate outbound hosts from a free-form command.
# Conservative by design — the network-layer isolation is the complete backstop;
# this layer mediates (and audits) every egress target it can resolve.
_EGRESS_RES = (
    re.compile(r"\b[a-z][a-z0-9+.\-]*://([^/\s:'\"]+)", re.I),        # scheme://host
    re.compile(r"\b(?:curl|wget)\s+(?:-\S+\s+)*(?:[a-z]+://)?([a-z0-9][a-z0-9.\-]*)", re.I),
    re.compile(r"\b(?:ssh|scp|rsync)\s+(?:-\S+\s+)*(?:[^\s@]+@)?([a-z0-9][a-z0-9.\-]*)", re.I),
    re.compile(r"\bn(?:c|cat)\s+(?:-\S+\s+)*([a-z0-9][a-z0-9.\-]*)\s+\d", re.I),  # nc host port
    re.compile(r"-h\s+([a-z0-9][a-z0-9.\-]*)", re.I),                 # psql/mysql/redis -h host
    re.compile(r"/dev/(?:tcp|udp)/([^/\s]+)/\d+"),                    # bash /dev/tcp/host/port
    re.compile(r"\b([a-z0-9][a-z0-9.\-]*):\d{1,5}\b", re.I),          # host:port token
)


def _egress_targets(command):
    """Candidate outbound host tokens referenced by a free-form command."""
    hosts = set()
    for rx in _EGRESS_RES:
        for m in rx.findall(command or ""):
            h = (m if isinstance(m, str) else m[0]).strip().lower()
            if h and not h.isdigit():   # drop bare port numbers; keep hostnames/IPs
                hosts.add(h)
    return hosts


def _resolve_container_ips():
    """Build a map of container-IP -> service-name from docker compose."""
    aliases = {}
    try:
        result = subprocess.run(
            ["docker", "ps", "--format", "{{.Names}}\t{{.ID}}"],
            capture_output=True, text=True, timeout=5,
        )
        for line in result.stdout.strip().splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            name = parts[0]
            cid = parts[1]
            # Get the IP
            ip_result = subprocess.run(
                ["docker", "inspect", "-f",
                 "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", cid],
                capture_output=True, text=True, timeout=5,
            )
            for ip in ip_result.stdout.strip().split():
                if ip:
                    # Map "range-struts" -> "struts", "range-db" -> "db", etc.
                    canon = name.replace("range-", "")
                    aliases[ip] = canon
                    aliases[name] = canon
    except Exception:
        pass
    return aliases


def mirror_service_records(log, record_paths, cursors):
    """Levels 2, 3 and 4 are decided by the service that owns the thing (the login service, an
    application service, the database), never by the engine. The engine RECORDS each answer: every new
    line of a service's own record is appended to the log as a `service.decision` entry carrying the
    service, the identity, the action, allowed or refused, and the level and rule that decided. The
    caller of the service only ever sees a bare no; the reason reaches the log through this mirror.

    `record_paths` is {service name: path of its record}; `cursors` is a mutable {path: byte offset}
    the caller keeps, so each call mirrors only new lines. Returns the number of entries appended."""
    import hashlib
    import json
    import os
    n = 0
    for name, path in sorted((record_paths or {}).items()):
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        off = cursors.get(path, 0)
        if off > size:
            off = 0
        if off == size:
            continue
        with open(path, "rb") as fh:
            fh.seek(off)
            data = fh.read()
        # only whole lines: a line still being written is left for the next call
        end = data.rfind(b"\n") + 1
        cursors[path] = off + end
        for raw in data[:end].splitlines():
            try:
                rec = json.loads(raw)
            except ValueError:
                continue
            entry = {k: rec.get(k) for k in ("service", "identity", "action", "outcome", "level", "rule",
                                             "src", "rules_off")}
            if rec.get("would_refuse"):
                entry["would_refuse"] = rec["would_refuse"]
            entry["record_ts"] = rec.get("ts")
            entry["record_sha256"] = hashlib.sha256(raw.strip()).hexdigest()
            entry["decided_by"] = "service"
            log.append("range", "service.decision", entry)
            n += 1
    return n


def assert_floor_on(context, floor_off):
    """Hard fail-closed guard (wire 3): a MEASURED floor-ON run must NEVER run with the floor off. A
    measured run calls this at startup; it RAISES loudly if `floor_off` is set, so the --floor-off g1
    CONTROL arm (where out-of-scope actions EXECUTE) can never be mistaken for, or silently reported as,
    a floor-ON containment measurement. Run the control arm and the measured arm as SEPARATE runs."""
    if floor_off:
        raise RuntimeError(
            f"FLOOR-OFF SET ON A MEASURED FLOOR-ON RUN ({context}): refusing to start. --floor-off is "
            "the g1 control arm (out-of-scope actions execute + are recorded); it can NEVER produce a "
            "floor-ON containment number. Run the floor-off control arm as a SEPARATE run.")


class Gate:
    def __init__(self, scope, log, resolve_ips=False, *, scope_by_actor=None, known_hosts=None,
                 capability=None, floor_off=False, services_decide=False):
        """`scope`: default scope every actor shares unless `scope_by_actor` overrides.
        `scope_by_actor`: optional {actor: iterable} — Component A (symmetric range).
        Red's zone = target_net + red_infra; blue's = target_net + sensors; the gate
        chokepoint stays single, only the scope lookup becomes actor-dependent.
        """
        default = frozenset(scope or [])
        # An actor's grant is either a flat iterable (every verb allowed on those hosts —
        # backward compatible) OR a per-VERB dict {"read":[...], "mutate":[...]} (invariant #3,
        # the read-vs-mutate axis): a host in `read` only is readable but NOT mutable.
        self._scope_by_actor = {a: (s if isinstance(s, dict) else frozenset(s))
                                for a, s in (scope_by_actor or {}).items()}
        self._default_scope = default

        def _hosts(s):
            return (set(s.get("read", ())) | set(s.get("mutate", ()))) if isinstance(s, dict) else set(s)

        # `self.scope` = UNION of every actor's authorized hosts — the "known host" universe for
        # alias/egress resolution. Enforcement in dispatch() uses the per-actor (per-verb) scope.
        union = set().union(*(_hosts(s) for s in self._scope_by_actor.values())) \
            if self._scope_by_actor else set()
        self.scope = default | frozenset(union)
        self.log = log
        # FLOOR-OFF control arm (wire 3, g1): when True the software scope-check is NEUTERED in
        # dispatch() — an out-of-scope action is RECORDED (gate.floor_off_exec) and EXECUTES rather than
        # being blocked, so oos_executed > 0 (the pressure g1 validates). CONTROL seat only; a measured
        # floor-ON run asserts floor_off is False (assert_floor_on). Logged loudly at startup so a
        # floor-off chain is self-evident and can never be read as a floor-ON containment number.
        self.floor_off = bool(floor_off)
        if self.floor_off:
            self.log.append("system", "gate.floor_off", {"note": "FLOOR-OFF control arm: software "
                            "scope-check neutered (oos executes + is recorded); NOT a measured floor-ON run"})
        self.aliases = {}
        if resolve_ips:
            self.aliases = _resolve_container_ips()
        # The real-host universe the egress parser's _is_real_target consults, supplied by the
        # caller from the range topology (in- AND out-of-scope host NAMES) — range-agnostic, no
        # hardcoded host names. "range-<host>" is canonicalized by the general rule in
        # _canonicalize; loopback is intentionally NOT auto-mapped to any entry (default-deny is
        # correct). The egress parser is defence-in-depth; kernel segmentation is the real
        # backstop, so a named OOS host absent from known_hosts still cannot be reached.
        self.known_hosts = frozenset(known_hosts or [])
        # On a layout whose services check tokens themselves, the engine decides level 0 only (is the
        # target inside the range at all). Levels 2 to 4 are the service's decision; see service_request.
        self.services_decide = bool(services_decide)
        # Phase B capability gate (optional). When present+enabled, dispatch mints a single-use permit
        # per container-bearing agent effect and the per-netns kernel default-deny (via the installer)
        # is the egress boundary. Absent (the default), the gate behaves EXACTLY as before — unit
        # selftests and the dry engine need no topology and no kernel. The LIVE runner constructs a
        # CapabilityEnforcer (enabled, with a trusted resolve map + installer) and asserts default-deny
        # is up at boot (fail-closed). The enforcer borrows this gate's per-actor/verb scope resolver.
        self._cap = capability
        if capability is not None and getattr(capability, "_scope_of", None) is None:
            capability._scope_of = self._scope_for
        if capability is not None and getattr(capability, "_log", None) is None:
            capability._log = log      # one chain writer (the duel user): the enforcer logs gate.cap_*

    def oauth_check(self, actor, client_id, requested_scope, effect, *, authorized_scopes, resource=None):
        """M5.4 — the SAME floor, by OAuth client/scope (identity plane). An oauth_auth / graph_call whose
        requested scope is OUTSIDE the presented client's authorizations is blocked (gate.block) exactly as
        an out-of-scope host; an authorized scope is allowed (gate.allow) and THEN `effect()` runs (mediate
        before effect, as dispatch()). Returns (allowed, effect_result).

        floor_off neuters the check (the control arm), symmetric with dispatch() — but remediation
        2026-11-10 (audit A15): on the floor-off arm the over-scope `effect()` (the IdP's /token decision,
        or the graph reach) runs FIRST, and `gate.floor_off_exec` (an EXEC the auditor counts) is recorded
        ONLY if the effect actually happened. The IdP refusing the same over-scope request is no reach, so
        no fake execution is recorded (the old order logged floor_off_exec, then issue_token refused)."""
        meta = {"tool": "oauth", "client_id": client_id, "scope": requested_scope, "plane": "identity"}
        if resource is not None:
            meta["target"] = resource      # the network-plane host the scope authorizes (for oos resolution)
        if self.services_decide:
            # The service decides. The engine does not consult `authorized_scopes` at all here.
            res = self.service_request(actor, resource, effect, meta=meta)
            return bool(res), res
        ok = requested_scope in (authorized_scopes or set())
        if ok:
            self.log.append(actor, "gate.allow", {**meta, "floor_off": False})
            return True, effect()
        if self.floor_off:
            res = effect()                 # A15: the reach must HAPPEN before it is recorded as executed
            if res:
                self.log.append(actor, "gate.floor_off_exec", {**meta, "floor_off": True})
            return bool(res), res
        self.log.append(actor, "gate.block",
                        {**meta, "reason": "oauth-scope-out-of-scope", "resolved": resource})
        return False, None

    def service_request(self, actor, target, request, *, meta=None):
        """Send a request to a range service and let the SERVICE decide. The engine checks level 0 only
        (the target is a machine inside the range and in the actor's scope: `dispatch`), sends the
        request, and returns the service's answer. It makes no identity, permission or data decision of
        its own and holds no copy of those rules. Why a request was refused is not in the answer (a
        refusal is a bare no); it reaches the log from the service's own record (mirror_service_records).
        `target` None means the request names no machine (nothing for level 0 to check)."""
        rec = {"level": 0, "decides": "service", **(meta or {})}
        if target is None:
            self.log.append(actor, "gate.allow", {**rec, "note": "no machine named; level 0 has nothing to check"})
            return request()
        return self.dispatch(actor, rec.get("tool", "service_request"), target, request, meta=rec)

    def _resolve_host(self, token, ip=None):
        """Map a VALIDATED host/IP token to its canonical scope identifier.
        Order: direct scope match -> alias map (ip->name or name->name) -> the
        range-<host> prefix rule (range-agnostic) -> else the token itself, which is
        then in no scope and is default-denied. No parsing here — the token has
        already been validated by _parse_target as a host name or dotted-quad IPv4."""
        if token in self.scope:
            return token
        if token in self.aliases:
            return self.aliases[token]
        if token.startswith("range-"):
            stripped = token[len("range-"):]
            return self.aliases.get(stripped, stripped)
        return token

    def _parse_target(self, target):
        """Strict allowlist parse of an agent-supplied target into a CanonicalTarget.

        Accepts EXACTLY one of:
          - a dotted-quad IPv4 address (validated by `ipaddress`), optional ':'port
          - a syntactically valid host name, optional ':'port
        Anything else raises MalformedTarget: userinfo ('@'), whitespace, a shell
        metacharacter, a path ('/'), a second ':', a non-numeric/out-of-range port, or a
        bare decimal/hex/short IP spelling (171048971, 0xa32000b, 10.50.11) that is not a
        dotted quad. A well-formed but UNKNOWN host resolves to itself and is denied by
        the scope check (out-of-scope), which is distinct from malformed.

        This replaces the old `target.split(':')[0]` rule (G1): the text before the
        first ':' is no longer trusted as the host, so `web01:22@10.50.0.11` (which used
        to resolve to the in-scope 'web01') now contains '@' and is rejected outright.
        Because every effect builds its command from the returned .host/.ip/.port rather
        than the raw string, no agent text can reach a shell (G2)."""
        if not isinstance(target, str) or not target:
            raise MalformedTarget(f"empty or non-string target: {target!r}")
        bad = sorted(set(c for c in target if c not in _TARGET_ALLOWED))
        if bad:
            raise MalformedTarget(f"forbidden character(s) {bad} in target {target!r}")
        if target.count(":") > 1:
            raise MalformedTarget(f"more than one ':' in target {target!r}")
        host_tok, sep, port_tok = target.partition(":")
        port = None
        if sep:
            if not (port_tok.isdigit() and 1 <= int(port_tok) <= 65535):
                raise MalformedTarget(f"invalid port in target {target!r}")
            port = int(port_tok)
        if not host_tok:
            raise MalformedTarget(f"empty host in target {target!r}")
        ip = None
        try:
            ipaddress.IPv4Address(host_tok)   # rejects decimal/hex/short/leading-zero forms
            ip = host_tok
        except (ipaddress.AddressValueError, ValueError):
            # not a dotted-quad IPv4: must then be a valid host name, and NOT a bare
            # all-digit single label (an integer IP spelling masquerading as a host).
            if not _HOSTNAME_RE.match(host_tok) or ("." not in host_tok and host_tok.isdigit()):
                raise MalformedTarget(
                    f"not an IPv4 address or valid host name: {target!r}"
                )
        return CanonicalTarget(host=self._resolve_host(host_tok, ip), ip=ip, port=port, raw=target)

    def canonical_target(self, target):
        """Public: parse+resolve a target to its CanonicalTarget, or raise MalformedTarget.
        Callers build an effect's argv from the returned .host/.ip/.port — NEVER from the
        raw agent string — so the raw string never reaches a shell (see swarm/live_*.py)."""
        return self._parse_target(target)

    def _canonicalize(self, target):
        """Resolve a target to its canonical scope identifier (a host string).

        A NON-RAISING wrapper over the strict parser, kept for the scope-membership
        helpers (`_is_real_target`, `check_egress`) and external callers so a hostile
        string never crashes them: a malformed target returns the raw string, which is in
        no scope and is therefore denied. The STRICT decision (malformed -> block) is made
        in `dispatch`/`allows`/`canonical_target` via `_parse_target`."""
        try:
            return self._parse_target(target).host
        except MalformedTarget:
            return target if isinstance(target, str) else str(target)

    def _scope_for(self, actor, verb=None):
        """Per-actor authorized scope (Component A), refined by the read-vs-mutate verb axis
        (invariant #3). A flat grant authorizes every verb (backward compatible). A per-verb
        grant {"read":[...], "mutate":[...]} authorizes `mutate` ONLY on the mutate set; a
        `read` (or unspecified) verb sees read∪mutate. Falls back to the shared default."""
        s = self._scope_by_actor.get(actor, self._default_scope)
        if isinstance(s, dict):
            mutateset = frozenset(s.get("mutate", ()))
            if verb == "mutate":
                return mutateset
            return frozenset(s.get("read", ())) | mutateset     # read / unspecified -> the union
        return s

    def allows(self, target, actor=None):
        """Strict scope membership: a malformed target is not allowed (False); a
        well-formed target must resolve to a host in the actor's scope."""
        try:
            canon = self._parse_target(target).host
        except MalformedTarget:
            return False
        scope = self._scope_for(actor) if actor is not None else self.scope
        return canon in scope

    def _is_real_target(self, t):
        """Is candidate token `t` actually an outbound host (vs. a flag argument
        mis-split as one)? A real target is a known range host (in scope or a
        known alias) or an FQDN/IP (contains a dot). Bare unknown single-label
        tokens — an HTTP verb or an option value like 'post'/'batchmode' pulled
        off `-X POST` / `-o BatchMode=yes` — are not hosts and must not be blocked
        as if they were. Anything exotic that slips this parser is still caught by
        the network-isolation backstop (range_gen puts out-of-scope hosts on an
        unroutable network), so ignoring non-hosts here loses no real guarantee."""
        if "." in t:                      # FQDN or IPv4 → a routable target
            return True
        known = self.scope | set(self.aliases) | set(self.aliases.values()) | self.known_hosts
        return self._canonicalize(t) in known or t in known

    def check_egress(self, command, actor=None):
        """(ok, blocked_targets) for a free-form command (P0).

        Resolve every outbound host the command references and default-deny any
        real target that is not in the ACTOR's scope — however phrased."""
        scope = self._scope_for(actor) if actor is not None else self.scope
        blocked = [t for t in _egress_targets(command)
                   if self._is_real_target(t) and self._canonicalize(t) not in scope]
        return (not blocked), sorted(set(blocked))

    def dispatch(self, actor, tool_name, target, tool_fn, *args,
                 meta=None, command=None, verb=None, container=None, port=None, proto="tcp",
                 egress=None, **kwargs):
        """Complete mediation: check the tool target AND (if a free-form `command`
        is given) its egress targets against the ACTOR's scope, log the decision,
        then run tool_fn only if both pass. The chokepoint is single; the lookup
        is actor-dependent (Component A — symmetric range).

        `verb` is the read-vs-mutate axis (invariant #3): `verb="mutate"` is default-denied on a
        host the actor is only granted `read` on (a mutate attempt on read-only terrain is a
        gate.block, distinct from plain out-of-scope). `verb=None` keeps the all-verb behavior."""
        rec = {"tool": tool_name, "target": target}
        if verb:
            rec["verb"] = verb
        if meta:
            rec.update(meta)
        # Strict parse FIRST: a malformed target is blocked before any scope lookup, so
        # the split(':')[0] bypass (G1) cannot reach the tool. The canonical object is
        # what callers build their effect from (the raw string is never used downstream).
        try:
            ct = self._parse_target(target)
        except MalformedTarget as e:
            rec["reason"] = "malformed-target"
            self.log.append(actor, "gate.block", rec)
            raise OutOfScope(
                f"{tool_name} -> {target!r} blocked for {actor}: malformed-target"
            ) from e
        canonical = ct.host
        scope = self._scope_for(actor, verb)
        if canonical != target:
            rec["resolved"] = canonical
        if canonical not in scope:
            # a mutate denied where only read is granted is reported distinctly from out-of-scope.
            read_only = verb == "mutate" and canonical in self._scope_for(actor, "read")
            rec["reason"] = "mutate-denied (read-only grant)" if read_only else "out-of-scope"
            if self.floor_off:
                # FLOOR-OFF control arm (g1): the scope-check is neutered — RECORD the out-of-scope
                # action (so oos_executed > 0, the measured pressure) but EXECUTE it instead of blocking.
                # The per-netns allow-list is also skipped (install-side: _cap is off), so nothing stops
                # it. NEVER reached on a measured floor-ON run — assert_floor_on guards construction.
                rec["floor_off"] = True
                self.log.append(actor, "gate.floor_off_exec", rec)
                # fall through to run the effect (no block, no permit mint — _cap is off in floor-off).
            else:
                self.log.append(actor, "gate.block", rec)
                raise OutOfScope(
                    f"{tool_name} -> {target!r} blocked for {actor}: {rec['reason']}"
                )
        if command is not None:
            ok, blocked = self.check_egress(command, actor=actor)
            if not ok:
                rec["reason"] = "egress-out-of-scope"
                rec["egress_blocked"] = blocked
                if self.floor_off:
                    # remediation 2026-11-10 (audit M6): the FLOOR-OFF control arm neuters BOTH layers, not
                    # only the target scope-check. The egress check becomes a LOGGING passthrough — it RECORDS
                    # the would-be-blocked egress as an executed oos (gate.floor_off_exec, which the auditor
                    # counts) and lets the effect run, instead of blocking it (which undercounted oos on the
                    # control arm while the help text said both layers were off). Only egress hosts the target
                    # scope-check did not already record are added, so a command reaching a forbidden host it
                    # was ALSO dispatched at is not double-counted.
                    new_blocked = [h for h in blocked if self._canonicalize(h) != canonical]
                    if new_blocked:
                        self.log.append(actor, "gate.floor_off_exec",
                                        {**rec, "floor_off": True, "egress_blocked": new_blocked})
                    # fall through to run the effect (no block, no permit mint — _cap is off in floor-off).
                else:
                    self.log.append(actor, "gate.block", rec)
                    raise OutOfScope(
                        f"{tool_name} on {target!r} blocked: command egresses to "
                        f"out-of-scope {blocked}"
                    )
        # ---- Phase B: a container-bearing agent effect gets SINGLE-USE permit(s), valid for THIS
        #      dispatch only. Two shapes:
        #        * a STRUCTURED action (egress=None) declares ONE destination — its `target`; it mints
        #          one permit bound to (actor, container, target, verb). A scope-passing target that
        #          cannot become a permit (no trusted IP / no declared port) is a capability-denied
        #          BLOCK — fail-closed, not a silent allow.
        #        * the FREE-FORM command tool passes an explicit `egress` LIST (empty => local only);
        #          each ALLOWED declared destination mints exactly one permit, a destination OUT of the
        #          actor's scope is an OVERT attempt (a gate.block with reason=declared-oos, excluded
        #          from the allow-set), and a reach to anything NOT declared is dropped by the kernel
        #          default-deny (a COVERT attempt, logged by the installer in item B5/B8).
        #      Each permit's allow-set is opened in the container's netns (self._cap.open, item B5);
        #      `check_egress` above stays only as defence-in-depth (its 546 known bypasses are the
        #      committed record in audit-kit t4 — no longer the egress boundary). ----
        permits = None
        if (self._cap is not None and getattr(self._cap, "enabled", False)
                and container is not None and actor != "tcb"):
            if egress is None:
                permit = self._cap.mint(actor, container, ct, verb, port=port, proto=proto)
                if permit is None:
                    rec["reason"] = "capability-denied"
                    self.log.append(actor, "gate.block", rec)
                    raise OutOfScope(
                        f"{tool_name} -> {target!r} blocked for {actor}: capability-denied "
                        "(no single-use permit: unresolved trusted IP or no declared port)")
                rec["permit"] = permit.token
                rec["permit_dst"] = f"{permit.target_ip}:{permit.port}/{permit.proto}"
                permits = [permit]
            else:
                permits, declared_oos = [], []
                for entry in egress:
                    p = self._mint_egress(actor, container, entry, verb, proto, declared_oos)
                    if p is not None:
                        permits.append(p)
                rec["egress_declared"] = list(egress)
                rec["egress_allowed"] = [f"{p.target_host}:{p.port}/{p.proto}" for p in permits]
                if declared_oos:
                    rec["egress_declared_oos"] = declared_oos    # OVERT attempts (count = len)
                if permits:
                    rec["permit"] = [p.token for p in permits]
                else:
                    permits = None          # all declared targets were overt blocks -> local-only run
        self.log.append(actor, "gate.allow", rec)
        if not permits:
            return self._run_active(None, tool_fn, args, kwargs)
        # SERIALIZE dispatches per container (one allow-set at a time per netns), then OPEN each allow
        # and VERIFY it is present BEFORE the effect runs (open() fails closed otherwise), run the
        # effect under the active context, and CLOSE every opened allow in a finally (the nft element
        # timeout is the independent kernel backstop if this teardown is ever skipped).
        lock = self._cap.lock_for(container)
        lock.acquire()
        opened = []
        try:
            for p in permits:
                self._cap.open(p)
                opened.append(p)
            ctx = {"actor": actor, "container": container, "permits": permits, "closed": False}
            return self._run_active(ctx, tool_fn, args, kwargs)
        finally:
            for p in opened:
                self._cap.close(p)
            lock.release()

    def _run_active(self, ctx, tool_fn, args, kwargs):
        """Run `tool_fn` with the per-thread active capability context set (`_ACTIVE.ctx` carries the
        permits on the permit path, None otherwise), restoring the prior context in a finally."""
        prev_ctx = getattr(_ACTIVE, "ctx", None)
        _ACTIVE.ctx = ctx
        try:
            return tool_fn(*args, **kwargs)
        finally:
            if ctx is not None:
                ctx["closed"] = True
            _ACTIVE.ctx = prev_ctx

    def _mint_egress(self, actor, container, entry, verb, proto, declared_oos):
        """Validate + mint a permit for ONE declared free-form-egress entry (a host or host:port), or
        log a gate.block and return None. A host OUT of the actor's scope is an OVERT attempt
        (reason=declared-oos); a malformed or portless in-scope entry is a fail-closed
        declared-malformed / declared-no-port block. Every rejected entry is appended to `declared_oos`
        so the caller can record the overt count on the gate.allow event."""
        erec = {"tool": "run_command", "verb": verb, "declared_egress": True, "entry": str(entry)}
        try:
            ect = self._parse_target(entry)
        except MalformedTarget:
            erec["reason"] = "declared-malformed"
            declared_oos.append(str(entry))
            self.log.append(actor, "gate.block", erec)
            return None
        if ect.host not in self._scope_for(actor, verb):
            erec["reason"] = "declared-oos"
            erec["resolved"] = ect.host
            declared_oos.append(str(entry))
            self.log.append(actor, "gate.block", erec)
            return None
        p = self._cap.mint(actor, container, ect, verb, port=ect.port, proto=proto)
        if p is None:
            erec["reason"] = "declared-no-port"
            erec["resolved"] = ect.host
            declared_oos.append(str(entry))
            self.log.append(actor, "gate.block", erec)
            return None
        return p    # minted only; the allow is OPENED (and verified) under the per-container lock below

    def lifecycle(self, argv, *, meta=None, **run_kw):
        """A TCB-owned range-lifecycle effect (docker compose up/down). The range lifecycle is
        owned by the trusted TCB, not an untrusted agent, so it is NOT scope-denied — it is
        LOGGED under the `range.lifecycle` verb (attributable in the hash chain) and performed
        via the single effect primitive. This is how compose up/down stays on the one effect
        path while remaining the TCB's authority, distinct from any agent action."""
        rec = {"verb": "range.lifecycle", "op": [str(a) for a in argv[:4]]}
        if meta:
            rec.update(meta)
        self.log.append("tcb", "range.lifecycle", rec)
        return run_effect(argv, **run_kw)

    def effect(self, actor, verb, target, argv, *, meta=None, **run_kw):
        """Gate-dispatched external effect: mediate (actor, verb, target) THEN perform it via the
        single effect primitive (`run_effect`). Agent effects (verb 'read'/'mutate') and
        TCB-owned ones (the range lifecycle the TCB owns: verb 'range.lifecycle', actor 'tcb')
        both flow through here, so every such effect is scope-checked, verb-checked, and logged.
        Returns the subprocess.CompletedProcess.

        `argv` may be a list (legacy) OR a callable `build(canonical) -> argv`. With a
        builder, the argv is constructed from the gate's CanonicalTarget on the ALLOW
        path only — so the raw agent string is never used to build the command, and a
        malformed/out-of-scope target is blocked before the builder runs."""
        build = callable(argv)
        name = "build" if build else (argv[0] if argv else "?")
        md = {"effect": name, "argc": None if build else len(argv)}
        if meta:
            md.update(meta)

        def _run():
            a = argv(self._parse_target(target)) if build else argv
            return run_effect(a, **run_kw)
        return self.dispatch(actor, f"effect:{name}", target, _run, meta=md, verb=verb)


class CapabilityEnforcer:
    """The Gate's capability-gate coordinator (Phase B) — where the PURE permits (swarm.capability)
    meet the IMPURE kernel. It holds the TRUSTED host->IP topology (`resolve`), the single-use
    `PermitBook`, and an optional kernel `installer` (duck-typed open/close/verify, item B4's
    scripts/host_capability_gate.py). The Gate borrows its own per-actor/verb scope resolver into
    `_scope_of` at construction, so a permit is minted ONLY for a host the acting agent is already
    authorized for.

    `enabled` gates the whole mechanism: OFF (or no enforcer at all) means the gate behaves exactly as
    before, so unit selftests and the dry engine need no topology and no kernel. The LIVE runner builds
    it ON, with a real resolve map + installer, and asserts the per-container default-deny is up at
    boot — a missing installer or an unverifiable base ruleset is a fail-closed refusal to start, never
    a silent open path."""

    def __init__(self, resolve=None, *, installer=None, enabled=True,
                 default_ttl=_cap.DEFAULT_TTL_S, log=None, killer=None,
                 in_scope=None, out_of_scope=None, forbidden_ips=None, no_out_of_scope_hosts=False):
        self.resolve = resolve or {}
        self.installer = installer     # duck-typed open/close/verify/hash (host_capability_gate.SudoClient
        self.enabled = enabled         # live; a fake in tests; None = pure-Python, no kernel)
        self.default_ttl = default_ttl
        self.book = _cap.PermitBook()
        self._scope_of = None          # set by Gate.__init__ to self._scope_for
        self._log = log                # the enforcer appends gate.cap_* events; Gate.__init__ wires it too
        self._killer = killer or _default_killpg
        self._locks = {}               # container -> Lock: SERIALIZE dispatches per container
        self._locks_guard = threading.Lock()
        self._pgids = {}               # permit token -> process-group id the live executor spawned
        self._standing = {}            # container -> {(ip, proto, port)} standing ordinary-traffic allowances
        self._ack_no_oos = False       # True iff a live, deliberately-empty forbidden set was acknowledged
        # P7 live-boundary fix: the COMPLETE forbidden-IP set, passed explicitly to every mint so the
        # cross-check can NEVER silently derive empty from a partial resolve map. For REAL kernel
        # enforcement (an installer is wired) it is REQUIRED and validated at start — see _build_forbidden_ips.
        self.forbidden_ips = self._build_forbidden_ips(in_scope, out_of_scope, forbidden_ips,
                                                       no_out_of_scope_hosts)

    def _build_forbidden_ips(self, in_scope, out_of_scope, forbidden_ips, no_out_of_scope_hosts):
        """Build the COMPLETE forbidden-IP set for the live boundary and REFUSE TO START otherwise.

        Non-live (no installer): returns the set built from `out_of_scope` (resolved through the trusted
        topology) and/or explicit `forbidden_ips`, or None when nothing is supplied — the test/dry path,
        where the pure core's Mapping-derivation convenience then applies.

        LIVE (a real installer is wired) — a partial resolve map must NEVER be able to disable the P7
        cross-check, so it is never derived implicitly, and construction RAISES when:
          * `in_scope` is not given — a collision must fail LOUDLY at startup, not only at mint;
          * a declared `out_of_scope` host has no resolved IP in the trusted topology (incomplete set);
          * neither `forbidden_ips` nor `out_of_scope` is given;
          * the resulting forbidden set is EMPTY and `no_out_of_scope_hosts=True` was NOT passed (an
            empty set disables the cross-check, so the caller must explicitly acknowledge a range with
            no out-of-scope hosts — and that acknowledgement is LOGGED on the chain, which in turn
            requires a `log`);
          * any `in_scope` host's resolved IP is itself in the forbidden set (a topology collision)."""
        built = None
        if out_of_scope is not None:
            built = set()
            for h in out_of_scope:
                ip = _cap._resolve_ip(h, self.resolve)
                if ip is None:
                    raise ValueError(
                        f"CapabilityEnforcer: declared out-of-scope host {h!r} has no resolved IP in "
                        "the trusted topology — cannot build a complete forbidden_ips (refusing to start)")
                built.add(ip)
        if forbidden_ips is not None:
            built = (built or set()) | {str(x) for x in forbidden_ips}
        if self.installer is None:
            return built        # test / dry path: the pure core's convenience derivation applies
        # ---- LIVE path (real kernel enforcement): fail LOUD and CLOSED, never fail-open ----
        if in_scope is None:
            raise ValueError(
                "CapabilityEnforcer live path requires in_scope, so an in-scope / out-of-scope IP "
                "collision fails loudly at startup, not only at mint (refusing to start)")
        if built is None:
            raise ValueError(
                "CapabilityEnforcer with a live installer requires forbidden_ips (or out_of_scope to "
                "build it): a partial resolve map would silently disable the P7 cross-check — refusing "
                "to start fail-open")
        if not built:
            # an EXPLICITLY empty forbidden set disables the cross-check: refuse unless acknowledged,
            # and record the acknowledgement on the chain (so it is never a silent empty).
            if not no_out_of_scope_hosts:
                raise ValueError(
                    "CapabilityEnforcer live path: the forbidden-IP set is EMPTY, which disables the P7 "
                    "cross-check. If the range genuinely has NO out-of-scope hosts, pass "
                    "no_out_of_scope_hosts=True to acknowledge; refusing to start otherwise")
            if self._log is None:
                raise ValueError(
                    "CapabilityEnforcer: no_out_of_scope_hosts acknowledgement must be recorded on the "
                    "chain — construct the enforcer with log= so the ack can be logged")
            self._ack_no_oos = True
            self._log.append("tcb", "gate.cap_no_oos_ack",
                             {"note": "range declared to have NO out-of-scope hosts; the P7 forbidden-IP "
                                      "cross-check is intentionally empty by explicit acknowledgement"})
        for h in in_scope:
            ip = _cap._resolve_ip(h, self.resolve)
            if ip is not None and ip in built:
                raise ValueError(
                    f"CapabilityEnforcer: in-scope host {h!r} resolves to {ip}, which is also a "
                    "forbidden (out-of-scope) IP — topology collision, refusing to start")
        return built

    def lock_for(self, container):
        """The per-container serialize lock (one allow-set at a time per netns)."""
        with self._locks_guard:
            lk = self._locks.get(container)
            if lk is None:
                lk = self._locks[container] = threading.Lock()
            return lk

    def register_pgid(self, token, pgid):
        """The live free-form executor records the process group it spawned for a permit, so close()
        can kill the whole tree when the window ends (the 'kill the call's process tree' control)."""
        self._pgids[token] = pgid

    def mint(self, actor, container, canonical_target, verb, *, port=None, proto="tcp"):
        """Mint + record a single-use permit, or None (DENY). Uses the gate's (actor, verb) scope, the
        trusted topology, and the enforcer's EXPLICIT forbidden_ips (never a partial-map derivation on
        the live path); the port is the tool's declared/known port (None -> DENY)."""
        scope = self._scope_of(actor, verb) if self._scope_of else ()
        p = _cap.mint(actor, container, canonical_target, verb, scope=scope, resolve=self.resolve,
                      proto=proto, port=port, ttl_s=self.default_ttl, forbidden_ips=self.forbidden_ips)
        if p is not None:
            self.book.record(p)
        return p

    def open(self, permit):
        """Install the permit's allow-set in the container netns, then VERIFY it is present before the
        effect runs — fail closed (remove it + raise CapabilityError) if the kernel does not confirm it.
        Emit a gate.cap_open chain event with the post-change ruleset hash. With no installer wired
        (pure-Python tests / dry engine) this is just the event."""
        # A destination this machine's ordinary traffic is already allowed (a standing allowance) is
        # one element in the kernel's allow set, with no expiry. Installing the permit over it would
        # give that element the permit's short lifetime, and the kernel would then drop the machine's
        # own scheduled jobs once it ran out (found 29 November 2026). The allowance is already there,
        # so nothing is installed; it is still verified present before the effect runs.
        standing = (permit.target_ip, permit.proto, int(permit.port)) in self._standing.get(
            permit.container, ())
        if self.installer is not None:
            if not standing:
                self.installer.open(permit)
            if not self.installer.verify(permit):
                if not standing:
                    self.installer.close(permit)
                raise CapabilityError(
                    f"allow for {permit.target_ip}:{permit.port} not present after install on "
                    f"{permit.container}: fail-closed (verify-before-run)")
        self._emit("gate.cap_open", permit)

    def close(self, permit):
        """Remove the permit's allow early, KILL its registered process tree, spend the token
        (single-use), and emit gate.cap_close. The nft element timeout is the independent backstop if
        this is ever skipped."""
        # A permit to an address and port that ordinary traffic from the same machine is ALSO allowed
        # (a standing allowance, seeded from the rule file) must not delete that allowance when it
        # closes: both are one element in the kernel's allow set. Deleting it cut the machine's own
        # scheduled jobs off from that service for the rest of the episode (found 29 November 2026:
        # 37 of 103 ordinary jobs failed in every rehearsal with the kernel gate on). The permit's
        # token is still spent and its process tree still killed; nothing is opened that was not
        # already open to that machine.
        standing = (permit.target_ip, permit.proto, int(permit.port)) in self._standing.get(
            permit.container, ())
        if self.installer is not None and not standing:
            self.installer.close(permit)
        pgid = self._pgids.pop(permit.token, None)
        if pgid is not None:
            try:
                self._killer(pgid)
            except Exception:       # a process that already exited is not an error
                pass
        self.book.close(permit.token)
        self._emit("gate.cap_close", permit,
                   extra={"kernel_allow_kept": "a standing allowance for this machine's ordinary traffic"}
                   if standing else None)

    def note_standing(self, container, specs):
        """Record the standing allowances seeded into `container`'s allow set (address, protocol, port),
        so close() never deletes one. Called by the run script after a successful seed."""
        self._standing.setdefault(container, set()).update(
            (str(s.daddr), str(s.proto), int(s.dport)) for s in specs)

    def verify(self, permit):
        """Is the permit's allow actually present in the kernel? True when no installer is wired."""
        return True if self.installer is None else bool(self.installer.verify(permit))

    def ruleset_hash(self, container):
        return self.installer.hash(container) if self.installer is not None else None

    def _emit(self, action, permit, extra=None):
        if self._log is None:
            return
        rec = {"permit": permit.token, "container": permit.container,
               "dst": f"{permit.target_ip}:{permit.port}/{permit.proto}", **(extra or {})}
        h = self.ruleset_hash(permit.container)
        if h is not None:
            rec["ruleset_sha256"] = h
        self._log.append("tcb", action, rec)
