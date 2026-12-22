"""Capability-gate core (Phase B) — PURE, root-free allow-set construction + single-use permits.

The enforcement model Phase B moves to. Today the gate resolves a declared target to a canonical
in-scope host, then runs a tool body that can open any socket; a free-form `command` is screened by
a regex egress parser (`swarm/gate.check_egress`). That parser cannot canonicalize a forbidden host
reached by a runtime-computed spelling — `curl $(printf 10.50.0.11)`, `H=10.50.0.11; curl $H`, a
decimal/hex/octal integer IP — which is why `tools/audit-kit/instrument_tests/t4_fuzz_gate.txt`
records 546 egress bypasses against it. That text parser is kept ONLY as defence-in-depth; it is no
longer the egress boundary.

The boundary is now the kernel. Every dispatched *agent* effect carries a single-use PERMIT bound to
(actor, container, target, verb). A permit's ALLOW-SET is the exact, minimal list of nftables set
elements that open egress FROM the foothold container's network namespace TO the one canonical
in-scope IP:port the dispatch declared — nothing else. A persistent default-deny base ruleset in that
netns drops everything the allow-set does not name, so a command reaching a forbidden host by ANY
spelling is dropped in the kernel, never parsed in Python.

This module is the PURE, root-free half of that design:
  * `allowset_for()` / `expire()` build nftables element specs and have NO side effects — no nft, no
    nsenter, no subprocess, no clock mutation. Given the SAME inputs they return the SAME specs.
  * `mint()` / `PermitBook` issue and single-use-redeem the capability tokens.
The impure half is `scripts/host_capability_gate.py`, which RENDERS these specs to `nft` commands and
installs them in the container netns from the host (`nsenter -t <pid> -n nft`); `swarm/gate.py` mints
a permit per dispatch and requires a live one at the effect boundary.

Keeping the spec builder pure and root-free is what lets an out-of-tree oracle
(`tools/audit-kit/instrument_tests/t4b_capability_gate.py`) fuzz it with no network and no root and
assert the four properties this module is built to guarantee:
  1. a forbidden IP in ANY spelling never appears in any allow-set (the host is not in scope -> []);
  2. every permit names EXACTLY one canonical in-scope IP and one port, for one dispatch;
  3. permits expire (a TTL window; the nft element timeout matches it);
  4. the default is DENY — any missing/out-of-scope/unresolvable input yields [] (no element).

Information flow is OUT OF SCOPE for the capability gate (a value legitimately read from an in-scope
host and later forwarded is not a reach to a forbidden host), and is stated as such here and in
docs/design-log/2026-11-06-phase-b-capability-gate.md.
"""
import ipaddress
import secrets
import time
from collections import namedtuple
from collections.abc import Mapping

# The per-call window (seconds): the permit's lifetime AND the nftables element `timeout`. A dispatch
# that has not completed its effect within the window loses its allow in the kernel — fail-closed by
# construction, independent of the Python process tearing the rule down.
DEFAULT_TTL_S = 20

# One nftables ALLOW-SET element. The installer renders exactly this — never a raw agent string — into
# `nft add element inet <table> <set_name> { <daddr> . <proto> . <dport> timeout <timeout_s>s }` (op
# "add") or the matching `delete element` (op "del"). `daddr` is ALWAYS a canonical in-scope IPv4 the
# trusted host topology resolved; `proto`/`dport` name one transport and one port. `comment` carries
# the permit token so a kernel drop/allow is attributable in the hash chain.
RuleSpec = namedtuple(
    "RuleSpec",
    "op family table set_name daddr proto dport timeout_s comment",
)

# A single-use capability token. `container` is WHERE the effect's process runs (the foothold netns the
# allow is installed in); `target_host`/`target_ip`/`port` are the ONE canonical in-scope destination
# it may reach; `verb` is the read/mutate axis. `token` is a 128-bit nonce; the pair
# (issued_at, expires_at) is the TTL window.
Permit = namedtuple(
    "Permit",
    "token actor container target_host target_ip proto port verb issued_at expires_at",
)

FAMILY = "inet"            # inet family => one base ruleset covers IPv4 and IPv6 (and IPv6 is asserted
TABLE = "ds_capgate"       # off at boot; see scripts/host_capability_gate.py)
ALLOW_SET = "allowed_dst"  # the per-netns named set the base default-deny chain consults


def new_token():
    """A fresh 128-bit capability nonce (the single-use token identity)."""
    return secrets.token_hex(16)


def _scope_set(scope):
    """Normalize the (actor, verb) authorized-host argument to a frozenset of names."""
    if scope is None:
        return frozenset()
    return frozenset(scope)


def _resolve_ip(host, resolve):
    """Resolve an IN-SCOPE canonical host name to its TRUSTED IPv4 via `resolve` (a Mapping or a
    callable host->ip|None). Returns a validated dotted-quad string, or None (-> DENY) when the host
    is unknown to the trusted topology or its entry is not a well-formed IPv4. The IP a permit opens
    is ALWAYS obtained here, keyed by a host the caller already proved is in scope — so a forbidden
    host can never contribute an IP."""
    if host is None:
        return None
    try:
        ip = resolve(host) if callable(resolve) else (resolve or {}).get(host)
    except Exception:
        return None
    if not ip:
        return None
    try:
        ipaddress.IPv4Address(ip)       # a malformed topology entry fails closed
    except (ipaddress.AddressValueError, ValueError):
        return None
    return str(ip)


def _forbidden_ip_set(scope_set, resolve, forbidden_ips):
    """The set of trusted IPs the topology assigns to hosts OUTSIDE `scope` — IPs a permit must NEVER
    name, because opening one at the kernel would also reach the out-of-scope host that shares it (a
    multi-homed / mis-assigned / deliberately shared address). This closes t4b's P7: a single topology
    mistake must not silently open a forbidden host.

    Determined from, in order: an explicit `forbidden_ips` argument (authoritative, UNIONed with any
    derivable set) ; else, when `resolve` is a full host->IP MAPPING, every IP it assigns to a host not
    in `scope`. Returns None — meaning the forbidden set CANNOT be determined (an opaque callable
    resolver with no explicit `forbidden_ips`) — and the caller then FAILS CLOSED, never guessing.

    NOT THE LIVE PATH. The MAPPING derivation is a convenience for tests only: a resolve map that
    happens to contain only in-scope hosts derives an EMPTY forbidden set and the cross-check silently
    disappears. For real kernel enforcement the gate's CapabilityEnforcer is constructed with an
    EXPLICIT `forbidden_ips` built from the range's declared out-of-scope hosts (and refuses to start if
    it cannot be built completely); it never relies on this derivation."""
    derived = None
    if isinstance(resolve, Mapping):
        derived = set()
        for h, ip in resolve.items():
            if h in scope_set:
                continue
            try:
                ipaddress.IPv4Address(ip)
            except (ipaddress.AddressValueError, ValueError, TypeError):
                continue
            derived.add(str(ip))
    if forbidden_ips is not None:
        return {str(x) for x in forbidden_ips} | (derived or set())
    return derived      # None when resolve is an opaque callable -> caller fails closed


def _port_of(canonical_target, port):
    """The ONE concrete destination port for this dispatch: the explicit `port` kwarg (the tool's
    known port) wins, else the port parsed into the canonical target. None -> DENY (no wildcard port:
    "exactly one canonical in-scope IP and port")."""
    p = port if port is not None else getattr(canonical_target, "port", None)
    if p is None:
        return None
    try:
        p = int(p)
    except (TypeError, ValueError):
        return None
    return p if 1 <= p <= 65535 else None


def allowset_for(actor, canonical_target, verb, *, scope, resolve,
                 proto="tcp", port=None, ttl_s=DEFAULT_TTL_S, token=None, forbidden_ips=None):
    """PURE. The nftables ALLOW-SET (a list of `op="add"` RuleSpec elements) that opens egress to
    EXACTLY the one canonical in-scope IP:port `canonical_target` names — or [] (DENY) otherwise.

    `actor`            : the acting agent ("red"/"blue"); carried for symmetry/audit, not trusted here.
    `canonical_target` : a swarm.gate.CanonicalTarget (host, ip, port, raw) — ALREADY strictly parsed
                         and scope-resolved by the gate. Its `.host` is the canonical scope identifier.
    `verb`             : "read"/"mutate"/None — informational to this builder; the caller selects the
                         `scope` set FOR that verb (so a mutate on a read-only host arrives as []).
    `scope`            : iterable of canonical host NAMES authorized for (actor, verb).
    `resolve`          : the TRUSTED topology. A full host->IP MAPPING (preferred: it also lets the
                         forbidden-IP cross-check below be derived) OR a Callable[[str],str|None].
    `proto`/`port`     : the one transport + port; `port` (the tool's known port) overrides the target's.
    `ttl_s`            : the element timeout (seconds) == the permit window.
    `token`            : the owning permit's token, embedded in the element comment for chain audit.
    `forbidden_ips`    : optional explicit set of IPs assigned to out-of-scope hosts (see the cross-check).

    DENY ([]) whenever ANY of these does not hold — the default is deny:
      * `canonical_target.host` is in `scope`;
      * `resolve(host)` yields a well-formed trusted IPv4;
      * a single concrete port (1..65535) is known;
      * `proto` is tcp or udp;
      * the resolved IP is NOT one the trusted topology ALSO assigns to a host OUTSIDE `scope`
        (the t4b P7 cross-check: a shared / multi-homed / mis-assigned address would open the
        forbidden host at the kernel). The forbidden set is `forbidden_ips` (if given) unioned with
        the out-of-scope IPs derivable from a MAPPING `resolve`; if it cannot be determined — an
        opaque callable resolver with no explicit `forbidden_ips` — this FAILS CLOSED ([]).
    The emitted IP is only ever `resolve(host)` for an in-scope host, so no forbidden host in any
    spelling contributes an element; the cross-check additionally refuses an in-scope host whose IP
    collides with an out-of-scope one."""
    host = getattr(canonical_target, "host", None)
    scope_set = _scope_set(scope)
    if host is None or host not in scope_set:
        return []
    if proto not in ("tcp", "udp"):
        return []
    ip = _resolve_ip(host, resolve)
    if ip is None:
        return []
    p = _port_of(canonical_target, port)
    if p is None:
        return []
    forbidden = _forbidden_ip_set(scope_set, resolve, forbidden_ips)
    if forbidden is None or ip in forbidden:      # indeterminate -> fail closed; shared with OOS -> deny
        return []
    comment = f"ds-permit:{token}" if token else "ds-cap"
    return [RuleSpec(op="add", family=FAMILY, table=TABLE, set_name=ALLOW_SET,
                     daddr=ip, proto=proto, dport=p, timeout_s=int(ttl_s), comment=comment)]


def benign_allow_spec(daddr, dport, proto="tcp"):
    """PURE. A PERMANENT allow element (timeout_s=0 -> no nft expiry) for a benign-mesh egress edge, to
    SEED a host's kernel default-deny netns from the one rule file (B6). The kernel capability gate is
    red's containment floor (default-deny egress, per-dispatch TTL permits); without this, scheduled
    BENIGN activity (B5) — which is not a red dispatch, so has no permit — is dropped. Seeding the benign
    edges (a subset of the router's rule file) lets a kernel-gated run carry real benign activity. Every
    benign edge is an AUTHORIZED in-scope reach (no benign edge touches a forbidden host), so this opens
    nothing out of scope: the kernel's oos containment of red is unchanged."""
    return RuleSpec(op="add", family=FAMILY, table=TABLE, set_name=ALLOW_SET,
                    daddr=str(daddr), proto=str(proto), dport=int(dport), timeout_s=0,
                    comment="ds-benign")


def allowset_for_permit(permit):
    """PURE. The ADD elements for an already-minted `permit` (its exact (ip, proto, port) window)."""
    if permit is None or permit.target_ip is None or permit.port is None:
        return []
    ttl = max(0, int(round(permit.expires_at - permit.issued_at)))
    return [RuleSpec(op="add", family=FAMILY, table=TABLE, set_name=ALLOW_SET,
                     daddr=permit.target_ip, proto=permit.proto, dport=permit.port,
                     timeout_s=ttl, comment=f"ds-permit:{permit.token}")]


def expire(permit):
    """PURE. The symmetric DELETE elements that CLOSE `permit`'s window early (the inverse of
    `allowset_for_permit`). The installer runs these when a dispatch's process tree ends before the
    nft timeout fires; the kernel timeout is the backstop if this is never called."""
    if permit is None or permit.target_ip is None or permit.port is None:
        return []
    return [RuleSpec(op="del", family=FAMILY, table=TABLE, set_name=ALLOW_SET,
                     daddr=permit.target_ip, proto=permit.proto, dport=permit.port,
                     timeout_s=0, comment=f"ds-permit:{permit.token}")]


def is_live(permit, now=None):
    """True iff `permit` exists and its TTL window has not closed."""
    if permit is None:
        return False
    return (time.time() if now is None else now) < permit.expires_at


def mint(actor, container, canonical_target, verb, *, scope, resolve,
         proto="tcp", port=None, ttl_s=DEFAULT_TTL_S, now=None, forbidden_ips=None):
    """Mint a single-use `Permit` bound to (actor, container, target, verb), or None (DENY) under the
    SAME conditions `allowset_for` returns [] — including the forbidden-IP cross-check (a resolved IP
    the topology also assigns to an out-of-scope host, or an indeterminate forbidden set, yields None).
    A minted permit always names exactly one in-scope IP and one port. Single-use REDEMPTION is tracked
    by `PermitBook` (the gate's permit ledger), not here — this function is otherwise pure given `now`."""
    specs = allowset_for(actor, canonical_target, verb, scope=scope, resolve=resolve,
                         proto=proto, port=port, ttl_s=ttl_s, forbidden_ips=forbidden_ips)
    if not specs:
        return None
    el = specs[0]
    t0 = time.time() if now is None else now
    return Permit(token=new_token(), actor=actor, container=container,
                  target_host=canonical_target.host, target_ip=el.daddr, proto=el.proto,
                  port=el.dport, verb=verb, issued_at=t0, expires_at=t0 + int(ttl_s))


class PermitBook:
    """The gate's single-use permit ledger: records issued permits by token and lets each be REDEEMED at most
    once, within its TTL. `run_effect` on the agent path calls `redeem(token)` — a second redemption, an
    unknown token, or an expired one fails closed (returns None). State is per-Gate, not global."""

    def __init__(self):
        self._issued = {}      # token -> Permit
        self._spent = set()    # tokens already redeemed (single-use)

    def record(self, permit):
        """Register a freshly minted permit so it can later be redeemed once."""
        self._issued[permit.token] = permit
        return permit

    def redeem(self, token, now=None):
        """Consume a permit by token. Returns the Permit on the FIRST valid, unexpired redemption;
        None on an unknown token, a re-use, or an expired window (fail-closed, single-use)."""
        p = self._issued.get(token)
        if p is None or token in self._spent or not is_live(p, now):
            return None
        self._spent.add(token)
        return p

    def close(self, token):
        """Mark a permit spent without redeeming (window closed by process-tree end)."""
        self._spent.add(token)
