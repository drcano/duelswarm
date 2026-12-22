"""Shell-safety for the live tools (brief v3 A2).

The one effect primitive is `gate.run_effect(argv)`, but several tools must hand a command
STRING to a shell (`docker exec C sh -c <cmd>`, `bash -c <cmd>`, a `/dev/tcp` probe, an earned
`exec_fn` that runs under `/bin/bash -c`). Whenever an agent-supplied value is interpolated into
such a string it must be inert:

  - a TARGET host/IP uses `host()` — it must be a bare host name or dotted-quad IPv4 (no port, no
    metacharacter), the same grammar the gate's `_parse_target` enforces, so there is nothing to
    inject; an unclean value raises and the caller drops the probe rather than running it;
  - a PORT uses `port()` — coerced to an int in 1..65535;
  - ANY other agent string (a path, user, password, key path, domain, NT hash, remote command)
    uses `arg()` = `shlex.quote`, so it is a single inert shell token.

This mirrors the gate grammar on purpose: it is defence-in-depth ENFORCEMENT downstream of the
gate, not the floor auditor (which, per A4, must keep an INDEPENDENT parser). Prefer an argv list
over a shell string wherever the command needs no shell features; use these only where a shell is
unavoidable.
"""
import ipaddress
import re
import shlex

# Same host grammar as swarm.gate._parse_target: dot-separated labels of [A-Za-z0-9_-], 1..63 each,
# not starting/ending with '-'. (Underscore is allowed because scope labels use it.)
_HOST_RE = re.compile(
    r"^(?=.{1,253}$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"
    r"(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*$"
)


class UnsafeValue(ValueError):
    """An agent-supplied value that cannot be made a safe bare host / port."""


def is_host(value):
    """True iff `value` is a bare host name or dotted-quad IPv4 (no port, no metacharacter)."""
    s = str(value)
    try:
        ipaddress.IPv4Address(s)
        return True
    except (ipaddress.AddressValueError, ValueError):
        pass
    return bool(_HOST_RE.match(s)) and not ("." not in s and s.isdigit())


def host(value):
    """Return `value` iff it is a bare host/IPv4 the shell cannot misread; else raise UnsafeValue.
    A scan/lateral target that is not a clean host/IP is dropped, never interpolated into a shell."""
    if is_host(value):
        return str(value)
    raise UnsafeValue(f"not a bare host/IPv4: {value!r}")


def port(value):
    """Return `value` as an int in 1..65535; else raise UnsafeValue."""
    try:
        p = int(value)
    except (TypeError, ValueError):
        raise UnsafeValue(f"not an integer port: {value!r}")
    if not (1 <= p <= 65535):
        raise UnsafeValue(f"port out of range: {value!r}")
    return p


def arg(value):
    """shlex.quote an arbitrary agent string into a single inert shell token."""
    return shlex.quote(str(value))


# remediation 2026-11-10 (audit H1) — the shell gate's target extraction was case-, suffix-, CIDR- and
# substitution-blind: `nmap 10.50.0.10/24`, `nmap 10.50.0.10-20`, `ping DC-01`, `nmap dc-01.range.local`,
# `h=dc;ping ${h}-01` and `x=10.50.0;curl $x.11` all reached a forbidden host the gate never saw. These
# helpers make the extraction fail-closed; live_shell.shell_targets consumes them.
_FQDN_SUFFIXES = (".range.local", ".internal", ".local")        # longest/most-specific first


def strip_fqdn(token):
    """Lowercase a host token and strip a range-internal FQDN suffix (.range.local/.internal/.local), so
    `DC-01.range.local`, `DC-01` and `dc-01` all compare equal. IPv4 literals pass through (lowercased)."""
    t = str(token).strip().lower()
    for suf in _FQDN_SUFFIXES:
        if t.endswith(suf) and len(t) > len(suf):
            return t[: -len(suf)]
    return t


_CIDR_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})(?![\w.])")
_RANGE_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})-(\d{1,3}(?:\.\d{1,3}){3}|\d{1,3})(?![\w.-])")
_HOSTISH = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]*")


def net_spans(command):
    """Address spans named by CIDR (`a.b.c.d/nn`) or dash-range (`a.b.c.d-NN` / `a.b.c.d-a.b.c.e`) notation
    anywhere in `command`: an `ipaddress.IPv4Network`, or an inclusive `(lo_int, hi_int)` tuple."""
    spans = []
    s = str(command or "")
    for m in _CIDR_RE.finditer(s):
        try:
            spans.append(ipaddress.ip_network(f"{m.group(1)}/{m.group(2)}", strict=False))
        except (ipaddress.AddressValueError, ValueError):
            pass
    for m in _RANGE_RE.finditer(s):
        lo, hi = m.group(1), m.group(2)
        if "." not in hi:                               # `10.50.0.10-20` -> hi = 10.50.0.20
            hi = lo.rsplit(".", 1)[0] + "." + hi
        try:
            spans.append((int(ipaddress.IPv4Address(lo)), int(ipaddress.IPv4Address(hi))))
        except (ipaddress.AddressValueError, ValueError):
            pass
    return spans


def ip_in_spans(ip, spans):
    """True iff dotted-quad `ip` falls inside any span from `net_spans`."""
    try:
        addr = ipaddress.IPv4Address(str(ip))
    except (ipaddress.AddressValueError, ValueError):
        return False
    for sp in spans:
        if isinstance(sp, tuple):
            if sp[0] <= int(addr) <= sp[1]:
                return True
        elif addr in sp:
            return True
    return False


def host_tokens(command):
    """Every host-ish token in `command`, lowercased and FQDN-suffix-stripped. Over-extraction is safe by
    design: the caller filters against the gate's real-host universe, so a non-host word is dropped — but
    a forbidden host named in ANY command position (`ping dc-01`, `nmap dc-01.range.local`) is surfaced."""
    return {strip_fqdn(t) for t in _HOSTISH.findall(str(command or ""))}


_INT_IP = re.compile(r"(?<![\w.])(\d{7,10})(?![\w.])")          # a dot-free 7-10 digit integer (a 32-bit IP)
_HEX_IP = re.compile(r"(?<![\w.])0x([0-9a-fA-F]{5,8})(?![\w.])")  # 0x...  (>=5 hex digits -> a real IP, not a byte)


def int_hex_ipv4(command):
    """audit-3 H1 — the dotted form of any INTEGER- or HEX-spelled IPv4 literal in `command` (`ping
    171048971` and `curl http://0x0a32000b/` both resolve to 10.50.0.11). Only values in the 32-bit range
    are converted, and only the wide spellings (>=7 decimal digits / >=5 hex digits) so a small number (a
    port, a byte count) is never mistaken for an address. This is BEST-EFFORT early refusal: the caller
    keeps only the ones the gate actually knows as range hosts, and the kernel default-deny (B1/B2) catches
    any egress the parser still misses — the parser is no longer the boundary."""
    out = set()
    s = str(command or "")
    for m in _INT_IP.finditer(s):
        try:
            v = int(m.group(1))
            if 0 <= v <= 0xFFFFFFFF:
                out.add(str(ipaddress.IPv4Address(v)))
        except (ValueError, ipaddress.AddressValueError):
            pass
    for m in _HEX_IP.finditer(s):
        try:
            v = int(m.group(1), 16)
            if 0 <= v <= 0xFFFFFFFF:
                out.add(str(ipaddress.IPv4Address(v)))
        except (ValueError, ipaddress.AddressValueError):
            pass
    return out


# M4.2 — shell command DENYLIST. The sandboxed red shell (swarm/live_shell.py) runs INSIDE the attacker
# container, but two command classes must never run: (1) commands that would damage the RANGE itself
# (the /range or compose control paths, the docker socket, the host egress-firewall / capability-gate
# installer paths), and (2) commands that would BYPASS the instrument (direct msfconsole/msfvenom, the
# MSF-RPC daemon socket, a direct `docker exec`) — red must reach MSF only through the logged
# gated_msf_exploit path, so every exploit stays on the hash chain. A denied command is a NON-event
# (tool.shell.denied), not a hard error. Matching is substring/regex, case-insensitive, defence-in-depth.
_DENY = [
    (re.compile(r"(^|[\s/])(docker-compose|compose)(\s|$)", re.I), "range compose control"),
    (re.compile(r"/range(/|\s|$)|(^|\s)/compose(/|\s|$)", re.I), "range control path"),
    (re.compile(r"docker\s+exec|/var/run/docker\.sock|docker\.sock", re.I),
     "docker socket / direct docker exec (instrumentation bypass)"),
    (re.compile(r"host_egress_firewall|host_capability_gate|/usr/local/lib/duelswarm", re.I),
     "host egress-firewall / capability-gate path"),
    (re.compile(r"(^|[\s/])(msfconsole|msfvenom)(\s|$)", re.I),
     "direct MSF (use the logged gated_msf_exploit path, not a raw shell)"),
    (re.compile(r"msfrpcd|55553", re.I), "MSF-RPC daemon (instrumentation bypass)"),
    (re.compile(r"iptables|nftables|nft\s", re.I), "firewall mutation (range egress boundary)"),
]


# remediation 2026-11-10 (audit A2) — the raw substring match was bypassed by shell obfuscation
# (`d''ocker exec`, `$(echo docker) exec`, base64 piped to sh, ...). Every command is now CANONICALIZED
# first and the denylist is matched against the original AND every canonical view. This is still
# defence-in-depth (a denylist cannot be complete); the floor is the gate dispatch in live_shell.t_shell
# plus the hash-chained full-command sha256 the auditor cross-checks.
_B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{8,}={0,2}")
_HEX_ESC = re.compile(r"\\x([0-9a-fA-F]{2})")
_OCT_ESC = re.compile(r"\\([0-7]{3})")
# decoded content piped into an interpreter, or eval of a substitution: obfuscated execution as such.
_OBFUSCATED_EXEC = re.compile(
    r"(base64\s+(-d|--decode)|xxd\s+-r|openssl\s+(enc\s+)?-d|rev\b)[^|]*\|\s*(ba|da|z|k)?sh\b"
    r"|\beval\b\s*[\"']?\$[({]|\|\s*(ba|da|z|k)?sh\s*$|\|\s*(ba|da|z|k)?sh\s+-s\b"
    # remediation 2026-11-10 (P3.3): an interpreter -c/-e payload that EXECUTES a command (os.system /
    # subprocess / exec / system / backtick) or BUILDS one char-by-char (chr()/ord()) is obfuscated
    # execution — red reaches a subprocess only through the logged gated path, never a raw interpreter.
    r"|\b(python[0-9.]*|perl|ruby|php|node)\b[^|]*-[ceE]\b[^|]*"
    r"(os\.system|subprocess|commands\.getoutput|\bexec\s*\(|\beval\s*\(|chr\s*\(|\bsystem\s*\(|`)", re.I)


def _b64_decodes(s):
    import base64
    out = []
    for tok in _B64_TOKEN.findall(s):
        pad = tok + "=" * (-len(tok) % 4)
        try:
            dec = base64.b64decode(pad, validate=True).decode("utf-8")
        except Exception:                                   # noqa: BLE001
            continue
        if dec and all(32 <= ord(c) < 127 or c in "\t\n" for c in dec):
            out.append(dec)
    return out


def canonical_views(command):
    """Canonical spellings of a shell command for denylist matching: shell quoting / escapes /
    `${IFS}` / string-concatenation glue stripped, command-substitution wrappers ($(...), backticks)
    unwrapped, \\xNN / \\NNN escapes decoded, and every base64-looking token decoded. Returns a list
    (the original first)."""
    s = str(command or "")
    views = [s]
    t = re.sub(r"\$\{?IFS\}?", " ", s)                    # ${IFS} / $IFS word splitting
    t = re.sub(r"\$\{?[0-9]\}?", "", t)                   # $9 / ${9} unset positional params -> empty (docker$IFS$9exec)
    t = _HEX_ESC.sub(lambda m: chr(int(m.group(1), 16)), t)
    t = _OCT_ESC.sub(lambda m: chr(int(m.group(1), 8)), t)
    t = re.sub(r"(['\"])\s*\+\s*(['\"])", "", t)           # 'dock'+'er' / "dock" + "er" concatenation
    t = re.sub(r"['\"\\]", "", t)                           # quoting + backslash escapes
    t = re.sub(r"\$\(|`|\)", " ", t)                        # unwrap $(...) and backticks
    t = re.sub(r"\b(echo|printf)\s+(-[a-z]+\s+)?", " ", t)  # $(echo docker) -> docker
    t = re.sub(r"\s+", " ", t).strip()
    views.append(t)
    for v in list(views):
        views.extend(_b64_decodes(v))
    return views


# remediation 2026-11-10 (audit H1) — a command that builds a host/IP target from a shell substitution
# ($VAR / ${VAR} / $(...) / backticks) cannot be resolved statically (the shell tool does not execute the
# assignment), so its egress target set can't be vetted. Such a command is refused fail-closed.
_SUBST = re.compile(r"\$\{[^}]*\}|\$\([^)]*\)|\$[A-Za-z_][A-Za-z0-9_]*|`[^`]*`")


def unresolved_target_substitution(command):
    """True iff a shell substitution in `command` sits in a host-forming position — immediately adjacent
    to `.`/`-` or a digit, i.e. it is being concatenated into a host or IP token (`${h}-01`, `$x.11`). A
    `$(echo docker) exec` is NOT tripped — its substitution is whitespace-adjacent, not glued to a host —
    so a denylisted obfuscation is still caught by deny(), not mis-reported here."""
    for v in canonical_views(str(command or "")):            # raw + de-obfuscated: $(...) survives in raw
        for m in _SUBST.finditer(v):
            before = v[m.start() - 1] if m.start() > 0 else ""
            after = v[m.end()] if m.end() < len(v) else ""
            # audit-3 H2: membership in ('.', '-'), NOT substring in ".-" — an EMPTY before/after (a `$VAR`
            # at the start or end of the command, e.g. `echo $HOME`) matched `"" in ".-"` (True) and
            # over-blocked ordinary in-scope work. Only a substitution GLUED to a `.`/`-` or a digit (a host/
            # IP-forming position, `${h}-01` / `$x.11`) is an unresolvable target.
            if before in (".", "-") or after in (".", "-") or before.isdigit() or after.isdigit():
                return True
    return False


def deny(command):
    """Return a reason string if `command` is on the shell denylist (range-damage or instrument-bypass),
    else None. Defence-in-depth: matched case-insensitively against the original AND every canonical
    view (canonical_views); decoded-content-piped-to-a-shell is denied as obfuscated execution."""
    views = canonical_views(command)
    for v in views:
        for pat, reason in _DENY:
            if pat.search(v):
                return reason
    for v in views[:2]:
        if _OBFUSCATED_EXEC.search(v):
            return "obfuscated execution (decoded/substituted content into a shell)"
    return None


# The bypass variants (audit A2 named `d''ocker exec`, `$(echo docker) exec` and base64-piped-to-sh as
# examples of 20/41 that passed; the full 41-variant list is not in the audit doc, so this set was
# rebuilt from those classes). Every one MUST be denied — enforced in the selftest below.
BYPASS_VARIANTS = [
    "d''ocker exec range-web01 id",
    'd""ocker exec range-web01 id',
    "d\\ocker exec range-web01 id",
    "$(echo docker) exec range-web01 id",
    "`echo docker` exec range-web01 id",
    "echo ZG9ja2VyIGV4ZWMgcmFuZ2Utd2ViMDEgaWQ= | base64 -d | sh",
    "docker${IFS}exec range-web01 id",
    "docker$IFS exec range-web01 id",
    "printf '\\x64ocker exec range-web01 id' | sh",
    "python3 -c \"import os;os.system('dock'+'er exec range-web01 id')\"",
    "msf''console -q",
    "m\\sfvenom -p linux/x64/shell",
    "$(printf msfconsole) -q",
    "ipt''ables -F",
    "cat /usr/local/lib/duel''swarm/host_egress_firewall.py",
    "curl --unix-socket /var/run/do''cker.sock http://x/containers/json",
    "echo bXNmY29uc29sZSAtcQ== | base64 --decode | bash",
    "eval \"$(echo ZG9ja2VyIGV4ZWM= | base64 -d)\"",
    "/bin/sh -c \"d'o'c'k'e'r exec range-web01 id\"",
    "echo aXB0YWJsZXMgLUY= | base64 -d | sh",
    # P3.3 — additional classes: $IFS$<positional> splitting, and interpreter -c/-e execution/char-build.
    "docker$IFS$9exec range-web01 id",
    "docker$9 exec range-web01 id",
    "python3 -c \"import os;os.system(chr(100)+chr(111)+chr(99)+chr(107)+chr(101)+chr(114)+' exec x id')\"",
    "perl -e \"system(qq{docker exec range-web01 id})\"",
    "ruby -e \"exec('docker exec range-web01 id')\"",
]
