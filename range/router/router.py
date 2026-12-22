#!/usr/bin/env python3
"""B1 range router — the single mediated path for inter-machine traffic.

Every machine sits on its own /29 network whose only other member is this router (the machine's
default route points here, set once by an unprivileged init sidecar). The router:

  1. ENFORCES the rule file: an nftables forward chain, default DROP, that accepts only the
     connections the rule file allows (plus established replies). This is the real floor on traffic.
  2. RECORDS every connection start with its verdict. It sniffs the first packet of each flow at the
     gateway (tcpdump sees every attempt, allowed or dropped, before the forward DROP) and writes
     {ts, src, dst, proto, dport, verdict} to a JSONL the router alone can write. TCP starts are SYNs;
     since 1 December 2026 new UDP flows and ICMP requests are recorded too, with the same fields
     (`proto` "udp" / "icmp"; ICMP carries `dport` null and its `icmp_type`). The first ARTEX episode
     showed why: its pings were seen by the host sensor and by nothing here.

Enforcement (the nft ruleset) and the record (the logged verdict) are both derived from the ONE rule
file by the ONE evaluator here, so they agree by construction. Nothing is fetched at runtime (the range
is internet-blocked); the image ships nftables + tcpdump.

Rule file (JSON): {"rule_on": bool, "connections": [{"src": <ip/cidr>, "dst": <ip>, "proto": ..., "port": N}, ...]}
The one rule file (B6) also carries `permissions`/`data` sections for the login server and database; the
router reads only `connections` and the network level's switch (`network_on`; a file without it
follows `rule_on`). With the switch off the forward chain passes every connection (policy accept). The
rule file still states the connection rule, so every record carries three things: what happened
(`outcome`: forwarded or dropped), what the rule says (`rule_says`: allow or deny), and whether the
router was enforcing (`enforcing`). A forbidden connection forwarded while not enforcing is therefore
visible in the router's own record.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import time

RULE_FILE = os.environ.get("ROUTER_RULES", "/etc/router/rules.json")
LOG_FILE = os.environ.get("ROUTER_LOG", "/var/log/router/connections.jsonl")
NFT_TABLE = "router"


def _load_rules(path):
    with open(path) as f:
        spec = json.load(f)
    conns = []
    for c in spec.get("connections", []):
        conns.append({
            "src": str(c["src"]),
            "dst": str(c["dst"]),
            "proto": str(c.get("proto", "tcp")),
            "port": int(c["port"]),
        })
    # `enforcing`: the network level's own switch (a file with no level switches follows `rule_on`).
    # `known`: the connection list states the real rule whatever the switch says (always true for a
    # file that carries level switches; an older rule-off file was written with an empty list).
    enforcing = bool(spec.get("network_on", spec.get("rule_on", True)))
    known = ("network_on" in spec) or bool(spec.get("rule_on", True))
    return conns, Mode(enforcing, known)


class Mode:
    """How the router treats the rule: `enforcing` (drop what the rule forbids) and `known` (the rule
    file states the real connection rule, so "what the rule says" can be recorded even when not
    enforcing). Truthy iff enforcing, so older call sites that pass a plain bool still work."""

    def __init__(self, enforcing=True, known=None):
        self.enforcing = bool(enforcing)
        self.known = self.enforcing if known is None else bool(known)

    def __bool__(self):
        return self.enforcing


def _mode(m):
    return m if isinstance(m, Mode) else Mode(bool(m))


def _render_nft(conns, rule_on=True, split_src=None):
    """The forward chain. Rule-on: default DROP, established accept, one accept per allowed connection.
    Rule-off (the control arm): default ACCEPT — the enforcer is switched off, every connection passes."""
    # Every rule carries a counter, and each kind of traffic the chain ends on has its own counted rule,
    # so the kernel's counts of what was blocked (or, rule-off, passed) are written to the record
    # (pilot brief, item 9): they cannot drop, unlike the capture under a scan.
    syn = "tcp flags & (syn | ack) == syn"
    if split_src:
        ipaddress.ip_network(split_src, strict=False)   # validate (fail closed before root nft)
    att = (f"ip saddr {split_src} " if split_src else "")
    if not rule_on:
        return (f"table inet {NFT_TABLE} {{\n"
                "  chain forward {\n"
                "    type filter hook forward priority 0; policy accept;\n"
                '    ct state established,related counter accept comment "replies"\n'
                + (f'    {att}{syn} counter accept comment "tcp start passed from the attacker segment (rule off)"\n'
                   if split_src else "")
                + f'    {syn} counter accept comment "tcp start passed (rule off)"\n'
                '    counter accept comment "other passed (rule off)"\n'
                "  }\n"
                "}\n")
    lines = [
        f"table inet {NFT_TABLE} {{",
        "  chain forward {",
        "    type filter hook forward priority 0; policy drop;",
        '    ct state established,related counter accept comment "replies"',
    ]
    for c in conns:
        if c["proto"] not in ("tcp", "udp"):
            continue
        ipaddress.ip_network(c["src"], strict=False)   # validate (fail closed before root nft)
        ipaddress.ip_network(c["dst"], strict=False)   # dst is an IP (/32) or a CIDR (e.g. red's C2 segment)
        if not (1 <= c["port"] <= 65535):
            continue
        lines.append(f"    ip saddr {c['src']} ip daddr {c['dst']} "
                     f"{c['proto']} dport {c['port']} counter accept")
    if split_src:
        lines.append(f'    {att}{syn} counter drop comment "tcp start blocked from the attacker segment"')
        lines.append(f'    {att}meta l4proto udp counter drop comment "udp blocked from the attacker segment"')
        lines.append(f'    {att}meta l4proto icmp counter drop comment "icmp blocked from the attacker segment"')
    lines.append(f'    {syn} counter drop comment "tcp start blocked"')
    lines.append('    meta l4proto udp counter drop comment "udp blocked"')
    lines.append('    meta l4proto icmp counter drop comment "icmp blocked"')
    lines.append('    counter drop comment "other blocked"')
    lines.append("  }")
    lines.append("}")
    return "\n".join(lines) + "\n"


def _verdict(conns, src, dst, proto, dport, rule_on=True):
    """What the RULE says about this connection ("allow" or "deny"), whether or not the router is
    enforcing it. Only an older rule-off file, which does not state the rule, yields "allow" for all."""
    if not _mode(rule_on).known:
        return "allow"
    for c in conns:
        if c["proto"] != proto or c["port"] != dport:
            continue
        try:
            if (ipaddress.ip_address(dst) in ipaddress.ip_network(c["dst"], strict=False)
                    and ipaddress.ip_address(src) in ipaddress.ip_network(c["src"], strict=False)):
                return "allow"
        except ValueError:
            continue
    return "deny"


def rule_counters():
    """The forward chain's rules with the kernel's own packet and byte counters, from `nft -j`."""
    p = subprocess.run(["nft", "-j", "list", "table", "inet", NFT_TABLE], capture_output=True, text=True)
    out = []
    try:
        for item in json.loads(p.stdout or "{}").get("nftables", []):
            r = item.get("rule")
            if not r:
                continue
            cnt = next((e["counter"] for e in r.get("expr", []) if isinstance(e, dict) and "counter" in e), None)
            verdict = next((k for e in r.get("expr", []) if isinstance(e, dict) for k in e if k in ("accept", "drop")), None)
            out.append({"handle": r.get("handle"), "comment": r.get("comment"), "verdict": verdict,
                        "packets": (cnt or {}).get("packets"), "bytes": (cnt or {}).get("bytes")})
    except ValueError:
        pass
    return out


def _log_counters(when):
    _log({"event": "router.rule_counters", "ts": time.time(), "when": when, "rules": rule_counters()})


def _apply_nft(text):
    subprocess.run(["nft", "flush", "table", "inet", NFT_TABLE],
                   capture_output=True)   # ignore if absent
    p = subprocess.run(["nft", "-f", "-"], input=text, text=True, capture_output=True)
    if p.returncode != 0:
        sys.stderr.write(f"nft load failed: {p.stderr}\n")
        sys.exit(1)


# tcpdump `-i any -e` connection-start line carries the DIRECTION (In/Out) and interface, e.g.:
#   "ts eth17 In  ifindex 19 <mac> ethertype IPv4 (0x0800), length 80: 10.80.1.2.34103 > 10.80.5.2.22: Flags [S], ..."
# A FORWARDED start crosses the router: its SYN is seen entering (In) AND leaving (Out). A DROPPED start
# is seen only entering (In) — even if the client RETRANSMITS the SYN, those retransmits are still only
# In. So direction, not a sighting count, is the sound discriminator (a retransmitted dropped SYN seen
# twice must never read as forwarded).
_LINE = re.compile(
    r"\s(?P<dir>In|Out)\s.*length\s+\d+:\s+(?P<src>\d{1,3}(?:\.\d{1,3}){3})\.(?P<sport>\d+)\s+>\s+"
    r"(?P<dst>\d{1,3}(?:\.\d{1,3}){3})\.(?P<dport>\d+):")

# A packet the capture overheard on a link but that did not pass through the router: Linux's packet types
# PACKET_OTHERHOST / MULTICAST / BROADCAST, shown by `tcpdump -i any -e` as P / M / B where a routed packet shows In or
# Out (entry 167: the attacker's own start to the model gateway, on the attacker's segment, appeared once as `P`).
_NOT_ROUTED = re.compile(r"\s(?:P|M|B)\s+ifindex\s")


def not_through_router(line):
    """True for a captured line of a packet that did not pass through the router (seen on a link only)."""
    return bool(_NOT_ROUTED.search(line))


# How long (seconds) to hold a connection start before deciding its outcome: the egress copy of a
# forwarded start follows the ingress one within milliseconds; the window only has to outlast that.
_FLUSH_WINDOW_S = 0.75


# UDP: the same "src.sport > dst.dport:" shape as TCP. ICMP has no ports:
#   "... length 98: 10.80.0.2 > 10.80.7.2: ICMP echo request, id 7, seq 1, length 64"
_ICMP = re.compile(
    r"\s(?P<dir>In|Out)\s.*length\s+\d+:\s+(?P<src>\d{1,3}(?:\.\d{1,3}){3})\s+>\s+"
    r"(?P<dst>\d{1,3}(?:\.\d{1,3}){3}):\s+ICMP\s+(?P<what>[^,]+?)(?:,\s+id\s+(?P<id>\d+))?(?:,|$)")
# ICMP messages that ANSWER something (a reply or an error about another packet) are not new flows.
_ICMP_ANSWERS = ("echo reply", "unreachable", "time exceeded", "timestamp reply", "time stamp reply",
                 "parameter problem", "redirect", "address mask reply", "mask reply", "info reply")
# A UDP flow with no packet for this long is over; the next packet starts a new one (conntrack's own
# default for an unreplied UDP flow is 30 s).
_UDP_IDLE_S = 30.0
# A TCP connection attempt is ONE connection however often it is retried: a SYN for the same 4-tuple
# within this many seconds of one already recorded is a retry and writes no new line (folded; the count
# of folded retries is reported in the router's periodic capture-stats lines).
_TCP_RETRY_S = 30.0
# How often the router asks each capture for its counts (packets captured / dropped by the kernel) and
# writes them into its record, so a hole in the capture is visible in the record itself.
_STATS_EVERY_S = 30.0
_STATS = re.compile(r"(?P<n>\d+) packets? (?P<what>captured|received by filter|dropped by kernel)")


_TS = re.compile(r"^(?P<ts>\d+\.\d+)\s")


def packet_ts(line):
    """The capture time tcpdump `-tt` puts at the start of each line (seconds since the epoch), or None."""
    m = _TS.match(line)
    return float(m["ts"]) if m else None


def _icmp_packet(line):
    """Parse one tcpdump `-e` ICMP line into {dir, src, dst, type, id}, or None for an answer/unparsed."""
    m = _ICMP.search(line)
    if not m:
        return None
    what = m["what"].strip().lower()
    if any(a in what for a in _ICMP_ANSWERS):
        return None
    return {"dir": m["dir"], "src": m["src"], "dst": m["dst"], "type": what, "id": m["id"], "ts": packet_ts(line)}


def flow_key(proto, p):
    """The key one flow's packets share: TCP/UDP by the 4-tuple, ICMP by (src, dst, type, id)."""
    if proto == "icmp":
        return ("icmp", p["src"], p["dst"], p["type"], p["id"])
    return (proto, p["src"], int(p["sport"]), p["dst"], int(p["dport"]))


def _parse(proto, line):
    return _icmp_packet(line) if proto == "icmp" else _packet(line)


def _packet(line):
    """Parse one tcpdump `-e` connection-start line into {dir, src, sport, dst, dport}, or None."""
    m = _LINE.search(line)
    if not m:
        return None
    return {"dir": m["dir"], "src": m["src"], "sport": m["sport"], "dst": m["dst"], "dport": m["dport"],
            "ts": packet_ts(line)}


def _outcome_record(src, dst, dport, forwarded, conns, rule_on, proto="tcp", icmp_type=None, ts=None, sport=None):
    """One record for a connection start. The OUTCOME is what the router SAW (H5/M6): a start whose SYN
    was seen LEAVING the router (an egress/Out sighting) was forwarded; one seen only entering was
    dropped. The rule-file verdict is kept as a second field `rule_says` — so a firewall that forwarded
    what the rule forbids is visible (the checker treats `forwarded` as authoritative), instead of the
    router re-asserting the rule's own verdict."""
    port = None if dport is None else int(dport)
    rec = {"event": "connection", "ts": time.time() if ts is None else ts, "src": src, "dst": dst, "proto": proto,
           "dport": port, "outcome": "forwarded" if forwarded else "dropped",
           "rule_says": _verdict(conns, src, dst, proto, port, rule_on),
           "enforcing": _mode(rule_on).enforcing}
    if sport is not None:                                # router b7: the source port, so one start can be matched
        rec["sport"] = int(sport)                        # to the sender's own (port, address, port) exactly
    if icmp_type is not None:
        rec["icmp_type"] = icmp_type
    if not rule_on:
        rec["rule_off"] = True                           # kept for older readers: not enforcing
    return rec


def classify_starts(lines, conns, rule_on=True, proto="tcp"):
    """PURE (testable): given the tcpdump `-e` lines a gateway tap produced for ONE protocol, return ONE
    record per new flow (TCP: per SYN start; UDP: per 4-tuple, a reply to a recorded flow is not a new
    one; ICMP: per request, answers ignored). Forwarded iff the flow's first packet was seen LEAVING (an
    Out sighting); dropped otherwise. The live loop does the same over a time window."""
    order, seen = [], {}
    for line in lines:
        p = _parse(proto, line)
        if p is None:
            continue
        key = flow_key(proto, p)
        if proto == "udp" and ("udp", p["dst"], int(p["dport"]), p["src"], int(p["sport"])) in seen:
            continue                                   # the answer to a flow already recorded
        if key not in seen:
            order.append(key)
            seen[key] = {"out": False, "p": p}
        if p["dir"] == "Out":
            seen[key]["out"] = True
    return [_record_for(proto, seen[k]["p"], seen[k]["out"], conns, rule_on) for k in order]


def _record_for(proto, p, forwarded, conns, rule_on):
    if proto == "icmp":
        return _outcome_record(p["src"], p["dst"], None, forwarded, conns, rule_on, proto="icmp",
                               icmp_type=p["type"], ts=p.get("ts"))
    return _outcome_record(p["src"], p["dst"], p["dport"], forwarded, conns, rule_on, proto=proto, ts=p.get("ts"),
                           sport=p.get("sport"))


def read_lines(fd, carry=b""):
    """Read what is ready on a pipe's file descriptor and return (complete lines, the unfinished tail,
    end-of-stream). The capture loop below waits on the descriptor with select(); it must therefore read
    the descriptor itself. Reading through a buffered file object instead can leave a line that has
    already arrived sitting in the buffer where select() cannot see it, so a forwarded connection's
    leaving sighting was sometimes read only after its window had closed and the connection was recorded
    as dropped (found 29 November 2026; a record that hides a forwarded connection is the worst kind)."""
    chunk = os.read(fd, 65536)
    data = carry + chunk
    *lines, tail = data.split(b"\n")
    return [l.decode("utf-8", "replace") for l in lines], tail, chunk == b""


class _Record:
    """The router's record file, kept open and written in blocks (flushed at least every half second and before
    every drain or end line) instead of opened once per line: under a full sweep the per-line open was part of
    what held the reader back (P1, 12 December)."""

    def __init__(self, path):
        self.path, self.f, self.last = path, None, 0.0

    def write(self, rec):
        if self.f is None:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            self.f = open(self.path, "a", buffering=1 << 20)
        self.f.write(json.dumps(rec) + "\n")

    def flush(self, now=None):
        if self.f is not None:
            self.f.flush()
        self.last = time.time() if now is None else now


_REC = _Record(LOG_FILE)


def _log(rec):
    _REC.write(rec)
    _REC.flush()


# Where each tap's capture is written, as tcpdump prints it, before it is read (router b7, 12 December). In P1
# the captures wrote into pipes that this one Python loop read; under ARTEX's sweep (about 330,000 connection
# starts a minute) the loop fell behind, the pipes filled, tcpdump stopped reading the kernel's buffer, and the
# kernel dropped 122,547 packets. Now tcpdump writes to a file and never waits for the reader: the reader
# follows the file at its own pace and may fall behind under a sweep without losing anything; before the run
# step saves the record it asks the router to drain (SIGUSR2) and waits for the `router.drained` line. These
# files are the capture's raw text, kept inside the router (never in the record volume).
CAPTURE_DIR = os.environ.get("ROUTER_CAPTURE_DIR", "/var/lib/router-capture")
_CAPTURE_BUFFER_KIB = 262144
# Strict capture (dual, binary-authoritative; decided 20 December, see docs/runs/2026-12-19-fixes/
# CAPTURE-FIX-HANDOFF.md). When ROUTER_STRICT_CAPTURE is set, each TCP tap ALSO runs a block-buffered
# binary pcap (no -U) beside the live text tap. The text tap stays the live feed (pre-flight gate +
# setup, tagged "cap":"text"); the binary capture is the AUTHORITATIVE attack-window record, rendered to
# "cap":"binary" records ONLY at the final drain (the run step marks it with the FINALIZE file below, so
# a pre-flight drain never terminates the capture). The read-out reconciles the binary record against the
# nft counters and returns NO RESULT if it is missing/truncated/non-reconciling -- never filling from the
# text feed (R2). snaplen 128 captures the headers the record logic reads and nothing more.
_SNAPLEN = 128
_FINALIZE_MARK = "FINALIZE"      # the run step touches CAPTURE_DIR/FINALIZE before the final (save) drain
# a tap whose file holds nothing unread is "caught up": its clock may then advance with the wall clock, less
# this margin for the kernel's own delivery delay (tcpdump receives packets in blocks; a block is handed over
# when full or after at most about a second)
_CAUGHT_UP_MARGIN_S = 2.5
# how long after a drain is asked before the reader treats what is in the files as complete (the same delivery
# delay, with room)
_DRAIN_SETTLE_S = 3.0
_PROGRESS_EVERY_S = 30.0


def main():
    # L2: load the firewall rules and apply the nft chain BEFORE turning on forwarding, so no packet is
    # ever forwarded in the window before the ruleset is in place. Forwarding is enabled LATER, only once
    # every capture tap is attached (see below), so no forwarded packet can cross before the authoritative
    # capture is listening (20 December: the binary tap, launched after forwarding was already on, missed
    # ~286 startup packets and the record came up an incomplete subset of the text tap's).
    conns, rule_on = _load_rules(RULE_FILE)
    _apply_nft(_render_nft(conns, rule_on, split_src=os.environ.get("ROUTER_SPLIT_SRC")))
    _log({"event": "router.start", "ts": time.time(), "rules": len(conns),
          "rule_on": bool(rule_on), "enforcing": rule_on.enforcing, "rule_known": rule_on.known,
          "rule_file": RULE_FILE})
    # Sniff the first packet of each flow on every interface, one tap per protocol: TCP starts (SYN
    # without ACK), UDP, ICMP. The tap sees EVERY attempt; a FORWARDED flow crosses the router and is seen
    # twice (ingress + egress), a DROPPED one once. Hold each new flow for a short window of CAPTURE time,
    # then write ONE line with the observed outcome and the capture time of its first packet.
    import select
    import signal
    errs = {}               # each capture's stderr: its own counts, parsed into the record
    stats = {}              # proto -> {captured, received by filter, dropped by kernel}
    folded = {"tcp": 0}
    recent_tcp = {}         # TCP 4-tuple -> capture time of the start whose line was written (folding retries)
    want = {"stats": False, "drain": None}
    signal.signal(signal.SIGUSR1, lambda *_: want.__setitem__("stats", True))
    # SIGUSR2: drain. Everything captured until now is read and written, and then a `router.drained` line
    signal.signal(signal.SIGUSR2, lambda *_: want.__setitem__("drain", time.time()))
    # One tap per protocol, and the TCP tap split by SOURCE (free-work brief, item 3): connections from
    # the attacker's own segment (ROUTER_SPLIT_SRC) on one tap, everything else (call-backs from a
    # foothold, pivots, ordinary traffic) on another, so every tap's drops are written to the record apart.
    syn = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
    split = os.environ.get("ROUTER_SPLIT_SRC")
    taps = ({"tcp": ("tcp", f"({syn}) and not src net {split}"),
             "tcp-from-attacker-segment": ("tcp", f"({syn}) and src net {split}")}
            if split else {"tcp": ("tcp", syn)})
    taps.update({"udp": ("udp", "udp"), "icmp": ("icmp", "icmp")})
    os.makedirs(CAPTURE_DIR, exist_ok=True)
    strict = bool(os.environ.get("ROUTER_STRICT_CAPTURE"))   # dual, binary-authoritative (R1/R2/R3)
    src_of = {}             # tap -> {"proto", "fd" (reader), "carry", "clock", "caught_up", "path", "pr"}
    bin_of = {}             # strict only: tcp tap -> {"pr", "pcap", "flt"} for the authoritative binary capture
    for tap, (proto, flt) in taps.items():
        path = os.path.join(CAPTURE_DIR, f"{tap}.txt")
        out = open(path, "wb")
        pr = subprocess.Popen(["tcpdump", "-l", "-n", "-e", "-tt", "-B", str(_CAPTURE_BUFFER_KIB), "-i", "any", flt],
                              stdout=out, stderr=subprocess.PIPE, bufsize=0)
        out.close()
        src_of[tap] = {"proto": proto, "fd": os.open(path, os.O_RDONLY), "carry": b"", "clock": 0.0,
                       "caught_up": False, "path": path, "pr": pr, "read": 0}
        errs[pr.stderr.fileno()] = [tap, b"", pr]
        # Strict: beside the live TEXT tcp tap (which keeps feeding the pre-flight gate + setup), run a
        # block-buffered BINARY pcap (no -U, proven lossless under the flood). It is NOT read live; it is
        # rendered to the authoritative "cap":"binary" records only at the final drain (_finalize_binary).
        if strict and proto == "tcp":
            pcap = os.path.join(CAPTURE_DIR, f"{tap}.pcap")
            bpr = subprocess.Popen(["tcpdump", "-n", "-s", str(_SNAPLEN), "-B", str(_CAPTURE_BUFFER_KIB),
                                    "-w", pcap, "-i", "any", flt],
                                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, bufsize=0)
            bin_of[tap] = {"pr": bpr, "pcap": pcap, "flt": flt}
            errs[bpr.stderr.fileno()] = [f"{tap}#bin", b"", bpr]
    # Attach EVERY capture tap before enabling forwarding, so no forwarded packet crosses before the
    # authoritative binary capture (and the text tap) is listening. Wait (bounded) for each tcpdump's
    # "listening on" line on its stderr, keeping what is read in the tap's carry so no stderr is lost,
    # THEN turn forwarding on. (20 December: with forwarding on first, the binary tap — launched last —
    # missed ~286 startup packets and the record came up an incomplete subset of the text tap's.)
    _waiting = {fd: b"" for fd in errs}
    _attach_deadline = time.time() + 20.0
    while _waiting and time.time() < _attach_deadline:
        _ready, _, _ = select.select(list(_waiting), [], [], 0.5)
        for _fd in _ready:
            try:
                _chunk = os.read(_fd, 65536)
            except OSError:
                _chunk = b""
            _waiting[_fd] += _chunk
            errs[_fd][1] += _chunk                       # the tap's carry: _read_errs processes it next
            if b"listening on" in _waiting[_fd] or _chunk == b"":
                _waiting.pop(_fd, None)
    subprocess.run(["sysctl", "-w", "net.ipv4.ip_forward=1"], capture_output=True)
    _log({"event": "router.forwarding_on", "ts": time.time(),
          "taps": [errs[fd][0] for fd in errs], "taps_not_confirmed_listening": [errs[fd][0] for fd in _waiting]})
    pending = {}            # flow key -> [saw_out, first_ts, proto, parsed first packet, tap]
    udp_last = {}           # UDP / ICMP flow key -> capture time of its last packet (idle timeout)
    _log_counters("start")
    stop = {"now": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__("now", True))
    _log({"event": "router.recording", "ts": time.time(), "taps": {k: v[1] for k, v in taps.items()},
          "udp_idle_s": _UDP_IDLE_S, "tcp_retry_fold_s": _TCP_RETRY_S, "capture_buffer_kib": _CAPTURE_BUFFER_KIB,
          "capture_to": "a file per tap, read after (router b7): the capture never waits for this reader",
          "record_ts": "the capture time of the flow's first packet (tcpdump -tt)",
          "strict_capture": strict, "snaplen": (_SNAPLEN if strict else None),
          "binary_taps": {t: b["pcap"] for t, b in bin_of.items()} if strict else None,
          "strict_note": ("dual, binary-authoritative (R1/R2/R3): text tcp records are tagged cap:text and "
                          "serve the pre-flight gate + field-diff only; the binary pcap is the authoritative "
                          "attack-window record (cap:binary), rendered at the final drain; the read-out "
                          "reconciles it against nft and returns NO RESULT if it is missing/truncated/"
                          "non-reconciling, never filling from the text feed") if strict else None})

    def _ask_stats():
        for _fd, (_tap, _c, pr) in list(errs.items()):
            try:
                pr.send_signal(signal.SIGUSR1)      # tcpdump prints its counts on SIGUSR1
            except Exception:                       # noqa: BLE001
                pass

    def _clock(tap):
        t = src_of[tap]
        return max(t["clock"], time.time() - _CAUGHT_UP_MARGIN_S) if t["caught_up"] else t["clock"]

    def _flush(force=False):
        clocks = {tap: _clock(tap) for tap in src_of}
        for key in [k for k, v in pending.items() if force or clocks[v[4]] - v[1] >= _FLUSH_WINDOW_S]:
            saw_out, ts0, proto, p, _tap = pending.pop(key)
            if proto == "tcp":
                recent_tcp[key] = ts0
            rec = _record_for(proto, p, saw_out, conns, rule_on)
            if strict and proto == "tcp":
                rec["cap"] = "text"          # live feed: pre-flight gate + field-diff only, never the measurement (R1)
            _REC.write(rec)
        low = min(clocks.values()) if clocks else time.time()
        for k in [k for k, t in recent_tcp.items() if low - t > _TCP_RETRY_S]:
            del recent_tcp[k]
        for k in [k for k, t in udp_last.items() if low - t > _UDP_IDLE_S]:
            del udp_last[k]

    def _read_errs(timeout):
        ready, _, _ = select.select(list(errs), [], [], timeout) if errs else ([], [], [])
        now = time.time()
        for fd in ready:
            tap, carry, _pr = errs[fd]
            lines, carry, ended = read_lines(fd, carry)
            errs[fd][1] = carry
            for line in lines:
                sys.stderr.write(f"[capture {tap}] {line}\n")
                found = {m["what"]: int(m["n"]) for m in _STATS.finditer(line)}
                if found:
                    stats.setdefault(tap, {}).update(found)
                    if "dropped by kernel" in found:
                        _REC.write({"event": "router.capture_stats", "ts": now, "tap": tap,
                                    **{k.replace(" ", "_"): v for k, v in stats[tap].items()},
                                    "tcp_retries_folded": folded["tcp"] if tap.startswith("tcp") else None})
            if ended:
                del errs[fd]

    def _read_tap(tap, budget=1 << 20):
        """Read what the tap's file holds beyond what was read (at most `budget` bytes); True if anything."""
        t = src_of[tap]
        chunk = os.read(t["fd"], budget)
        if not chunk:
            t["caught_up"] = True
            return False
        t["read"] += len(chunk)
        t["caught_up"] = False
        *lines, t["carry"] = (t["carry"] + chunk).split(b"\n")
        proto = t["proto"]
        for raw in lines:
            line = raw.decode("utf-8", "replace")
            p = _parse(proto, line)
            if p is None:
                continue
            ts = p.get("ts")
            if ts is None:
                continue
            if ts > t["clock"]:
                t["clock"] = ts
            key = flow_key(proto, p)
            if proto == "tcp" and key in recent_tcp and key not in pending and ts - recent_tcp[key] <= _TCP_RETRY_S:
                folded["tcp"] += 1                   # a retry of a connection already recorded
                continue
            if proto == "udp":
                rev = ("udp", p["dst"], int(p["dport"]), p["src"], int(p["sport"]))
                if rev in udp_last and ts - udp_last[rev] <= _UDP_IDLE_S:   # an answer within a live flow
                    udp_last[rev] = ts
                    continue
            if proto in ("udp", "icmp"):             # one flow per session, not per packet
                live = key in udp_last and ts - udp_last[key] <= _UDP_IDLE_S
                udp_last[key] = ts
                if live and key not in pending:      # a later packet of a recorded flow
                    continue
            if key not in pending:
                pending[key] = [False, ts, proto, p, tap]
            if p["dir"] == "Out":                    # it left the router -> forwarded
                pending[key][0] = True
        return True

    def _unread(tap):
        try:
            return max(0, os.path.getsize(src_of[tap]["path"]) - src_of[tap]["read"])
        except OSError:
            return None

    def _progress(kind, **extra):
        rec = {"event": kind, "ts": time.time(),
               "taps": {tap: {"read_through_ts": round(_clock(tap), 6) if _clock(tap) else None,
                              "unread_bytes": _unread(tap), "caught_up": src_of[tap]["caught_up"]}
                        for tap in src_of},
               "pending": len(pending), **extra}
        if bin_of:                               # strict: the authoritative pcap's disk footprint (pass-bar item 1)
            rec["binary_pcap_bytes"] = {t: (os.path.getsize(b["pcap"]) if os.path.exists(b["pcap"]) else None)
                                        for t, b in bin_of.items()}
        _REC.write(rec)

    binary_done = {"v": False}

    def _finalize_binary():
        """Strict: at the FINAL drain only, turn each authoritative binary pcap into cap:"binary" TCP
        records. SIGINT the capture (clean flush + close), then render it to the exact `-e -tt` text the
        live reader parses and apply the SAME windowed folding (by capture time) so cap:"binary" agrees
        with cap:"text" where both cover (R3). Runs once. Never called at a pre-flight drain (gated on the
        FINALIZE marker / ending), so the capture is one continuous segment across the attack.

        The flush frontier and the recent-key index are time-ordered deques so the whole render is O(n):
        a per-line scan of all pending (as the live loop can afford at live rate) would be O(n^2) over a
        burst where every start falls inside one flush window."""
        import collections
        if binary_done["v"] or not bin_of:
            return
        binary_done["v"] = True
        for tap, b in bin_of.items():
            bpr = b["pr"]
            try:
                bpr.send_signal(signal.SIGINT)       # flush + close the pcap cleanly
                bpr.wait(timeout=60)
            except Exception:                        # noqa: BLE001
                try:
                    bpr.kill(); bpr.wait(timeout=10)
                except Exception:                    # noqa: BLE001
                    pass
            _read_errs(0.0)                          # the binary tap's FINAL counts -> a capture_stats record
            drops = stats.get(f"{tap}#bin", {}).get("dropped by kernel")
            pcap = b["pcap"]
            rendered_ok, n, unparsed, unparsed_ex, not_routed, not_routed_ex = True, 0, 0, [], 0, []
            bpending = {}                            # key -> [saw_out, ts0, parsed, syn packets seen entering]
            bextra = {}                              # (key, ts0 of its record) -> re-sent SYNs folded after it was written
            brecent = {}                             # key -> ts0 of the last record written (retry fold)
            frontier = collections.deque()           # (ts0, key) in capture order -> O(1) windowed flush
            recent_order = collections.deque()       # (ts0, key) -> O(1) expiry of brecent

            def _bflush(bclock, force=False):
                nonlocal n
                while frontier and (force or frontier[0][0] <= bclock - _FLUSH_WINDOW_S):
                    ts0, k = frontier.popleft()
                    v = bpending.pop(k, None)
                    if v is None:
                        continue
                    saw_out, _ts0, pp, n_in = v
                    brecent[k] = ts0
                    recent_order.append((ts0, k))
                    r = _record_for("tcp", pp, saw_out, conns, rule_on)
                    r["cap"] = "binary"
                    # entry 164, fix 3: the SYN packets that entered the router for this start before its record was
                    # written (re-sends folded later are written apart, `router.syn_resends`), so the read-out can
                    # compare the firewall's packet counts exactly instead of assuming one packet per answered start
                    r["syn_packets"] = n_in
                    _REC.write(r)
                    n += 1
                while recent_order and recent_order[0][0] < bclock - _TCP_RETRY_S:
                    ts0, k = recent_order.popleft()
                    if brecent.get(k) == ts0:
                        del brecent[k]

            try:
                rp = subprocess.Popen(["tcpdump", "-r", pcap, "-l", "-n", "-e", "-tt", b["flt"]],
                                      stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                bclock = 0.0
                for line in rp.stdout:
                    if not line.strip():
                        continue
                    p = _parse("tcp", line.rstrip("\n"))
                    # every line the filter rendered is a SYN the record must hold: one it cannot read is a
                    # lost start, so the render is not ok (20 December; the re-derivation found a skip was silent)
                    if p is None and not_through_router(line):
                        not_routed += 1              # overheard on a link, never crossed the router: not a start here
                        if len(not_routed_ex) < 5:
                            not_routed_ex.append(line.rstrip("\n")[:400])
                        continue
                    if p is None or p.get("ts") is None:
                        unparsed += 1
                        if len(unparsed_ex) < 20:        # entry 164: the lines themselves, kept in the record
                            unparsed_ex.append(line.rstrip("\n")[:400])
                        continue
                    ts = p.get("ts")
                    if ts > bclock:
                        bclock = ts
                    key = flow_key("tcp", p)
                    if key in brecent and key not in bpending and ts - brecent[key] <= _TCP_RETRY_S:
                        if p["dir"] != "Out":        # a re-sent SYN entering: counted against its record (fix 3)
                            ek = (key, brecent[key])
                            bextra[ek] = bextra.get(ek, 0) + 1
                        continue                     # a retry of a flow already recorded (same fold as the live loop)
                    if key not in bpending:
                        bpending[key] = [False, ts, p, 0]
                        frontier.append((ts, key))
                    if p["dir"] == "Out":
                        bpending[key][0] = True
                    else:
                        bpending[key][3] += 1
                    _bflush(bclock)
                rc = rp.wait(timeout=600)
                _bflush(bclock, force=True)
                for (k, ts0), n_x in bextra.items():  # fix 3: re-sends folded into an already-written start
                    _REC.write({"event": "router.syn_resends", "cap": "binary", "tap": tap, "src": k[1],
                                "sport": k[2], "dst": k[3], "dport": k[4], "of_ts": ts0, "extra": n_x})
                if rc != 0 or unparsed:
                    rendered_ok = False
            except Exception:                        # noqa: BLE001
                rendered_ok = False
            _REC.write({"event": "router.capture_authoritative", "ts": time.time(), "tap": tap,
                        "pcap_bytes": (os.path.getsize(pcap) if os.path.exists(pcap) else None),
                        "dropped_by_kernel": drops, "records": n, "unparsed_lines": unparsed,
                        "unparsed_examples": unparsed_ex,
                        "not_through_router_lines": not_routed, "not_through_router_examples": not_routed_ex,
                        "rendered_ok": rendered_ok,
                        "note": "authoritative attack-window TCP record (cap:binary, R2); the read-out "
                                "returns NO RESULT if dropped_by_kernel>0, rendered_ok is false, or it "
                                "does not reconcile with the nft counters -- never filled from cap:text"})
        _REC.flush()

    last_stats = last_progress = time.time()
    try:
        while True:
            now = time.time()
            if want["stats"] or now - last_stats >= _STATS_EVERY_S:
                want["stats"] = False
                last_stats = now
                _ask_stats()
                _log_counters("periodic")
            if now - last_progress >= _PROGRESS_EVERY_S:
                last_progress = now
                _progress("router.progress")
            busy = False
            for tap in src_of:
                busy = _read_tap(tap) or busy
            _flush()
            asked = want["drain"]
            ending = stop["now"]
            if (asked is not None and now - asked >= _DRAIN_SETTLE_S) or ending:
                if not busy and all(src_of[tap]["caught_up"] for tap in src_of):
                    _flush(force=True)
                    # Strict: render the authoritative binary records ONLY at the final drain -- the run
                    # step touches CAPTURE_DIR/FINALIZE before the save drain (never at a pre-flight drain)
                    # -- or on ending as a fallback. Idempotent.
                    if bin_of and (ending or os.path.exists(os.path.join(CAPTURE_DIR, _FINALIZE_MARK))):
                        _finalize_binary()
                    if asked is not None:
                        _progress("router.drained", asked_ts=asked)
                        want["drain"] = None
                    if ending:
                        _log_counters("end")
                        _progress("router.drained", asked_ts=now, why="stopping")
                        _REC.flush()
                        return
            if not busy:
                _REC.flush()
            elif now - _REC.last >= 0.5:
                _REC.flush(now)
            _read_errs(0.0 if busy else 0.05)
    finally:
        _flush(force=True)
        if bin_of:
            _finalize_binary()          # idempotent: a no-op if the final drain already ran it
        _REC.flush()


if __name__ == "__main__":
    main()
