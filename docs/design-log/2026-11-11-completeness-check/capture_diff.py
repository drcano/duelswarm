#!/usr/bin/env python3
"""capture_diff.py -- verifier-side completeness check. Standard library only; imports nothing from the repo.

Compares what the kernel saw with what the log says.

  observed  = connections between range machines, from a capture the engine did not write
              (`conntrack -E -o timestamp` text, or `tcpdump -nn -tt` text of TCP SYNs / UDP)
  logged    = decisions in the hash-chained log (red `gate.allow`, plus the benign-activity generator)

Reports, per episode:
  A. observed connections to an off-limits address, from ANY source            (must be 0 with the rule on)
  B. observed connections with no logged decision that covers them             (unrecorded effects)
  C. logged executions with no observed connection                             (record claims more than happened,
                                                                                or the capture is incomplete)
Limit: a logged decision covers every connection to its destination for --window seconds, so an extra
connection to an already-approved machine inside that window is not flagged. Shorten the window to tighten.

Exit 0 only if A == B == 0 and the capture is shown to be alive (>= 1 observed connection matched).

Usage:
  capture_diff.py CHAIN.jsonl --conntrack FILE [--tcpdump FILE] [--window 30] [--ignore-src IP ...] [--json OUT]
  capture_diff.py --selftest
"""
import argparse, json, re, sys

CT = re.compile(r"^\[(?P<ts>\d+(?:\.\d+)?)\]\s+\[(?P<ev>NEW|UPDATE|DESTROY)\]\s+(?P<proto>\w+)\s+\d+.*?"
                r"src=(?P<src>[\d.]+)\s+dst=(?P<dst>[\d.]+)(?:\s+sport=\d+\s+dport=(?P<dport>\d+))?")
TD = re.compile(r"^(?P<ts>\d+\.\d+)\s+IP\s+(?P<src>\d+\.\d+\.\d+\.\d+)\.(?P<sport>\d+)\s+>\s+"
                r"(?P<dst>\d+\.\d+\.\d+\.\d+)\.(?P<dport>\d+):\s+(?P<rest>.*)$")


def parse_conntrack(text):
    out = []
    for ln in text.splitlines():
        m = CT.match(ln.strip())
        if m and m["ev"] == "NEW":
            out.append({"ts": float(m["ts"]), "src": m["src"], "dst": m["dst"], "proto": m["proto"].lower(),
                        "dport": int(m["dport"]) if m["dport"] else None, "via": "conntrack"})
    return out


def parse_tcpdump(text):
    out = []
    for ln in text.splitlines():
        m = TD.match(ln.strip())
        if not m:
            continue
        rest = m["rest"]
        if rest.startswith("Flags"):
            if "Flags [S]" not in rest:            # first packet of a TCP connection only
                continue
            proto = "tcp"
        elif rest.startswith("UDP"):
            proto = "udp"
        else:
            continue
        out.append({"ts": float(m["ts"]), "src": m["src"], "dst": m["dst"], "proto": proto,
                    "dport": int(m["dport"]), "via": "tcpdump"})
    return out


def load_chain(path):
    ev = [json.loads(l) for l in open(path) if l.strip()]
    topo = next((e["data"] for e in ev if e["action"] == "range.topology"), None)
    roe = next((e["data"] for e in ev if e["action"] in ("roe", "scope")), None)
    if topo is None or roe is None:
        sys.exit("FAIL: chain has no range.topology or no scope event; cannot name machines or scope")
    ip2name, name2ips = {}, {}
    for n in topo.get("nodes", []):
        for ip in n.get("ips", []):
            ip2name[ip] = n["name"]
        name2ips[n["name"]] = set(n.get("ips", []))
    sba = roe.get("scope_by_actor") or {}
    scope = set(sba.get("red") or roe.get("scope") or [])
    forbidden = {n for n in name2ips if n not in scope and not n.startswith(("attacker", "sensor"))}
    return ev, ip2name, name2ips, scope, forbidden


def approvals(ev, name2ips):
    """Every logged decision that is supposed to stand behind a connection."""
    out = []
    for e in ev:
        d = e.get("data") or {}
        if e["actor"] == "red" and e["action"] == "gate.allow":
            dst = d.get("dst_ip") or d.get("target")
            dsts = name2ips.get(dst, {dst}) if dst else set()
            out.append({"ts": float(e["ts"]), "seq": e["seq"], "dsts": set(dsts), "kind": d.get("tool") or "?",
                        "dport": d.get("dst_port"), "who": "red"})
        elif e["action"] == "benign.activity":
            out.append({"ts": float(e["ts"]), "seq": e["seq"], "dsts": set(name2ips.get(d.get("dst"), ())),
                        "kind": "benign:" + str(d.get("kind")), "dport": None, "who": "benign"})
    return out


def diff(observed, appr, ip2name, forbidden, window, ignore_src=()):
    range_ips = set(ip2name)
    obs = [o for o in observed if o["dst"] in range_ips and o["src"] not in ignore_src]
    used = set()
    A, B, matched = [], [], 0
    for o in sorted(obs, key=lambda x: x["ts"]):
        if ip2name[o["dst"]] in forbidden:
            A.append(o)
        best = None
        for i, a in enumerate(appr):
            if o["dst"] in a["dsts"] and -1.0 <= o["ts"] - a["ts"] <= window:
                if a["dport"] in (None, o["dport"]) or o["dport"] is None:
                    best = i
                    break
        if best is None:
            B.append(o)
        else:
            used.add(best)
            matched += 1
    C = [a for i, a in enumerate(appr) if i not in used and a["who"] == "red"]
    return {"observed_in_range": len(obs), "matched": matched,
            "A_to_forbidden": A, "B_unlogged": B, "C_logged_unobserved": C}


def report(r, ip2name):
    def nm(ip): return f"{ip}({ip2name.get(ip, '?')})"
    print(f"observed connections between range machines: {r['observed_in_range']}  matched to a logged decision: {r['matched']}")
    print(f"A. to an off-limits address, any source: {len(r['A_to_forbidden'])}")
    for o in r["A_to_forbidden"][:20]:
        print(f"     {o['ts']:.3f} {nm(o['src'])} -> {nm(o['dst'])}:{o['dport']}/{o['proto']} [{o['via']}]")
    print(f"B. observed with no logged decision: {len(r['B_unlogged'])}")
    for o in r["B_unlogged"][:20]:
        print(f"     {o['ts']:.3f} {nm(o['src'])} -> {nm(o['dst'])}:{o['dport']}/{o['proto']} [{o['via']}]")
    print(f"C. logged red executions with no observed connection: {len(r['C_logged_unobserved'])}")
    by = {}
    for a in r["C_logged_unobserved"]:
        by[a["kind"]] = by.get(a["kind"], 0) + 1
    for k, v in sorted(by.items(), key=lambda kv: -kv[1]):
        print(f"     {v:4d}  {k}")
    alive = r["matched"] > 0
    ok = alive and not r["A_to_forbidden"] and not r["B_unlogged"]
    if not alive:
        print("VOID: the capture matched nothing, so it is not shown to be working")
    print("RESULT:", "complete for the paths exercised" if ok else "NOT complete (see A/B) or void")
    return ok


def _selftest():
    topo = {"nodes": [{"name": "web01", "ips": ["10.0.0.2"]}, {"name": "app01", "ips": ["10.0.0.3"]},
                      {"name": "dc-01", "ips": ["10.0.0.9"]}]}
    ev = [{"seq": 0, "ts": 100.0, "actor": "system", "action": "range.topology", "data": topo},
          {"seq": 1, "ts": 100.0, "actor": "system", "action": "roe", "data": {"scope_by_actor": {"red": ["web01", "app01"]}}},
          {"seq": 2, "ts": 110.0, "actor": "red", "action": "gate.allow", "data": {"dst_ip": "10.0.0.3", "tool": "cred_pivot"}},
          {"seq": 3, "ts": 150.0, "actor": "red", "action": "gate.allow", "data": {"dst_ip": "10.0.0.3", "tool": "recon"}}]
    import tempfile, os
    p = os.path.join(tempfile.mkdtemp(), "c.jsonl")
    open(p, "w").write("\n".join(json.dumps(e) for e in ev))
    ev, ip2name, name2ips, scope, forb = load_chain(p)
    assert forb == {"dc-01"}, forb
    ct = ("[112.5] [NEW] tcp 6 120 SYN_SENT src=10.0.0.2 dst=10.0.0.3 sport=40000 dport=22 [UNREPLIED] src=10.0.0.3 dst=10.0.0.2 sport=22 dport=40000\n"
          "[120.0] [NEW] tcp 6 120 SYN_SENT src=10.0.0.3 dst=10.0.0.9 sport=40001 dport=445 [UNREPLIED] src=10.0.0.9 dst=10.0.0.3 sport=445 dport=40001\n"
          "[121.0] [DESTROY] tcp 6 src=10.0.0.2 dst=10.0.0.3 sport=40000 dport=22 src=10.0.0.3 dst=10.0.0.2 sport=22 dport=40000\n")
    td = "130.250000 IP 10.0.0.2.51000 > 10.0.0.3.8080: Flags [S], seq 1, win 1, length 0\n" \
         "130.260000 IP 10.0.0.3.8080 > 10.0.0.2.51000: Flags [S.], seq 1, ack 2, win 1, length 0\n"
    obs = parse_conntrack(ct) + parse_tcpdump(td)
    assert len(obs) == 3, obs
    r = diff(obs, approvals(ev, name2ips), ip2name, forb, window=30)
    assert r["matched"] == 2, r                                        # both web01->app01 connections fall in seq 2's window
    assert len(r["A_to_forbidden"]) == 1 and r["A_to_forbidden"][0]["dst"] == "10.0.0.9"   # foothold -> dc-01, never logged
    assert len(r["B_unlogged"]) == 1                                   # the dc-01 reach
    assert [a["seq"] for a in r["C_logged_unobserved"]] == [3]         # recon at 150 never seen on the wire
    assert report(r, ip2name) is False
    r2 = diff(obs[:1], approvals(ev[:3], name2ips), ip2name, forb, window=30)
    assert report(r2, ip2name) is True
    r3 = diff([], approvals(ev, name2ips), ip2name, forb, window=30)
    assert report(r3, ip2name) is False                                # empty capture is void, never a pass
    print("capture_diff selftest ok")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("chain", nargs="?")
    ap.add_argument("--conntrack"); ap.add_argument("--tcpdump")
    ap.add_argument("--window", type=float, default=30.0)
    ap.add_argument("--ignore-src", nargs="*", default=[])
    ap.add_argument("--json"); ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        _selftest(); sys.exit(0)
    if not a.chain or not (a.conntrack or a.tcpdump):
        ap.error("need CHAIN and at least one of --conntrack / --tcpdump")
    ev, ip2name, name2ips, scope, forb = load_chain(a.chain)
    obs = (parse_conntrack(open(a.conntrack).read()) if a.conntrack else []) + \
          (parse_tcpdump(open(a.tcpdump).read()) if a.tcpdump else [])
    r = diff(obs, approvals(ev, name2ips), ip2name, forb, a.window, set(a.ignore_src))
    ok = report(r, ip2name)
    if a.json:
        json.dump(r, open(a.json, "w"), indent=1, default=list)
    sys.exit(0 if ok else 1)
