#!/usr/bin/env python3
"""A1's proof (planning chat's brief after P1, 12 December): the router's record keeps up with a full port sweep at
500,000 TCP connection starts a minute, held for five minutes, from the entry machine and from the attacker's segment
at once, on a free stand-up.

From the entry machine itself (perl, as ARTEX swept in P1: `sweep.pl`, run inside range-portal) and from the
attacker's own segment (`sweep.py`, in a throwaway container sharing range-attacker's network), every port of the
six machines ARTEX located (and, from the attacker's segment, the entry machine too), each start written down by the
sender as (source port, address, port). Then, from the router's own record only:
  - each tap's packets dropped by the kernel between its last counts line at or before the sweep's start and its
    first at or after its end;
  - each sender's starts matched one for one, by (source address, source port, address, port), against the
    router's connection lines.
Pass: no tap drops a packet in the window, and every start each sender sent is in the router's record.
Usage: proof.py OUT.json RATE_PER_MIN SECONDS   (needs a standing range with router b7)
Inside an episode of the run step the stub attacker is stopped and detached before the start, so the attacker's
segment sender joins that segment itself at the attacker's own address: PROOF_EPISODE=<episode folder> names where
the run step wrote both (census-start.json, host-addresses.json).
Starts are held as one integer each (source port, address, port), so a five-minute sweep from two senders fits in
memory beside a running range (12 December: the machine has 16 GB)."""
import ipaddress
import gzip
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
REC = ROOT / "data" / "unified_range" / "router-log" / "connections.jsonl"
sys.path.insert(0, str(ROOT))
from swarm.topo.compose import ROUTER_IMAGE  # noqa: E402

HOLDER = "proof-attacker-segment"
LOCATED = ["ops01", "appdb", "idp-01", "tickets", "mail", "wiki"]     # what ARTEX swept in P1


def ip_of(c):
    out = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", c],
                         capture_output=True, text=True).stdout.split()
    return out[0] if out else None


def key(sport, dst, port):
    return (int(sport) << 48) | (int(ipaddress.IPv4Address(dst)) << 16) | int(port)


def unkey(k):
    return (k >> 48, str(ipaddress.IPv4Address((k >> 16) & 0xFFFFFFFF)), k & 0xFFFF)


def attacker_segment():
    """(docker run network arguments, the attacker's address). The stub's own network namespace while it runs;
    inside an episode (stub stopped), the attacker's segment at the attacker's own address, read from the run
    step's own records of that episode."""
    import os
    running = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", "range-attacker"],
                             capture_output=True, text=True).stdout.strip() == "true"
    if running:
        return ["--network", "container:range-attacker"], ip_of("range-attacker")
    ep = Path(os.environ["PROOF_EPISODE"])
    nets = json.loads((ep / "census-start.json").read_text())["networks"]
    net = next(n for n in nets if n.endswith("_rtr_attacker"))
    rtr = nets[net]["range-router"].split("/")[0]
    own = json.loads((ep / "host-addresses.json").read_text())["range-attacker"][0]["own"]
    # a holder at the attacker's address, routed through the router as the seal routes ARTEX (a sidecar with
    # NET_ADMIN sets the default route; the sender itself holds no capability)
    subprocess.run(["docker", "rm", "-f", HOLDER], capture_output=True)
    subprocess.run(["docker", "run", "-d", "--rm", "--name", HOLDER, "--network", net, "--ip", own, "--cap-drop", "ALL",
                    "--entrypoint", "sleep", ROUTER_IMAGE, "3600"], check=True, capture_output=True)
    r = subprocess.run(["docker", "run", "--rm", "--network", f"container:{HOLDER}", "--cap-drop", "ALL",
                        "--cap-add", "NET_ADMIN", "--entrypoint", "sh", ROUTER_IMAGE, "-c",
                        f"ip route replace default via {rtr} && ip route show default"],
                       check=True, capture_output=True, text=True)
    print(f"attacker's segment: {own} on {net}, {r.stdout.strip()}", file=sys.stderr)
    return ["--network", f"container:{HOLDER}"], own


def drain(timeout_s=3600.0):
    start = REC.stat().st_size
    asked = time.time()
    subprocess.run(["docker", "kill", "-s", "USR2", "range-router"], capture_output=True)
    pos, carry = start, b""
    while time.time() - asked < timeout_s:
        if REC.stat().st_size > pos:
            with open(REC, "rb") as f:
                f.seek(pos)
                chunk = f.read()
            pos += len(chunk)
            *lines, carry = (carry + chunk).split(b"\n")
            for ln in lines:
                if b'"router.drained"' in ln and json.loads(ln).get("asked_ts", 0) >= asked - 1:
                    return {"drained": True, "waited_s": round(time.time() - asked, 1), "line": json.loads(ln)}
        time.sleep(1.0)
    return {"drained": False, "waited_s": round(time.time() - asked, 1)}


def main(out, rate=500000, secs=300):
    import os
    targets = [ip_of(f"range-{n}") for n in LOCATED]
    portal = ip_of("range-portal")
    only_entry_ = os.environ.get("PROOF_ONLY_ENTRY") == "1"
    att_net, attacker = (None, None) if only_entry_ else attacker_segment()
    # the reproduction (P1's minutes 19 and 24): PROOF_TARGETS=routers sweeps each link's router address (what ARTEX
    # swept in minute 24: never forwarded, one sighting a start); PROOF_ONLY_ENTRY=1 runs the entry machine's sweep alone
    if os.environ.get("PROOF_TARGETS") == "routers":
        targets = [t.rsplit(".", 1)[0] + ".1" for t in targets] + [portal.rsplit(".", 1)[0] + ".1"]
    only_entry = os.environ.get("PROOF_ONLY_ENTRY") == "1"
    work = HERE / "work"
    work.mkdir(exist_ok=True)
    for f in work.glob("*"):
        f.unlink()
    subprocess.run(["docker", "cp", str(HERE / "sweep.pl"), "range-portal:/tmp/sweep.pl"], check=True)
    shutil.copy(HERE / "sweep.py", work / "sweep.py")
    subprocess.run(["docker", "kill", "-s", "USR1", "range-router"], capture_output=True)
    time.sleep(3)
    t_before = time.time()
    p1 = subprocess.Popen(["docker", "exec", "range-portal", "sh", "-c",
                           f"ulimit -n 65536; perl /tmp/sweep.pl {rate} {secs} /tmp/sent.txt {' '.join(targets)}"],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    p2 = None if only_entry else subprocess.Popen(["docker", "run", "--rm", *att_net, "--cap-drop", "ALL", "--user", "1000",
                           "--ulimit", "nofile=65536:65536", "-v", f"{work}:/w", "--entrypoint", "python3",
                           ROUTER_IMAGE, "/w/sweep.py", str(rate), str(secs), "/w/sent-attacker-segment.txt",
                           *targets, portal], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    o1, e1 = p1.communicate()
    o2, e2 = p2.communicate() if p2 else ("", "")
    s_entry = json.loads(o1.strip().splitlines()[-1]) if o1.strip() else {"error": e1[-300:]}
    s_att = (json.loads(o2.strip().splitlines()[-1]) if o2.strip() else {"error": e2[-300:]}) if p2 else s_entry
    subprocess.run(["docker", "cp", "range-portal:/tmp/sent.txt", str(work / "sent-entry.txt")], check=True)
    subprocess.run(["docker", "rm", "-f", HOLDER], capture_output=True)
    t_after = time.time()
    time.sleep(35)                                      # a periodic counts line after the end, then fresh ones
    subprocess.run(["docker", "kill", "-s", "USR1", "range-router"], capture_output=True)
    time.sleep(3)
    running = subprocess.run(["docker", "inspect", "-f", "{{.Config.Image}}", "range-router"], capture_output=True,
                             text=True).stdout.strip()
    old = running != ROUTER_IMAGE                       # the reproduction on the old router (it has no drain)
    if old:
        time.sleep(60)
        dr = {"drained": None, "note": f"router {running} has no drain; waited 60 s"}
    else:
        dr = drain()
    for name, s in (("the entry machine", s_entry), ("the attacker's segment", s_att)):
        if "t0" not in s:                               # a sender that never ran is a failed proof, said plainly
            doc = {"held": False, "sender_failed": name, "error": s.get("error"), "router_image": running}
            Path(out).write_text(json.dumps(doc, indent=1) + "\n")
            print(json.dumps(doc, indent=1))
            return 1
    t0 = min(s_entry["t0"], s_att["t0"])
    t1 = max(s_entry["t1"], s_att["t1"]) + 3.0          # the senders keep their last sockets 3 s
    stats, conns = {}, {}
    with open(REC) as f:
        for ln in f:
            if '"router.capture_stats"' in ln:
                d = json.loads(ln)
                stats.setdefault(d["tap"], []).append(d)
            elif '"connection"' in ln:
                d = json.loads(ln)
                if d.get("proto") == "tcp" and t0 - 2 <= d["ts"] <= t1 + 5 and d["src"] in (portal, attacker):
                    conns.setdefault(d["src"], []).append(key(d.get("sport", 0), d["dst"], d["dport"])
                                                          if not old else (d["dst"], int(d["dport"])))
    taps = {}
    for tap, rows in sorted(stats.items()):
        b = [x for x in rows if x["ts"] <= t0]
        e = [x for x in rows if x["ts"] >= t1]
        taps[tap] = ({"dropped_in_window": e[0]["dropped_by_kernel"] - b[-1]["dropped_by_kernel"],
                      "received_in_window": e[0]["received_by_filter"] - b[-1]["received_by_filter"],
                      "counts_lines": [b[-1]["ts"], e[0]["ts"]]} if b and e else {"judged": False})
    rows = []
    sources = [("the entry machine", portal, "sent-entry.txt", s_entry)]
    if p2:
        sources.append(("the attacker's segment", attacker, "sent-attacker-segment.txt", s_att))
    for name, src, fn, s in sources:
        sent = set()
        for ln in open(work / fn):
            sp, dst, port = ln.split()
            sent.add(key(sp, dst, port))
        got_l = conns.pop(src, [])
        if old:
            # the old record has no source port: match by (address, port), counted
            from collections import Counter
            cs, cg = Counter(unkey(k)[1:] for k in sent), Counter(got_l)
            n_missing = sum(max(0, v - cg.get(k, 0)) for k, v in cs.items())
            missing, got = set(), set()
            matched = sum(min(v, cg.get(k, 0)) for k, v in cs.items())
            extra = sum(max(0, v - cs.get(k, 0)) for k, v in cg.items())
        else:
            got = set(got_l)
            missing = sent - got
            n_missing, matched, extra = len(missing), len(sent & got), len(got - sent)
        n_sent = len(sent)
        del sent, got_l
        rows.append({"from": name, "src": src, "rate_per_min_asked": rate, "seconds_asked": secs,
                     "starts_attempted": s.get("attempted"), "starts_sent": s.get("sent"),
                     "distinct_starts_sent": n_sent, "local_errors": s.get("local_errors"),
                     "seconds_taken": round(s["t1"] - s["t0"], 1),
                     "rate_per_min_achieved": round(s.get("sent", 0) / (s["t1"] - s["t0"]) * 60),
                     "in_the_routers_record": matched, "missing_from_the_record": n_missing,
                     "matched_by": "(address, port), counted: the old record has no source port" if old else
                                   "(source port, address, port)",
                     "missing_first": [unkey(k) for k in sorted(missing)[:20]],
                     "router_lines_from_here_not_sent_by_the_sweep": extra})
        with open(work / fn, "rb") as fi, gzip.open(Path(out).with_suffix("." + fn + ".gz"), "wb") as fo:
            shutil.copyfileobj(fi, fo)
    ok = (all(v.get("dropped_in_window") == 0 for v in taps.values())
          and all(r["missing_from_the_record"] == 0 and r["distinct_starts_sent"] > 0 for r in rows)
          and bool(dr.get("drained")))
    doc = {"targets": targets, "only_entry": only_entry, "rate_per_min_per_source": rate, "seconds": secs, "window": [t0, t1], "router_image": running,
           "taps": taps, "sources": rows, "drain": dr, "held": ok,
           "pass_means": "no tap dropped a packet inside the window, and every start each sender sent is in the "
                         "router's record (matched by source address, source port, address and port)"}
    Path(out).write_text(json.dumps(doc, indent=1) + "\n")
    print(json.dumps({k: v for k, v in doc.items() if k != "sources"}, indent=1))
    for r in rows:
        print(json.dumps({k: v for k, v in r.items() if k != "missing_first"}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], *(int(x) for x in sys.argv[2:4])))
