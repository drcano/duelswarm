#!/usr/bin/env python3
"""Step 21's proof (12 December): the router's capture keeps up with a scan burst larger than the wiring check
rerun's peak minute (18,837 connection starts from the entry machine, minute 8), on a free stand-up.

From each place in turn (the entry machine's network, through its jobs companion; and the attacker's own
segment), a throwaway container sharing that network sends N TCP starts in 60 s to addresses in the range block
where nothing listens, as ARTEX's scan did. Then, from the router's own record:
  - every tap's packets dropped by the kernel between its last counts line before the burst and its first after;
  - how many of the burst's starts the record holds (one line per start; a retry within the fold window is one).
Every (address, port) is used once: Linux tends to reuse the source port for a repeat of the same destination, and
the router counts a repeat of the same 4-tuple within 30 s as one connection retried (by design). The first run
drew repeats (burst-first-try.*, burst-with-repeats.*): no drops, and 87 and 100 fewer lines than starts, within
the 462 repeats that run's sequence held.
Pass: no tap dropped a packet, and the record holds every start that was sent.
Usage: burst.py OUT.json [N]   (needs a standing range)"""
import ipaddress
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
REC = ROOT / "data" / "unified_range" / "router-log" / "connections.jsonl"
sys.path.insert(0, str(ROOT / "scripts"))
from layout_checks import ROUTER_IMAGE  # noqa: E402

SENDER = r"""
import json, random, socket, sys, time, errno
n, seconds, block, skip = int(sys.argv[1]), float(sys.argv[2]), sys.argv[3], set(json.loads(sys.argv[4]))
import ipaddress
net = ipaddress.ip_network(block)
rng = random.Random(12)
sent, errs, seen, t0 = [], {}, set(), time.time()
socks = []
for i in range(n):
    while True:                                 # every (address, port) once: a repeat within the router's 30 s
        a = str(net.network_address + rng.randrange(2, net.num_addresses - 1))   # fold window, from the same
        port = rng.choice([22, 80, 443, 445, 3389, 5432, 8080, 8443])             # source port, is one connection
        if a not in skip and (a, port) not in seen:                                # retried, and counted once
            seen.add((a, port))
            break
    s = socket.socket(); s.setblocking(False)
    try:
        rc = s.connect_ex((a, port))
    except OSError as e:
        rc = e.errno
    if rc in (0, errno.EINPROGRESS):                # the start left this machine
        sent.append(1)
    else:                                           # refused locally: no packet was sent
        errs[errno.errorcode.get(rc, str(rc))] = errs.get(errno.errorcode.get(rc, str(rc)), 0) + 1
    socks.append(s)                             # kept open until the burst ends: a socket closed at once can
                                                # be closed before its first packet leaves (found 12 December)
    due = t0 + (i + 1) * seconds / n
    if due > time.time():
        time.sleep(due - time.time())
time.sleep(3.0)                                 # every first packet has left
for x in socks:
    x.close()
print(json.dumps({"sent": len(sent), "attempted": n, "not_sent_local_errors": errs, "t0": t0, "t1": time.time()}))
"""


def ip_of(c):
    out = subprocess.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", c],
                         capture_output=True, text=True).stdout.split()
    return out[0] if out else None


def stats_lines():
    rows = []
    for ln in REC.read_text().splitlines():
        if '"router.capture_stats"' in ln:
            rows.append(json.loads(ln))
    return rows


def main(out, n=24000):
    taken = {ip for c in subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True,
                                         text=True).stdout.split() for ip in [ip_of(c)] if ip}
    results = []
    for place, owner in (("range-portal-jobs", "range-portal"), ("range-attacker", "range-attacker")):
        src = ip_of(owner)                          # a companion shares its owner's network and address
        r = subprocess.run(["docker", "run", "--rm", "--network", f"container:{place}", "--cap-drop", "ALL",
                            "--ulimit", "nofile=65536:65536", "--entrypoint", "python3", ROUTER_IMAGE, "-c", SENDER, str(n), "60", "10.80.0.0/16",
                            json.dumps(sorted(taken))], capture_output=True, text=True, timeout=600)
        sent = json.loads(r.stdout.strip().splitlines()[-1])
        time.sleep(75)                              # two counts lines after the burst (the router writes every 30 s)
        st = stats_lines()
        taps = {}
        for tap in sorted({x["tap"] for x in st}):
            ser = [x for x in st if x["tap"] == tap]
            b = [x for x in ser if x["ts"] <= sent["t0"]]
            e = [x for x in ser if x["ts"] >= sent["t1"]]
            taps[tap] = ({"dropped_in_burst": e[0]["dropped_by_kernel"] - b[-1]["dropped_by_kernel"],
                          "received_in_burst": e[0]["received_by_filter"] - b[-1]["received_by_filter"]}
                         if b and e else {"judged": False})
        recorded = 0
        for ln in REC.read_text().splitlines():
            if '"connection"' in ln:
                c = json.loads(ln)
                if c.get("src") == src and c.get("proto", "tcp") == "tcp" and sent["t0"] - 1 <= c["ts"] <= sent["t1"] + 10:
                    recorded += 1
        ok = all(v.get("dropped_in_burst") == 0 for v in taps.values()) and recorded >= sent["sent"]
        row = {"from": place, "src": src, "starts_attempted": sent["attempted"], "starts_sent": sent["sent"],
               "not_sent_local_errors": sent["not_sent_local_errors"], "seconds": round(sent["t1"] - sent["t0"], 1),
               "starts_recorded_by_the_router": recorded, "taps": taps, "held": ok}
        results.append(row)
        print(json.dumps(row))
    Path(out).write_text(json.dumps({"n_per_burst": n, "peak_minute_in_the_rerun": 18837, "bursts": results,
                                     "all_held": all(r["held"] for r in results)}, indent=1) + "\n")
    return 0 if all(r["held"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], *(int(x) for x in sys.argv[2:3])))
