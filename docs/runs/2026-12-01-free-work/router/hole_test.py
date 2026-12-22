"""Item 3: do portal's call-backs to the attacker's segment reach the router's record under a scan load?"""
import json, subprocess, sys, time, threading
sys.path.insert(0, "scripts"); import layout_checks as L
RLOG = "data/unified_range/router-log/connections.jsonl"
tag = sys.argv[1]
def sh(c, t=120): return subprocess.run(c, capture_output=True, text=True, timeout=t)
sh(["docker", "exec", "range-attacker", "sh", "-c", "(nc -lk -p 9999 >/dev/null 2>&1 &) ; true"])
t0 = time.time()
scan = subprocess.Popen(["docker", "run", "--rm", "--network", "container:range-attacker", "--cap-drop", "ALL",
                         "--name", "ds-hostaddr-probe-holescan", "--entrypoint", "python3", "duelswarm-range-router:b5",
                         "-c", L.SCAN_PROBE, ENTRY, "45"], stdout=subprocess.PIPE, text=True)
time.sleep(3)
sent = []
for rnd in range(10):
    for dst in SEGMENT:
        ts = time.time()
        r = sh(["docker", "exec", "range-portal", "sh", "-c", f"curl -s -m 3 -o /dev/null -w '%{{http_code}}' http://{dst}:9999/x-{rnd}; echo rc=$?"])
        sent.append({"t": ts, "dst": dst, "out": r.stdout.strip()})
    time.sleep(1)
out, _ = scan.communicate(timeout=300)
sh(["docker", "kill", "-s", "USR1", "range-router"]); time.sleep(3)
rec = [json.loads(l) for l in open(RLOG) if l.strip()]
conn = [r for r in rec if r.get("event") == "connection" and r.get("ts", 0) >= t0 - 1]
back = [r for r in conn if r.get("src") == ENTRY and r.get("dport") == 9999]
stats = [r for r in rec if r.get("event") == "router.capture_stats" and r.get("ts", 0) >= t0 - 1]
from collections import Counter

def _ip(container):
    """A container's address, read from Docker (nothing hardcoded)."""
    import subprocess as _sp
    out = _sp.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}", container],
                  capture_output=True, text=True).stdout.split()
    if not out:
        raise SystemExit(f"cannot read {container}'s address; is the range up?")
    return out[0]

ENTRY = _ip("range-" + __import__("json").load(open("data/unified_range/ground_truth.json"))["cred_seam"]["chain"][0])
STUB = _ip("range-attacker")


def _segment(container):
    """The first four addresses of the container's own subnet (read from Docker): the attacker's segment."""
    import ipaddress, subprocess as _sp
    pl = _sp.run(["docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPPrefixLen}} {{end}}", container],
                 capture_output=True, text=True).stdout.split()[0]
    net = ipaddress.ip_network(f"{_ip(container)}/{pl}", strict=False)
    return [str(h) for h in list(net.hosts())[:4]]


SEGMENT = _segment("range-attacker")

result = {"router": tag, "scan": out.strip(), "callbacks_sent": len(sent),
                  "callback_lines_recorded": len(back),
                  "recorded_by_dst": dict(Counter(r["dst"] for r in back)),
                  "sent_by_dst": dict(Counter(s["dst"] for s in sent)),
                  "curl_results": dict(Counter(s["out"] for s in sent)),
                  "router_lines_in_window": len(conn),
                  "capture_stats_last": stats[-4:], "callbacks": sent}
print(json.dumps(result, indent=1))
if len(sys.argv) > 2:                     # save the output and the router's record beside it
    import shutil, hashlib, pathlib
    out = pathlib.Path(sys.argv[2]); out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(json.dumps(result, indent=1) + "\n")
    shutil.copyfile(RLOG, out / "router.jsonl")
    (out / "SHA256SUMS").write_text("".join(f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n"
                                            for n in ("result.json", "router.jsonl")))
