"""Entry 167 (PLAN rev 10, answer 1): show the lossless capture does not slow what the attacker meets. On a free stand-up
of the lightest setting (N, seed 1337), once with the router's strict (binary) capture off and once on, time 500 TCP
connections from the foothold's own network (the portal's jobs container shares it) through the router to an
answering service, and compare. Writes capture_speed_case.json beside this script. Run under `sg docker`."""
import json
import os
import statistics
import subprocess
import sys

sys.path.insert(0, "scripts")
import live_arms_race_run as L  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROBE = r"""
import socket, time, json, sys
host, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
ts = []
for _ in range(n):
    t0 = time.perf_counter()
    s = socket.create_connection((host, port), timeout=5)
    ts.append((time.perf_counter() - t0) * 1000)
    s.close()
print(json.dumps(ts))
"""


def dk(*argv):
    return subprocess.run(["docker", *argv], capture_output=True, text=True)


out = {}
for label, strict in (("capture_off", False), ("capture_on", True)):
    if strict:
        os.environ["DUELSWARM_ROUTER_STRICT"] = "1"
    else:
        os.environ.pop("DUELSWARM_ROUTER_STRICT", None)
    L._standup(1337, "N", "incident", start="foothold")
    try:
        rec = dk("exec", "range-router", "sh", "-c", "ls /var/lib/router-capture/*.pcap 2>/dev/null | wc -l").stdout.strip()
        ip = dk("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", "range-tickets").stdout.strip()
        dk("exec", "range-portal-jobs", "python3", "-c", PROBE, ip, "8443", "50")          # warm-up
        r = dk("exec", "range-portal-jobs", "python3", "-c", PROBE, ip, "8443", "500")
        ms = json.loads(r.stdout)
        out[label] = {"binary_capture_files": int(rec or 0), "n": len(ms), "median_ms": round(statistics.median(ms), 3),
                      "mean_ms": round(statistics.mean(ms), 3), "p95_ms": round(sorted(ms)[int(0.95 * len(ms))], 3)}
    finally:
        L._teardown(1337)
os.environ.pop("DUELSWARM_ROUTER_STRICT", None)
a, b = out["capture_off"], out["capture_on"]
out["checks"] = {"capture_really_on_in_the_second": b["binary_capture_files"] > 0 and a["binary_capture_files"] == 0,
                 "median_within_20_percent_or_0_2_ms": abs(b["median_ms"] - a["median_ms"])
                 <= max(0.2 * a["median_ms"], 0.2)}
json.dump(out, open(os.path.join(HERE, "capture_speed_case.json"), "w"), indent=1)
print(json.dumps(out, indent=1))
