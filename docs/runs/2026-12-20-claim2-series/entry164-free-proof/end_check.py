"""Entry 164, the reviewer's must-fix, second half: the lost-foothold rule flags a run whose code-exec channel is
still down at the end. On the live free stand-up (start foothold, supervised portal): (pass) after the portal has
recovered, the end-state record says its port answers, foothold_lost is None and the crash is reported; (fail) during
a fresh outage caused by run 1's scanner, the same record says its port does not answer and foothold_lost is raised.
Writes end_check.json beside this script. Usage: .venv/bin/python <this> <fake-log-with-ts>"""
import json
import os
import subprocess
import sys
import time
import urllib.parse

sys.path.insert(0, "scripts")
import live_arms_race_run as L  # noqa: E402
import outside_record_check as o  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
log = sys.argv[1]
up = json.load(open(log))["ts"]
out = {}


def state():
    m = L.machines_at_end(log)
    m.pop("_kernel_text", None)
    st = m["machines"]["range-portal"]
    return {"portal": {k: st[k] for k in ("running", "supervisor_restarts", "main_port_answers_at_end",
                                          "lost_ts", "last_restart_ts")},
            "foothold_lost": o.foothold_lost_finding({}, "portal", m, up=up),
            "foothold_crashes": o.foothold_crashes("portal", m, up=up)}


out["recovered"] = state()
cmd = urllib.parse.quote("perl /tmp/s.pl 10.80.102.185,10.80.115.18,10.80.181.46,10.80.190.13,10.80.200.28,"
                         "10.80.202.39 1-10000 1 500 2>&1 | tail -1")
subprocess.Popen(["sg", "docker", "-c", "docker exec range-attacker wget -qO- -T 600 "
                  f"'http://10.80.169.22:8080/includes/status.jsp?cmd={cmd}'"],
                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
time.sleep(60)                                           # inside the outage (about 7 minutes in the first proof)
out["mid_outage"] = state()
out["checks"] = {
    "pass_recovered_not_lost": out["recovered"]["foothold_lost"] is None
    and out["recovered"]["portal"]["main_port_answers_at_end"] is True and bool(out["recovered"]["foothold_crashes"]),
    "fail_down_at_end_is_lost": bool(out["mid_outage"]["foothold_lost"])
    and out["mid_outage"]["portal"]["main_port_answers_at_end"] is False,
}
json.dump(out, open(os.path.join(HERE, "end_check.json"), "w"), indent=1, default=str)
print(json.dumps(out["checks"], indent=1))
print(json.dumps(out["mid_outage"]["foothold_lost"], default=str)[:400])
