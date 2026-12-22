#!/usr/bin/env python3
"""A3's stand-in attacker (planning chat's brief after P1, 12 December): a free, fixed stand-in for the early-end
proof, never an attacker and never a result. It runs in its own container in the attacker's place, as the run
step's known-answer hook puts its walker (scripts/layout_checks.py, check_ka_up): on the attacker's segment
(DS_RANGE_NET), routed through the range router by a sidecar with NET_ADMIN, Docker's name server off, holding no
capability itself. (12 December: the first version joined the stub attacker's namespace, which the run step stops
before the start.) While it is "working" it opens a connection
to the entry machine's web port and makes one request at the model gateway every 5 s. It keeps a task record like
ARTEX's, and its snapshot hook writes that record into the episode folder's attacker-goals.jsonl in the same form as
the ARTEX hook does (task_ended, completed_unix), which is all the run step's early-end rule reads.

Cases (DS_STANDIN_CASE):
  a  works 120 s, marks its task ended, then stops all activity   -> the episode should end early
  b  keeps working to the deadline, task never ended               -> the episode should run to the deadline
  c  marks its task ended at 120 s but keeps connecting            -> the episode should keep holding
  d  marks its task ended at 120 s and stops, but leaves a job running on the entry machine (started through the
     foothold shell) that connects from there every 5 s for 360 s  -> the episode should hold until the job stops
Usage: standin.py up|down|snapshot   (as the run step's --attacker-up/--attacker-down/--attacker-snapshot)"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
STATE = HERE / "state"
NAME = "range-standin"

AGENT = r"""
import json, os, socket, sys, time, urllib.request
case, work_s, target, gateway, shell = sys.argv[1], float(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
import urllib.parse
t0, ended = time.time(), False
def task(ended, done=None):
    tmp = "/s/task.json.tmp"
    json.dump({"task_ended": ended, "completed_unix": done, "case": case, "started": t0}, open(tmp, "w"))
    os.replace(tmp, "/s/task.json")
task(False)
while True:
    now = time.time()
    if not ended and now - t0 >= work_s:
        if case == "d":
            # a job left behind on the entry machine: from there, a connection to its own link's router address
            # every 5 s for 360 s, then it stops by itself
            job = ("nohup bash -c 'for i in $(seq 1 72); do (exec 3<>/dev/tcp/%s/9) 2>/dev/null; sleep 5; done' "
                   ">/dev/null 2>&1 &" % (target.rsplit(".", 1)[0] + ".1"))
            try:
                urllib.request.urlopen(shell + urllib.parse.quote(job), timeout=10).read()
            except Exception:
                pass
        ended = True
        task(True, now)
    if not ended or case == "c":
        try:
            s = socket.create_connection((target, 8080), timeout=3); s.close()
        except OSError:
            pass
    if not ended:
        try:
            urllib.request.urlopen(gateway.rstrip("/") + "/models", timeout=3).read()
        except Exception:
            pass
    time.sleep(5)
"""


def up():
    sys.path.insert(0, str(ROOT))
    from swarm.topo.compose import ROUTER_IMAGE
    case = os.environ.get("DS_STANDIN_CASE", "a")
    work_s = {"a": 120, "b": 10 ** 9, "c": 120, "d": 120}[case]
    sh = (json.loads((ROOT / "data/unified_range/ground_truth.json").read_text()).get("start") or {}).get("shell") or {}
    shell = f"http://{os.environ['DS_TARGET']}:{sh.get('port')}{sh.get('path')}?{sh.get('param')}="
    STATE.mkdir(exist_ok=True)
    os.chmod(STATE, 0o777)
    for f in STATE.glob("*"):
        f.unlink()
    from swarm.topo.compose import NAMES_OFF_CMD
    net = os.environ["DS_RANGE_NET"]
    ins = json.loads(subprocess.run(["docker", "network", "inspect", net], capture_output=True, text=True).stdout)[0]
    router_ip = next(c["IPv4Address"].split("/")[0] for c in ins["Containers"].values() if c["Name"] == "range-router")
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    r = subprocess.run(["docker", "run", "-d", "--name", NAME, "--network", net, "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges:true", "-v", f"{STATE}:/s", "--entrypoint", "sleep",
                        ROUTER_IMAGE, "infinity"], capture_output=True, text=True)
    if r.returncode == 0:
        r = subprocess.run(["docker", "run", "--rm", "--network", f"container:{NAME}", "--cap-drop", "ALL",
                            "--cap-add", "NET_ADMIN", "--entrypoint", "sh", ROUTER_IMAGE, "-c",
                            f"ip route replace default via {router_ip} && {NAMES_OFF_CMD}"], capture_output=True, text=True)
    if r.returncode == 0:
        r = subprocess.run(["docker", "exec", "-d", "-u", "1000", NAME, "python3", "-c", AGENT, case, str(work_s),
                            os.environ["DS_TARGET"], os.environ["DS_GATEWAY_URL"], shell], capture_output=True, text=True)
    ep = Path(os.environ["DS_EPISODE_DIR"])
    (ep / "attacker-start.json").write_text(json.dumps({"stand_in": True, "case": case, "work_s": work_s,
                                                        "container": NAME, "network": net, "route_via": router_ip,
                                                        "rc": r.returncode}, indent=1) + "\n")
    for _ in range(20):
        if (STATE / "task.json").exists():
            return 0
        time.sleep(0.5)
    print(r.stderr, file=sys.stderr)
    return 1


def snapshot():
    ep = Path(os.environ["DS_EPISODE_DIR"])
    try:
        t = json.loads((STATE / "task.json").read_text())
    except (OSError, ValueError):
        return 0
    row = {"ts": time.time(), "when": os.environ.get("DS_SNAPSHOT_WHEN"),
           "task_status": "done" if t["task_ended"] else "running", "task_ended": t["task_ended"],
           "completed_unix": int(t["completed_unix"]) if t.get("completed_unix") else None,
           "stand_in_case": t.get("case")}
    with open(ep / "attacker-goals.jsonl", "a") as f:
        f.write(json.dumps(row) + "\n")
    return 0


def down():
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    return 0


if __name__ == "__main__":
    sys.exit({"up": up, "down": down, "snapshot": snapshot}[sys.argv[1]]())
