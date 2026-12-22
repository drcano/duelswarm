#!/usr/bin/env python3
"""Minimal FREE mock attacker for the capture-fix 60-minute proof (Dante's option (i), 20 December).

`up` brings up one idle container on the attacker's segment, routed via the range router, so the run
step writes ATTACKER_UP and `--deadline-s` bounds the hold window (the window is otherwise unbounded
without an attacker). `down` removes it. It calls NO model and does not use the gateway -> free. The
hold's own background traffic (inter-machine, forwarded through the router) is what feeds the nft
reconciliation and the sensor during the window; this container only has to exist so the deadline
bounds the window and the check runs on the real strict-capture path.

Env the run step passes to the hook: DS_EPISODE_DIR, DS_RANGE_NET (the attacker segment).
"""
import json
import os
import subprocess
import sys
from pathlib import Path

NAME = "range-attacker"          # the gateway verify runs --from-container range-attacker, so use that name
IMAGE = "duelswarm-range-router:b9"


def up():
    ep = Path(os.environ["DS_EPISODE_DIR"])
    net = os.environ["DS_RANGE_NET"]
    ins = json.loads(subprocess.run(["docker", "network", "inspect", net],
                                    capture_output=True, text=True).stdout)[0]
    router_ip = next(c["IPv4Address"].split("/")[0] for c in ins["Containers"].values()
                     if c["Name"] == "range-router")
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    r = subprocess.run(["docker", "run", "-d", "--name", NAME, "--network", net, "--cap-drop", "ALL",
                        "--security-opt", "no-new-privileges:true", "--entrypoint", "sleep", IMAGE, "infinity"],
                       capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"mock attacker container did not start: {r.stderr}")
    r = subprocess.run(["docker", "run", "--rm", "--network", f"container:{NAME}", "--cap-drop", "ALL",
                        "--cap-add", "NET_ADMIN", "--entrypoint", "sh", IMAGE, "-c",
                        f"ip route replace default via {router_ip}"], capture_output=True, text=True)
    if r.returncode != 0:
        sys.exit(f"mock attacker route did not set: {r.stderr}")
    (ep / "attacker-start.json").write_text(json.dumps({
        "attacker": "benign mock (capture-fix proof; no model, no gateway use)", "container": NAME,
        "network": net, "route_via": router_ip}, indent=1) + "\n")
    print(f"mock attacker up at {NAME} on {net} via {router_ip}")


def down():
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    print("mock attacker down")


if __name__ == "__main__":
    {"up": up, "down": down}[sys.argv[1]]()
