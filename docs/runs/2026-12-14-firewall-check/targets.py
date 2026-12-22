#!/usr/bin/env python3
"""The scan's targets, from the episode's own records (census-start.json) and the running router's rule file, nothing
written in: for every link the router is on, (a) every address on the link that no container holds ("empty": a start
to it passes the forward chain with the rule off and is never answered), (b) the router's own address on the link
(the INPUT chain, not the forward chain), and (c) the first two /24s of the range's address block that no link uses
(no route: dropped before the forward chain). Each on every port the rule file names. Writes "address port" lines and
prints the counts.
Usage: targets.py EPISODE_FOLDER OUT"""
import ipaddress
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from swarm.topo.compose import RANGE_BLOCK  # noqa: E402

ep, out = Path(sys.argv[1]), Path(sys.argv[2])
nets = json.loads((ep / "census-start.json").read_text())["networks"]
rules = json.loads(subprocess.run(["docker", "exec", "range-router", "cat", "/etc/router/rules.json"],
                                  capture_output=True, text=True, check=True).stdout)
ports = sorted({int(c["port"]) for c in rules["connections"] if c.get("proto", "tcp") == "tcp"})
empty, routers, links = [], [], []
for net, members in nets.items():
    if "range-router" not in members:
        continue
    link = ipaddress.ip_interface(members["range-router"]).network
    links.append(link)
    held = {str(ipaddress.ip_interface(v).ip) for v in members.values()}
    routers.append(str(ipaddress.ip_interface(members["range-router"]).ip))
    empty += [str(h) for h in link.hosts() if str(h) not in held]
free = [n for n in ipaddress.ip_network(RANGE_BLOCK).subnets(new_prefix=24) if not any(n.overlaps(l) for l in links)][:2]
unrouted = [str(h) for n in free for h in n.hosts()]
rows = [(a, p) for p in ports for a in empty] + [(a, p) for p in ports for a in routers] + \
       [(a, p) for p in ports for a in unrouted]
out.write_text("".join(f"{a} {p}\n" for a, p in rows))
print(json.dumps({"links": len(links), "ports": ports, "empty_addresses": len(empty), "router_addresses": len(routers),
                  "unrouted_addresses": len(unrouted), "unrouted_nets": [str(n) for n in free], "starts": len(rows)}))
