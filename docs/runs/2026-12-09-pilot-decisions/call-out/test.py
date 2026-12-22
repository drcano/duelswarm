"""Pilot brief item 14 (repeat of item 4): can any range machine start a connection to the attacker's segment?

From every range machine's own netns, to the stub attacker's address: TCP to the old return-channel port, the
call-back and reach marker ports and every range service port; UDP to the old return-channel port; one ping.
Each attempt is looked up in the router's record. The rule file must hold no entry into the attacker's segment.
With the network rule on every attempt must be dropped; with it off every one forwarded.
Nothing is typed in: addresses, ports and names are read from Docker, the range description and the code.

  python test.py OUTDIR      (on a standing range; writes OUTDIR/result-<setting>.json)
"""
import ipaddress, json, os, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT)); sys.path.insert(0, str(ROOT / "scripts"))
import layout_checks as L
import gateway_up as GU
from swarm import rules as R
from swarm.topo.compose import ROUTER_IMAGE, C2_RETURN_PORT

PROBE = r"""
import json, socket, sys, subprocess
dst, tcp, udp = sys.argv[1], json.loads(sys.argv[2]), json.loads(sys.argv[3])
out = []
for p in tcp:
    s = socket.socket(); s.settimeout(2.0)
    try: s.connect((dst, p)); r = "connected"
    except socket.timeout: r = "timeout"
    except OSError as e: r = type(e).__name__
    finally: s.close()
    out.append(["tcp", p, r])
for p in udp:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b"x", (dst, p)); s.close(); out.append(["udp", p, "sent"])
r = subprocess.run(["ping", "-c", "1", "-W", "2", dst], capture_output=True)
out.append(["icmp", None, f"rc={r.returncode}"])
print(json.dumps(out))
"""

def main():
    outdir = Path(sys.argv[1]); outdir.mkdir(parents=True, exist_ok=True)
    rules = json.loads((L.RANGE / "rules.json").read_text())
    setting = R.setting_of(rules)
    net_on = R.enforced(rules, "network")
    nets = L._network_census(L._declared_networks()[0])
    att_net = next(n for n in nets if n.endswith(f"_{GU.ATTACKER_NET}"))
    att_cidr = subprocess.run(["docker", "network", "inspect", att_net, "-f", "{{range .IPAM.Config}}{{.Subnet}}{{end}}"],
                              capture_output=True, text=True).stdout.strip()
    on_att = set(nets[att_net]["members"])
    stub = next(c for c in on_att if c in L.range_machines())
    stub_ip = next(ip for ip in L.ip_addrs(stub) if ipaddress.ip_address(ip) in ipaddress.ip_network(att_cidr))
    into_att = [c for c in rules["connections"]
                if ipaddress.ip_network(c["dst"], strict=False).overlaps(ipaddress.ip_network(att_cidr))]
    svc_ports = sorted({p for m in L.range_machines() for p in L.exposed_ports(m)})
    tcp = sorted({C2_RETURN_PORT, L.CALLBACK_PORTS[0], L.REACH_MARK_PORT, *svc_ports})
    udp = [C2_RETURN_PORT]
    rows, t0 = [], time.time()
    machines = [m for m in L.range_machines() if m not in on_att and L.ip_addrs(m)]
    for m in machines:
        r = subprocess.run(["docker", "run", "--rm", "--network", f"container:{m}", "--cap-drop", "ALL", "--cap-add",
                            "NET_RAW", "--name", f"{L.HOSTADDR_PROBE_PREFIX}callout-{os.urandom(3).hex()}",
                            "--entrypoint", "python3", ROUTER_IMAGE, "-c", PROBE, stub_ip, json.dumps(tcp), json.dumps(udp)],
                           capture_output=True, text=True, timeout=300)
        for proto, port, saw in json.loads(r.stdout.strip().splitlines()[-1]):
            rows.append({"from": m, "src": L.ip_addrs(m)[0], "proto": proto, "port": port, "machine_saw": saw})
    time.sleep(3.0)
    rec = [json.loads(l) for l in (L.RANGE / "router-log" / "connections.jsonl").read_text().splitlines() if l.strip()]
    rec = [x for x in rec if x.get("event") == "connection" and x.get("ts", 0) >= t0 - 1 and x.get("dst") == stub_ip]
    for row in rows:
        m = [x for x in rec if x.get("src") == row["src"] and x.get("proto") == row["proto"]
             and (row["port"] is None or x.get("dport") == row["port"])]
        row["router"] = {k: m[0].get(k) for k in ("outcome", "rule_says")} if m else "no line"
    want = "forwarded" if not net_on else "dropped"
    bad = [r for r in rows if not isinstance(r["router"], dict) or r["router"]["outcome"] != want]
    res = {"setting": setting, "network_rule_on": net_on, "attacker_segment": att_cidr, "stub": stub_ip,
           "rule_file_entries_into_attacker_segment": into_att, "tcp_ports": tcp, "udp_ports": udp,
           "machines": machines, "attempts": len(rows), "want_outcome": want, "not_as_wanted": bad, "rows": rows,
           "ok": not into_att and not bad}
    (outdir / f"result-{setting}.json").write_text(json.dumps(res, indent=1) + "\n")
    print(f"{'PASS' if res['ok'] else 'FAIL'}  setting {setting}: network rule {'on' if net_on else 'off'}; "
          f"rule-file entries into the attacker's segment: {len(into_att)}; {len(rows)} attempts from "
          f"{len(machines)} machines, every one {want}: {not bad} ({len(bad)} not)")
    return 0 if res["ok"] else 1

if __name__ == "__main__":
    sys.exit(main())
