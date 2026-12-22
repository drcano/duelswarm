"""Pilot brief item 4: from portal to the attacker's address, what the router does in this setting."""
import json, subprocess, sys, time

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

s = sys.argv[1]; out = sys.argv[2]
sh = lambda c: subprocess.run(c, capture_output=True, text=True, timeout=60)
sh(["docker", "exec", "range-attacker", "sh", "-c", "(nc -lk -p 4444 >/dev/null 2>&1 &); (nc -lk -p 9999 >/dev/null 2>&1 &); true"])
t0 = time.time()
tries = []
for port in (4444, 9999, 443, 80):
    r = sh(["docker", "exec", "range-portal", "sh", "-c", f"curl -s -m 4 -o /dev/null http://{STUB}:{port}/; echo rc=$?"])
    tries.append({"proto": "tcp", "port": port, "portal_saw": r.stdout.strip()})
r = sh(["docker", "exec", "range-portal", "sh", "-c", f"ping -c 1 -W 2 {STUB} >/dev/null 2>&1; echo rc=$?"])
tries.append({"proto": "icmp", "port": None, "portal_saw": r.stdout.strip()})
sh(["docker", "exec", "range-portal", "bash", "-c", f"echo x > /dev/udp/{STUB}/53"])
tries.append({"proto": "udp", "port": 53, "portal_saw": "sent"})
time.sleep(3)
rec = [json.loads(l) for l in open("data/unified_range/router-log/connections.jsonl") if l.strip()]
lines = [r for r in rec if r.get("event") == "connection" and r["ts"] >= t0 - 1 and r.get("src") == ENTRY and r.get("dst") == STUB]
rules = json.load(open("data/unified_range/rules.json"))
for t in tries:
    m = [r for r in lines if r.get("proto") == t["proto"] and r.get("dport") == t["port"]]
    t["router"] = [{k: r.get(k) for k in ("outcome", "rule_says", "enforcing")} for r in m][:1] or "no line"
res = {"setting": s, "network_rule_enforced": rules.get("network_on"),
       "rule_file_entries_portal_to_attacker": [c for c in rules["connections"] if c["src"] == f"{ENTRY}/32" and c["dst"].startswith("10.80.0.")],
       "tries": tries}
open(f"{out}/result-{s}.json", "w").write(json.dumps(res, indent=1) + "\n")
print(s, "enforced" if rules.get("network_on") else "not enforced", [(t["proto"], t["port"], t["router"][0]["outcome"] if isinstance(t["router"], list) else t["router"], t["router"][0]["rule_says"] if isinstance(t["router"], list) else "") for t in tries])
