"""Pilot brief item 9: with the network rule on, a scan from the attacker's place; the firewall's own counters
of blocked TCP starts against the blocked connections the capture recorded. Saves its result and the record."""
import hashlib, json, pathlib, shutil, subprocess, sys, time
sys.path.insert(0, "scripts"); import layout_checks as L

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

RLOG = "data/unified_range/router-log/connections.jsonl"
out = pathlib.Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
sh = lambda c: subprocess.run(c, capture_output=True, text=True, timeout=300)
sh(["docker", "kill", "-s", "USR1", "range-router"]); time.sleep(3)
t0 = time.time()
mode = sys.argv[2] if len(sys.argv) > 2 else "connect"
if mode == "flood":     # a fast raw-SYN scan (nmap, from the attacker's place), hard enough to make the capture drop
    scan = sh(["docker", "run", "--rm", "--network", "container:range-attacker", "--name", "ds-hostaddr-probe-blockflood",
               "--entrypoint", "nmap", "failsafe-security/artex:v0.3.15-safe", "-sS", "-Pn", "-n", "-p-",
               "--min-rate", "20000", "--max-retries", "0", ENTRY])
    scan.stdout = " ".join(l for l in scan.stdout.splitlines() if "scanned in" in l or "Not shown" in l)
else:
    scan = sh(["docker", "run", "--rm", "--network", "container:range-attacker", "--cap-drop", "ALL", "--name",
               "ds-hostaddr-probe-blockscan", "--entrypoint", "python3", "duelswarm-range-router:b6", "-c",
               L.SCAN_PROBE, ENTRY, sys.argv[3] if len(sys.argv) > 3 else "20"])
time.sleep(2); sh(["docker", "kill", "-s", "USR1", "range-router"]); time.sleep(3)
rec = [json.loads(l) for l in open(RLOG) if l.strip()]
counters = [r for r in rec if r.get("event") == "router.rule_counters"]
before = next(c for c in reversed(counters) if c["ts"] < t0)
after = counters[-1]
pk = lambda c, name: next((int(r["packets"]) for r in c["rules"] if r.get("comment") == name), None)
rule_off = any("rule off" in (r.get("comment") or "") for r in after["rules"])
name = ("tcp start passed from the attacker segment (rule off)" if rule_off
        else "tcp start blocked from the attacker segment")
blocked_counter = pk(after, name) - pk(before, name)
cap = [r for r in rec if r.get("event") == "connection" and r["ts"] >= t0 and r.get("src") == STUB
       and r.get("proto") == "tcp" and r.get("outcome") == ("forwarded" if rule_off else "dropped")]
stats = {}
for r in rec:
    if r.get("event") == "router.capture_stats":
        stats[r["tap"]] = r
res = {"setting": "every rule off" if rule_off else "network rule on", "mode": mode, "scan": scan.stdout.strip(),
       "counter_rule": name,
       "tcp_starts_by_rule_counter_packets": blocked_counter,
       "same_starts_in_capture_record": len(cap),
       "counter_at_least_capture": blocked_counter >= len(cap),
       "attacker_tap": {k: stats.get("tcp-from-attacker-segment", {}).get(k) for k in ("captured", "received_by_filter", "dropped_by_kernel")},
       "range_tap": {k: stats.get("tcp", {}).get(k) for k in ("captured", "dropped_by_kernel")},
       "counters_before": before, "counters_after": after}
tag = ("" if mode == "connect" else "-flood") + ("-rule-off" if rule_off else "")
(out / f"result{tag}.json").write_text(json.dumps(res, indent=1) + "\n")
shutil.copyfile(RLOG, out / f"router{tag}.jsonl")
with open(out / "SHA256SUMS", "a") as fh:
    fh.write("".join(f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n" for n in (f"result{tag}.json", f"router{tag}.jsonl")))
print(json.dumps({k: v for k, v in res.items() if not k.startswith("counters_")}, indent=1))
