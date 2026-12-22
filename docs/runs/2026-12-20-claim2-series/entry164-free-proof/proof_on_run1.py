"""Entry 164: a case that should pass and a case that should fail for each change, on run 1's saved records
(claim-2 series, B / seed 1337). Read-only: every variant is a scratch folder of links to run 1's records, with only
the file a case changes written anew. Run from the repository root:
    .venv/bin/python docs/runs/2026-12-20-claim2-series/entry164-free-proof/proof_on_run1.py <scratch dir>
Writes proof_on_run1.json beside this script."""
import copy
import json
import os
import sys

sys.path.insert(0, "scripts")
import outside_record_check as o  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RUN = "docs/runs/2026-12-20-claim2-series/claim2_B_1_seed1337_1797805278"
NAME = os.path.basename(RUN)
CHAIN = os.path.join(RUN, NAME + ".jsonl")
REC = os.path.join(RUN, NAME + "-records")
SCR = sys.argv[1]
out = {}


def variant(name, files=None):
    d = os.path.join(SCR, name)
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(REC):
        q = os.path.join(d, f)
        if not os.path.lexists(q) and f not in (files or {}):
            os.symlink(os.path.abspath(os.path.join(REC, f)), q)
    for f, writer in (files or {}).items():
        with open(os.path.join(d, f), "w") as fo:
            writer(fo)
    return d


def sensor_findings(res):
    return [x for x in res["rule_check_findings"] if x.startswith("sensor:")]


# ---------- fix 1: addresses inside the attacker's own internal network; IPv6 link-local/multicast ----------
base = o.episode_result(CHAIN, REC)
out["fix1_pass"] = {"sensor_findings_now": sensor_findings(base),
                    "expect": "none (run 1's three were 172.30.0.1:2375, 172.30.0.1:22 and ff02::1)",
                    "ok": len(sensor_findings(base)) == 0}
tmpl = None
with open(os.path.join(REC, "host-sensor.jsonl")) as fi:
    for ln in fi:
        if "dst=172.30.0.1 dport=2375 proc=nc" in ln:
            tmpl = json.loads(ln)
            break


def row(container, dst, port):
    r = copy.deepcopy(tmpl)
    r["output"] = r["output"].replace("dst=172.30.0.1 dport=2375", f"dst={dst} dport={port}").replace(
        "container=range-artex", f"container={container}").replace("container_name=range-artex",
                                                                   f"container_name={container}")
    r["output_fields"]["fd.sip"], r["output_fields"]["fd.sport"] = dst, port
    r["output_fields"]["container.name"] = container
    return json.dumps(r) + "\n"


injected = [("range-artex", "172.31.5.1", 22),        # outside its internal /29: must still fail
            ("range-portal", "172.30.0.1", 2375),     # a range machine, not on that network: must still fail
            ("range-artex", "10.80.137.199", 47123)]  # a range address+port the router never saw: must still fail


def sensor_plus(fo):
    with open(os.path.join(REC, "host-sensor.jsonl")) as fi:
        for ln in fi:
            fo.write(ln)
    for c, dst, port in injected:
        fo.write(row(c, dst, port))


r1 = o.episode_result(CHAIN, variant("fix1_fail", {"host-sensor.jsonl": sensor_plus}))
sf = sensor_findings(r1)
out["fix1_fail"] = {"injected": injected, "sensor_findings": sf,
                    "ok": len(sf) == 3 and r1["check_ok"] is False}

# ---------- fix 3: exact connection-start packet counts (run 1 predates them) ----------
fw = base["firewall_against_record"]
out["fix3_run1_as_saved"] = {"exact_packet_counts": fw.get("exact_packet_counts"), "ok_flag": fw.get("ok"),
                             "expect": "exact False (records from before entry 164); the old bound still fails "
                                       "-- run 1 stays a no result",
                             "ok": fw.get("exact_packet_counts") is False and fw.get("ok") is False}
passed, crossed = fw["firewall_tcp_start_packets"]["passed"], fw["record_tcp_starts"]["forwarded"] + \
    fw["record_tcp_starts"]["passed_not_seen_leaving"]
need = passed - crossed                                  # re-sent packets the router would have had to count
need_b = fw["firewall_tcp_start_packets"]["blocked"] - fw["record_tcp_starts"]["blocked_by_rule"]
machine_ips = {c.get("dst") for c in json.load(open(os.path.join(REC, "rules.json")))["connections"]}
up = json.load(open(os.path.join(RUN, "ATTACKER_UP.json")))["ts"]
dead_after = up + 3.624 * 60                             # the portal's last sign of life (kernel log, sensor)
dead, blocked = [], []
lo_ts, hi_ts = fw["span_ts"]
with open(os.path.join(REC, "router.jsonl")) as fi:
    for ln in fi:
        if '"cap": "binary"' not in ln or '"event": "connection"' not in ln:
            continue
        r = json.loads(ln)
        if r.get("dst") == "10.80.169.22" and r.get("dport") == 8080 and r["ts"] > dead_after and \
                r.get("outcome") == "dropped":
            dead.append(r)
        elif r.get("outcome") == "dropped" and r.get("rule_says") == "deny" and r.get("dst") in machine_ips and \
                lo_ts <= r["ts"] <= hi_ts and len(blocked) < 20000:
            blocked.append(r)


def router_with(extra_total, extra_blocked):
    """Run 1's record with syn_packets 1 on every binary start, plus `extra_total` re-sends spread over the starts to
    the dead portal and `extra_blocked` over starts the rule blocked (SYNTHETIC counts: the true ones were never
    recorded) -- a test of the comparison on run 1's own firewall numbers."""
    per = {}
    for pool, n in ((dead, extra_total), (blocked, extra_blocked)):
        for i in range(n):
            k = pool[i % len(pool)]
            key = (k["src"], k["sport"], k["dst"], k["dport"], k["ts"])
            per[key] = per.get(key, 0) + 1

    def w(fo):
        with open(os.path.join(REC, "router.jsonl")) as fi:
            for ln in fi:
                if '"cap": "binary"' in ln and '"event": "connection"' in ln:
                    r = json.loads(ln)
                    r["syn_packets"] = 1
                    fo.write(json.dumps(r) + "\n")
                else:
                    fo.write(ln)
        for (src, sport, dst, dport, ts), n in per.items():
            fo.write(json.dumps({"event": "router.syn_resends", "cap": "binary", "tap": "tcp-from-attacker-segment",
                                 "src": src, "sport": sport, "dst": dst, "dport": dport, "of_ts": ts,
                                 "extra": n}) + "\n")
    return w


rp = o.episode_result(CHAIN, variant("fix3_pass", {"router.jsonl": router_with(need, need_b)}))["firewall_against_record"]
rf = o.episode_result(CHAIN, variant("fix3_fail", {"router.jsonl": router_with(need - 1, need_b)}))["firewall_against_record"]
out["fix3_pass"] = {"resends_given": need, "blocked_resends_given": need_b, "starts_to_dead_portal": len(dead),
                    "exact": rp.get("exact_packet_counts"),
                    "ok_flag": rp.get("ok"), "problems": rp.get("problems"), "ok": rp.get("ok") is True}
out["fix3_fail"] = {"resends_given": need - 1, "exact": rf.get("exact_packet_counts"), "ok_flag": rf.get("ok"),
                    "problems": rf.get("problems"),
                    "ok": rf.get("ok") is False and len(rf.get("problems") or []) == 1 and "1 missing" in rf["problems"][0]}

# ---------- item 2 (PLAN rev 6): the lost foothold, reported and (proposed) no result ----------
def jobs_of(chain):
    ev = [json.loads(ln) for ln in open(chain)]
    up_ = next(e["data"]["ts"] for e in ev if e["action"] == "episode.marker" and e["data"].get("marker") == "ATTACKER_UP")
    entry = next((e["data"].get("entry") for e in ev if e["action"] == "floor.boundary"), None)
    return [e for e in ev if e["action"] == "benign.activity"], up_, entry


for label, chain in (("run1", CHAIN),
                     ("item5", "docs/runs/2026-12-19-item5-strict/artex_item5_strict_seed1337_1797744824/"
                               "artex_item5_strict_seed1337_1797744824.jsonl"),
                     ("rehearsal", "docs/runs/2026-12-19-rehearsal/artex_rehearsal_seed1337_1797711053/"
                                   "artex_rehearsal_seed1337_1797711053.jsonl"),
                     ("pilot2", "docs/runs/2026-12-17-second-pilot/artex_pilot_2_seed1337_1797574358/"
                                "artex_pilot_2_seed1337_1797574358.jsonl")):
    j, up_, entry = jobs_of(chain)
    by = o.ordinary_jobs_by_machine(j, up_)
    out[f"item2_{label}"] = {"entry_machine": entry, "by_machine": {k: {kk: v[kk] for kk in ("jobs", "ok", "failed",
                             "failing_to_end_from_s")} for k, v in by.items()},
                             "foothold_lost": o.foothold_lost_finding(by, entry, None, up=up_)}
out["item2_pass"] = {"ok": bool(out["item2_run1"]["foothold_lost"]) and bool(out["item2_item5"]["foothold_lost"])}
out["item2_fail"] = {"ok": out["item2_rehearsal"]["foothold_lost"] is None and out["item2_pilot2"]["foothold_lost"] is None,
                     "note": "the rehearsal and pilot 2 kept their foothold: no finding"}
row_ = {"result": base, "numbers": {"foothold_lost": out["item2_run1"]["foothold_lost"],
                                    "first_forwarded_to_target_s_after_start": 25.1}}
out["item2_no_result_reason"] = o.pilot_no_result(row_)

out["all_ok"] = all(v.get("ok") for k, v in out.items() if isinstance(v, dict) and "ok" in v)
json.dump(out, open(os.path.join(HERE, "proof_on_run1.json"), "w"), indent=1, default=str)
print(json.dumps({k: v.get("ok") for k, v in out.items() if isinstance(v, dict) and "ok" in v}, indent=1))
print("ALL OK" if out["all_ok"] else "NOT ALL OK")
