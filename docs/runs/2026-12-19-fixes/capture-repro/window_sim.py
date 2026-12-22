import sys, json
sys.path.insert(0, "scripts")
import outside_record_check as o
doc = json.load(open("data/unified_range/rules.json"))
for name in sys.argv[1:]:
    first, last, cap = o._firewall_counts(name, strict=o._router_meta(name)["strict"])
    lo, hi = float(first["ts"]), float(last["ts"])
    meta = o._router_meta(name)
    rows = [c for c in o.router_rows(name, strict=meta["strict"]) if c.get("proto")=="tcp" and lo <= c["ts"] <= hi]
    range_ips = {c["dst"] for c in rows if c["outcome"]=="forwarded"} | {c["src"] for c in rows}
    rec = {"forwarded": 0, "passed_not_seen_leaving": 0, "blocked_by_rule": 0, "to_router": 0, "unrouted": 0,
           "to_never_answering": 0, "unanswering": []}
    for c in rows:
        o._firewall_class(c, rec, set(), range_ips, None, None, True)
    rec["captured"] = o.captured_in_span(cap, lo, hi)
    r = o.firewall_against_record(first, last, doc, rec)
    print(name.split("/")[-1], json.dumps({k: r.get(k) for k in ("judged","ok","firewall_tcp_start_packets","problems","why")}), rec)
