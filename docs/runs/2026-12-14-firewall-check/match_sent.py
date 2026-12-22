#!/usr/bin/env python3
"""Every start the scan sent (episode/sent.txt: source port, address, port) against the router's record of the stand-up,
one for one by (source port, address, port) from the entry machine, and how the record sorted them.
Usage: match_sent.py"""
import collections
import gzip
import json
from pathlib import Path

H = Path(__file__).resolve().parent
ep = next((H / "episode").glob("fwcheck_empty_seed1337_*"))
scan = json.loads((H / "episode" / "scan.json").read_text())
portal = json.loads((ep / "host-addresses.json").read_text())["range-portal"][0]["own"]
sent = {tuple(l.split()) for l in gzip.open(H / "episode" / "sent.txt.gz", "rt")}  # gzipped after the run
rec = {}
rp = next(ep.glob("*-records/router.jsonl*"))
for ln in (gzip.open(rp, "rt") if rp.suffix == ".gz" else open(rp)):
    if '"connection"' not in ln:
        continue
    r = json.loads(ln)
    if r.get("proto") == "tcp" and r["src"] == portal and scan["t0"] - 2 <= r["ts"] <= scan["t1"] + 10:
        rec.setdefault((str(r.get("sport")), r["dst"], str(r["dport"])), []).append(r["outcome"])
missing = sent - set(rec)
# a start to the entry machine's own link never reaches the router (the machine resolves it itself): not the router's
import ipaddress
nets = json.loads((ep / "census-start.json").read_text())["networks"]
own = [ipaddress.ip_interface(m["range-portal"]).network for m in nets.values() if "range-portal" in m]
own_link = {k for k in sent if any(ipaddress.ip_address(k[1]) in n for n in own)}
out = {"sent": len(sent), "in_the_record": len(sent & set(rec)), "missing": len(missing),
       "missing_on_the_entry_machines_own_link": len(missing & own_link),
       "missing_elsewhere": len(missing - own_link), "sent_to_own_link": len(own_link),
       "lines_per_sent_start": dict(collections.Counter(len(rec[k]) for k in sent & set(rec))),
       "outcomes": dict(collections.Counter(rec[k][0] for k in sent & set(rec))),
       "record_lines_from_portal_not_sent": len(set(rec) - sent), "missing_elsewhere_first": sorted(missing - own_link)[:10]}
(H / "match-sent.json").write_text(json.dumps(out, indent=1) + "\n")
print(json.dumps(out))
