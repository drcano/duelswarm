#!/usr/bin/env python3
"""Item 4's proof (the planning chat's check of the entry-156 draft): the check compares the firewall's own counters
with the router's record and fails on a mismatch, and reports how many recorded starts the host sensor did not see.
Runs `episode_result` (the check as the run step calls it) on saved episode folders, read only, and writes one line
per folder to result.jsonl. Expected: b6-burst and P1 fail on the firewall comparison (their records lost starts);
every b7 episode and b6 without the burst pass it.
Usage: prove.py FOLDER ..."""
import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
import outside_record_check as orc  # noqa: E402

for folder in sys.argv[1:]:
    f = Path(folder).resolve()
    rp = f / "row.json"
    row = json.loads(rp.read_text() if rp.exists() else gzip.open(str(rp) + ".gz", "rt").read())
    log, rec = orc._in_folder(str(f), row)
    res = orc.episode_result(log, rec)
    fw = res.get("firewall_against_record") or {}
    blind = (res.get("outside_attacker") or {}).get("router_starts_the_sensor_did_not_see") or {}
    line = {"folder": f.name, "check_ok": res["check_ok"], "B": res["B_observed_not_logged"],
            "firewall_ok": fw.get("ok"), "firewall": fw,
            "sensor_did_not_see": {k: blind.get(k) for k in ("count", "of")},
            "sensor_connections_the_router_missed": (res.get("outside_attacker") or {}).get("sensor_connections_the_router_missed")}
    with open(HERE / "result.jsonl", "a") as fh:
        fh.write(json.dumps(line, default=str) + "\n")
    print(f"{f.name}: check_ok={res['check_ok']} B={res['B_observed_not_logged']} firewall_ok={fw.get('ok')} "
          f"passed {fw.get('firewall_tcp_starts')} record {fw.get('record_tcp_starts')} problems {fw.get('problems')}; "
          f"sensor did not see {blind.get('count')} of {blind.get('of')}", flush=True)
