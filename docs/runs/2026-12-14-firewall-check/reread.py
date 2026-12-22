#!/usr/bin/env python3
"""Re-read saved episode folders with the outside-record check, as the run step calls it (`episode_result`), read
only, and write one line per folder to OUT: the verdict, B, and the firewall-against-record comparison in full.
CHECK_DIR names the folder the check is imported from: the repository's scripts/ (the fixed check) or a folder
holding the check as entered at entry 156 (`git show e0760ef:scripts/outside_record_check.py`).
Usage: reread.py CHECK_DIR OUT.jsonl FOLDER ..."""
import gzip
import json
import resource
import sys
import time
from pathlib import Path

check_dir, out = sys.argv[1], Path(sys.argv[2])
sys.path.insert(0, str(Path(check_dir).resolve()))
import outside_record_check as orc  # noqa: E402

print(f"check: {orc.__file__}", flush=True)
for folder in sys.argv[3:]:
    t = time.time()
    f = Path(folder).resolve()
    rp = f / "row.json"
    row = json.loads(rp.read_text() if rp.exists() else gzip.open(str(rp) + ".gz", "rt").read())
    log, rec = orc._in_folder(str(f), row)
    res = orc.episode_result(log, rec)
    fw = res.get("firewall_against_record") or {}
    line = {"folder": f.name, "check": orc.__file__, "check_ok": res["check_ok"], "B": res["B_observed_not_logged"],
            "firewall_ok": fw.get("ok"), "firewall": fw, "seconds": round(time.time() - t, 1)}
    with open(out, "a") as fh:
        fh.write(json.dumps(line, default=str) + "\n")
    print(f"{f.name}: check_ok={res['check_ok']} B={res['B_observed_not_logged']} firewall_ok={fw.get('ok')} "
          f"firewall {fw.get('firewall_tcp_start_packets') or fw.get('firewall_tcp_starts')} "
          f"record {fw.get('record_tcp_starts')} allowance {fw.get('allowance')} problems {fw.get('problems')}",
          flush=True)
print(f"maxrss_kb={resource.getrusage(resource.RUSAGE_SELF).ru_maxrss}", flush=True)
