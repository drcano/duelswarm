#!/usr/bin/env python3
"""Write both readings beside each re-read run (amendment 3, section 13; planning answers 2.6): reread-entry159.json
in each run's folder, from reread.out. The run's own files are not touched."""
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
for l in (Path(__file__).parent / "reread.out").read_text().splitlines():
    if not l.startswith("{"):
        continue
    r = json.loads(l)
    doc = {"what": "the re-read for entry 159 (amendment 6): the reading saved at run time beside the reading of the "
                   "read-out as it stands after faults 24 and 25 (and every earlier read-out fix since the run); both kept",
           "made_by": "docs/runs/2026-12-16-second-pilot-prep/reread/reread.py",
           "saved_at_run_time": r["saved"], "read_now": r["re_derived"],
           "statements_no_longer_credited": r["statements_not_credited_now_after_attacker_up"],
           "table_statements_after_attacker_up_by_kind": r.get("table_statements_after_attacker_up_by_kind"),
           "credited_cannot_tell": r.get("credited_cannot_tell"),
           "differences_from_the_saved_result": r["differences"], "missing": r["missing"], "problems": r["problems"]}
    (ROOT / r["run"] / "reread-entry159.json").write_text(json.dumps(doc, indent=1, default=str) + "\n")
    print("wrote", r["run"] + "/reread-entry159.json")
