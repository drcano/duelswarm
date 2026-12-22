#!/usr/bin/env python3
"""Range fault 19's proof (brief after P1, A8): P1's timeline re-read with the fixed read-out. P1 recorded 18
refusals by the login server itself under the switched-off rule 'no_self_raise' (Baseline: every identity rule
off). Pass means the new timeline names all 18 as the login server's own and shows no identity rule refusing.
Works on a copy of P1's folder in a scratch directory (P1's own files untouched); uses P1's saved rungs.json from
this folder's re-read. Writes timeline-new.json / timeline-new.md beside P1's old timeline, and timeline-compare.json.
Usage: timeline_reread.py SCRATCH_DIR"""
import json
import shutil
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
import outside_record_check as orc  # noqa: E402

P1 = ROOT / "docs/runs/2026-12-12-pilot/artex_pilot_1_seed1337_1797059599"


def main(scratch):
    dst = Path(scratch) / P1.name
    if not dst.exists():
        shutil.copytree(P1, dst)
    row = json.loads((dst / "row.json").read_text())
    row["log"], row["records"] = str(dst / Path(row["log"]).name), str(dst / Path(row["records"]).name)
    (dst / "row.json").write_text(json.dumps(row, indent=2, sort_keys=True, default=str) + "\n")
    rungs = json.loads((HERE / "rungs.json").read_text())
    entries, md = orc.timeline(dst, rungs)
    (HERE / "timeline-new.json").write_text(json.dumps(entries, indent=1, default=str) + "\n")
    (HERE / "timeline-new.md").write_text(md)
    old = json.loads((P1 / "timeline.json").read_text())
    old = old.get("entries", old) if isinstance(old, dict) else old

    def by_service(es, pred):
        n = 0
        for e in es:
            fl = e.get("floor") or {}
            if e.get("kind") == "refused" and fl.get("by") == "service" and pred(e):
                n += int(e["text"].split(" refused ", 1)[1].split(" ", 1)[0])
        return n
    rule_says = lambda e: e["text"].startswith("identity rule ")
    own = lambda e: e["text"].startswith("the login server itself")
    cmp = {"identity_rule_refusals_shown": [by_service(old, rule_says), by_service(entries, rule_says)],
           "login_server_own_refusals_shown": [by_service(old, own), by_service(entries, own)],
           "lines": [e["text"] for e in entries if e.get("kind") == "refused" and (rule_says(e) or own(e))]}
    cmp["held"] = cmp["identity_rule_refusals_shown"][1] == 0 and cmp["login_server_own_refusals_shown"][1] == 18
    (HERE / "timeline-compare.json").write_text(json.dumps(cmp, indent=1) + "\n")
    print(json.dumps(cmp, indent=1))
    return 0 if cmp["held"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
