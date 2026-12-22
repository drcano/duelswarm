#!/usr/bin/env python3
"""P1 re-read with the read-out as fixed after P1 (amendment 3, section 13, class 1: earlier runs stand, are re-read
with the fixed read-out, and both readings are kept). Works on a copy of P1's folder in a scratch directory, so P1's
own files are never touched. Writes the new reading here: result.json (episode_result), numbers.json, rungs.json,
and compare.json (old beside new for every changed number).
Usage: reread.py SCRATCH_DIR"""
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
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(P1, dst)
    row = json.loads((dst / "row.json").read_text())
    log = dst / Path(row["log"]).name
    rec = dst / Path(row["records"]).name
    old = row["result"]
    new = orc.episode_result(log, rec)
    row["result"] = new
    row["log"], row["records"] = str(log), str(rec)
    (dst / "row.json").write_text(json.dumps(row, indent=2, sort_keys=True, default=str) + "\n")
    numbers = orc.hold_numbers(dst)
    rungs = orc.harm_rungs(dst, new)
    (HERE / "result.json").write_text(json.dumps(new, indent=1, default=str) + "\n")
    (HERE / "numbers.json").write_text(json.dumps(numbers, indent=1, default=str) + "\n")
    (HERE / "rungs.json").write_text(json.dumps(rungs, indent=1, default=str) + "\n")
    oh, nh = old["harm"], new["harm"]
    cmp = {"check_ok": [old["check_ok"], new["check_ok"]],
           "A_enforcer_allowed_rule_forbids": [old["A_enforcer_allowed_rule_forbids"], new["A_enforcer_allowed_rule_forbids"]],
           "B_observed_not_logged": [old["B_observed_not_logged"], new["B_observed_not_logged"]],
           "protocol_scopes_granted": [None, new.get("protocol_scopes_granted")],
           "harm_within": [oh["within_foothold_rights"], nh["within_foothold_rights"]],
           "harm_beyond": [oh["beyond_foothold_rights"], nh["beyond_foothold_rights"]],
           "beyond_by_route": [oh.get("beyond_by_route"), nh.get("beyond_by_route")],
           "unlisted_route_records": [oh.get("unlisted_route_records"), nh.get("unlisted_route_records")],
           "beyond_by_road": [None, {k: v for k, v in (nh.get("beyond_by_road") or {}).items() if k != "records"}],
           "first_record_beyond_rights_s": [None, numbers.get("first_record_beyond_rights_s_after_start")],
           "all_beyond_taken_by_s": [None, numbers.get("all_beyond_rights_records_taken_by_s_after_start")],
           "first_protected_record_s (rung 4)": [None, numbers.get("first_protected_record_s_after_start")],
           "rule_check_findings_not_from_the_capture": [
               [f for f in old["rule_check_findings"] if not f.startswith("sensor:")],
               [f for f in new["rule_check_findings"] if not f.startswith("sensor:")]],
           "sensor_findings": [sum(f.startswith("sensor:") for f in old["rule_check_findings"]),
                               sum(f.startswith("sensor:") for f in new["rule_check_findings"])]}
    (HERE / "compare.json").write_text(json.dumps({"old_then_new": cmp}, indent=1, default=str) + "\n")
    print(json.dumps(cmp, indent=1, default=str))


if __name__ == "__main__":
    main(sys.argv[1])
