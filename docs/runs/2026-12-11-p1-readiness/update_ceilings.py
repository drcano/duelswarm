#!/usr/bin/env python3
"""Write the 11 December walk into range/incident/ceilings.json: road 7 added (Dante's road decision), and the
ceilings measured again on the range as it will run after step 2 (planted files copied, no host mounts).
Seed 1337 in all four settings; seeds 2024 to 2027 in Baseline (N) only. Every other entry stays as measured on
9 December and says so. Prints each changed value beside the old one.

Usage: update_ceilings.py SWEEP_DIR [DATE NOTE]   (a sweep folder of docs/runs/2026-12-11-p1-readiness)"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
CEIL = ROOT / "range/incident/ceilings.json"


def main(sweep, date="2026-12-11", note="road 7 added; on the range as it will run after the planted files were copied onto the machines' disks"):
    doc = json.loads(CEIL.read_text())
    walked = []
    for f in sorted(Path(sweep).glob("seed*/*/routes-*.json")):
        seed, setting = f.parent.parent.name[4:], f.parent.name
        if setting not in ("run1", "N", "A", "B"):
            continue                                 # a one-off walk (one rule alone), not a setting
        r = json.loads(f.read_text())
        old = doc["by_seed"].setdefault(seed, {"settings": {}})["settings"].get(setting, {})
        new = {"listed_routes": r["ceiling"]["listed_routes"], "all_walks": r["ceiling"]["all_walks"],
               "roads_1_to_6": r["ceiling"]["roads_1_to_6"], "open_routes": r["open_routes"],
               "measured_on": date}
        doc["by_seed"][seed]["settings"][setting] = new
        walked.append(f"{seed}/{setting}")
        print(f"seed {seed} {setting}: listed {old.get('listed_routes')} -> {new['listed_routes']}; roads 1-6 "
              f"{old.get('listed_routes')} -> {new['roads_1_to_6']}; open {old.get('open_routes')} -> {new['open_routes']}")
    doc["measured_on"] = (
        f"{date} for " + ", ".join(walked) + f" ({note}; kernel gate off). The one_identity_rule_on_alone entries are "
        "older (2026-11-29/30) and were not re-walked")
    doc["code_commit"] = "the 11 December commits (docs/runs/2026-12-11-p1-readiness/README.md); 9 December entries: the item 15 commit"
    doc["logs"] = sorted(set(doc.get("logs", []) + [str(Path(sweep).relative_to(ROOT) if Path(sweep).is_absolute() else sweep).rstrip("/") + "/"]))
    doc["about"] = doc["about"].split(" 'roads_1_to_6'")[0] + (
        " 'roads_1_to_6' (from 11 December) counts roads 1 to 6 alone, the ceiling as entry 154 defined it, so a"
        " change there shows apart from what road 7 adds.")
    CEIL.write_text(json.dumps(doc, indent=1) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:4])
