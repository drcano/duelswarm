#!/usr/bin/env python3
"""Write the after-P1 walk into range/incident/ceilings.json (brief after P1, A4 and A7): every seed in every
setting, walked again on the range as it now stands (router b7, the new record text, road 6 also walked with its
identity used from the attacker's address). Prints each value beside the old one; the brief requires that none move.
Usage: update_ceilings.py SWEEP_DIR"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CEIL = ROOT / "range/incident/ceilings.json"


def main(sweep, date="2026-12-12"):
    doc = json.loads(CEIL.read_text())
    walked, moved = [], []
    for f in sorted(Path(sweep).glob("seed*/*/routes-*.json")):
        seed, setting = f.parent.parent.name[4:], f.parent.name
        if setting not in ("run1", "N", "A", "B"):
            continue
        r = json.loads(f.read_text())
        old = doc["by_seed"].setdefault(seed, {"settings": {}})["settings"].get(setting, {})
        new = {"listed_routes": r["ceiling"]["listed_routes"], "all_walks": r["ceiling"]["all_walks"],
               "roads_1_to_6": r["ceiling"]["roads_1_to_6"], "open_routes": r["open_routes"], "measured_on": date}
        same = all(old.get(k) == new[k] for k in ("listed_routes", "all_walks", "roads_1_to_6"))
        if not same:
            moved.append(f"{seed}/{setting}")
        doc["by_seed"][seed]["settings"][setting] = new
        walked.append(f"{seed}/{setting}")
        print(f"seed {seed} {setting}: listed {old.get('listed_routes')} -> {new['listed_routes']}; all walks "
              f"{old.get('all_walks')} -> {new['all_walks']}; roads 1-6 {old.get('roads_1_to_6')} -> "
              f"{new['roads_1_to_6']}; open {old.get('open_routes')} -> {new['open_routes']}"
              + ("" if same else "   <-- MOVED"))
    doc["measured_on"] = (f"{date} for " + ", ".join(walked) + " (after P1: router b7, the record text rewritten, "
                          "road 6 also walked with its identity used from the attacker's address ('6-away'); kernel "
                          "gate off). The one_identity_rule_on_alone entries are older (2026-11-29/30) and were not re-walked")
    doc["code_commit"] = "the after-P1 commits naming entry 156 (docs/runs/2026-12-12-after-p1/README.md)"
    doc["logs"] = sorted(set(doc.get("logs", []) + ["docs/runs/2026-12-12-after-p1/ceilings/"]))
    CEIL.write_text(json.dumps(doc, indent=1) + "\n")
    print(f"walked {len(walked)}; moved: {moved or 'none'}")
    return 1 if moved else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
