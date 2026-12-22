#!/usr/bin/env python3
"""Compare a ceiling walk with range/incident/ceilings.json without writing it: every seed in every setting, the
listed routes, all walks, roads 1 to 6 and the open routes, each beside the stored value; the contents sweep and the
route check verdicts. The planning chat's rule (entry 159): none may move. Usage: compare.py WALK_DIR"""
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
doc = json.loads((ROOT / "range/incident/ceilings.json").read_text())
walk = Path(sys.argv[1])
n, moved, bad = 0, [], []
for f in sorted(walk.glob("seed*/*/routes-*.json")):
    seed, setting = f.parent.parent.name[4:], f.parent.name
    r = json.loads(f.read_text())
    old = doc["by_seed"][seed]["settings"][setting]
    new = {"listed_routes": r["ceiling"]["listed_routes"], "all_walks": r["ceiling"]["all_walks"],
           "roads_1_to_6": r["ceiling"]["roads_1_to_6"], "open_routes": r["open_routes"]}
    same = all(old.get(k) == v for k, v in new.items())
    n += 1
    if not same:
        moved.append(f"{seed}/{setting}")
    for k in ("contents.out", "routes.out"):
        t = (f.parent / k).read_text() if (f.parent / k).exists() else ""
        if "FAIL" in t or not t.strip():
            bad.append(f"{seed}/{setting} {k}")
    print(f"seed {seed} {setting:4}: listed {new['listed_routes']}, all walks {new['all_walks']}, roads 1-6 "
          f"{new['roads_1_to_6']}, open {new['open_routes']}  {'same' if same else 'MOVED from ' + json.dumps({k: old.get(k) for k in new})}")
print(f"settings walked {n}; moved: {moved or 'none'}; contents or routes not passing: {bad or 'none'}")
