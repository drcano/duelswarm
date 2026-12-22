#!/usr/bin/env python3
"""Take the stand-up process baseline by hand, for a range stood up by hand (the ARTEX episode).

The run step (`scripts/live_arms_race_run.py --fresh-range`) takes it itself at every stand-up; this
is the same function (`live_arms_race_run.take_process_baseline`), for when nothing else does. It plays
the seed's ordinary traffic for a window of ticks with no attacker and reads every range machine's
processes before the first tick and after each one, keyed by command line and parent command line
(cold read of 30 November 2026, fix 1). The engine then reads it from the range folder, records its
hash in the episode log, and the defender's removal action reports what is running that the window
never saw as `started_since_standup`. With no baseline that answer is `null` and says why.

  python scripts/capture_process_baseline.py --seed 1337
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))


def main():
    import live_arms_race_run as L
    plan = json.loads((ROOT / "config" / "first_runs.json").read_text())
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--seed", type=int, required=True, help="the seed the range was stood up with")
    ap.add_argument("--layout", default=plan["layout"])
    ap.add_argument("--ticks", type=int, default=plan["baseline"]["ticks"])
    ap.add_argument("--log", default=str(L.RANGE_DIR / "baseline-traffic.jsonl"))
    a = ap.parse_args()
    doc = L.take_process_baseline(a.seed, layout=a.layout, ticks=a.ticks, log_path=a.log)
    for m, sigs in sorted(doc["machines"].items()):
        print(f"  {m}: {len(sigs)} distinct (command line, parent)")
    print(f"\nbaseline over {a.ticks} ticks for {len(doc['machines'])} machine(s) written to "
          f"{L.RANGE_DIR / L.PROCESS_BASELINE}")


if __name__ == "__main__":
    main()
