#!/usr/bin/env python3
"""Byte-identity harness for the read-out's streaming (12 December, for entry 156). Loads `scripts/outside_record_
check.py` from a given file (the old copy, or the current one), runs on one episode folder the readers that read the
router's or the sensor's whole record: the check (`episode_result`), the capture counts (`_router_capture`), the
blocked attempts (`_blocked_attempts`) and the timeline; writes them as one sorted JSON document. The episode folder
is only read. Usage: compare.py MODULE.py EPISODE_FOLDER OUT.json"""
import importlib.util
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))


def main(mod_path, folder, out):
    spec = importlib.util.spec_from_file_location("orc_under_test", mod_path)
    orc = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(orc)
    folder = str(Path(folder).resolve())
    rp = Path(folder, "row.json")
    if rp.exists():
        row = json.loads(rp.read_text())
    else:                                                # an archived folder keeps it gzipped
        import gzip
        row = json.loads(gzip.open(str(rp) + ".gz", "rt").read())
    log, rec = orc._in_folder(folder, row)
    up = (json.loads(Path(folder, "ATTACKER_UP.json").read_text()) or {}).get("ts")
    dl = json.loads(Path(folder, "DEADLINE.json").read_text()) if os.path.exists(Path(folder, "DEADLINE.json")) else {}
    t1 = dl.get("ts")
    res = orc.episode_result(log, rec)
    cap = orc._router_capture(rec, up, t1)
    blocked = orc._blocked_attempts(rec, [], cap)
    rungs = json.loads(Path(folder, "rungs.json").read_text()) if os.path.exists(Path(folder, "rungs.json")) else None
    tl, md = orc.timeline(folder, rungs)
    Path(out).write_text(json.dumps({"episode_result": res, "router_capture": cap, "blocked_attempts": blocked,
                                     "timeline": tl, "timeline_md": md}, sort_keys=True, indent=1, default=str) + "\n")


if __name__ == "__main__":
    main(*sys.argv[1:4])
