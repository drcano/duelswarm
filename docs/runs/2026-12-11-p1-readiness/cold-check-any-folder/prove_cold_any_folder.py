#!/usr/bin/env python3
"""Range fault 10's proof (step 4, 11 December): the cold check gives the same answer from any working folder,
or refuses to run.

The fault: the read-out took the log and the records folder from the paths the run saved in row.json, which are
relative to the repository root. Run from the root on a copy, it read the ORIGINAL folder's records; run from
anywhere else, it found nothing and re-derived rungs 1 to 3 differently, without saying so.

For each saved folder (the wiring check rerun, and the four known-answer folders of item 27):
  in place   the cold check on the saved folder, run from the repository root (how the run step runs it)
  elsewhere  the cold check on a copy, run from an unrelated working folder (WORKDIR), the copy named by an
             absolute path, and again by a path relative to that folder
All three must give the same answer: the same ok, the same differences from the saved answer, the same
re-derived numbers. Then the refusal: a copy whose records folder is gone, and a copy whose row.json names a
records folder the copy does not hold, must each be refused ("missing"), never re-derived from somewhere else.

Usage: prove_cold_any_folder.py WORKDIR   (exit 0 if all hold; JSON on stdout)
"""
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
if os.environ.get("DS_ORC_DIR"):            # to run the same proof on another copy of the read-out (the one before the fix)
    sys.path.insert(0, os.environ["DS_ORC_DIR"])
import outside_record_check as O  # noqa: E402

FOLDERS = [ROOT / "docs/runs/2026-12-10-pilot/wiring-check-rerun/artex_pilot_wiring_check_seed1337_1796950949",
           *sorted((ROOT / "docs/runs/2026-12-09-pilot-decisions/item-27/known-answer").glob("known-answer_seed*"))]


def answer(folder):
    try:
        c = O.cold_rederive(str(folder))
    except Exception as e:                       # a crash is an answer too (and never a refusal)
        return {"ok": None, "missing": [], "problems": [], "differences": [], "re_derived": None,
                "crashed": f"{type(e).__name__}: {e}"}
    norm = lambda v: json.loads(json.dumps(v, sort_keys=True, default=str))
    return norm({"ok": c["ok"], "missing": c["missing"], "problems": c["problems"],
                 "differences": c["differences"], "re_derived": c.get("re_derived")})


def main(work):
    work = Path(work).resolve()
    if work.exists():
        shutil.rmtree(work)
    (work / "copies").mkdir(parents=True)
    out, held = {"folders": {}}, True
    for src in FOLDERS:
        os.chdir(ROOT)
        here = answer(src.relative_to(ROOT))
        dst = work / "copies" / src.name
        shutil.copytree(src, dst)
        os.chdir(work)
        abs_ = answer(dst)
        rel = answer(Path("copies") / src.name)
        same = here == abs_ == rel
        held &= same
        out["folders"][src.name] = {"in_place_from_root": {"ok": here["ok"], "differences": len(here["differences"]),
                                                           "re_derived": here["re_derived"]},
                                    "copy_elsewhere_same_answer_absolute": here == abs_,
                                    "copy_elsewhere_same_answer_relative": here == rel, "held": same}
    # the refusals
    os.chdir(work)
    src = FOLDERS[0]
    gone = work / "refuse-no-records" / src.name
    shutil.copytree(src, gone)
    for rec in gone.glob("*-records"):
        shutil.rmtree(rec)
    a = answer(gone)
    r1 = a["ok"] is False and any("records" in m for m in a["missing"])
    other = work / "refuse-row-names-elsewhere" / src.name
    shutil.copytree(src, other)
    row = json.loads((other / "row.json").read_text())
    row["records"] = str(src / "a-records-folder-this-copy-does-not-hold")
    (other / "row.json").write_text(json.dumps(row))
    b = answer(other)
    r2 = b["ok"] is False and any("records" in m for m in b["missing"])
    out["refusals"] = {"records_folder_removed": {"refused": r1, "missing": a["missing"]},
                       "row_names_a_folder_the_copy_does_not_hold": {"refused": r2, "missing": b["missing"]}}
    held &= r1 and r2
    out["all_held"] = held
    print(json.dumps(out, indent=1))
    return 0 if held else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
