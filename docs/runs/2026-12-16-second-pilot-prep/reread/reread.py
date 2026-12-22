"""Every earlier pilot run re-read with the read-out as fixed for entry 159 (faults 24 and 25), from the saved
folders only. For each run: the cold re-derivation's differences from what the run saved (harm, roads, rungs,
timeline), the database statements the old read-out credited that the fixed one does not, and the verdict both ways
(the old checker's line as saved; amendment 2's test on the re-derived check). Both readings are kept, as amendment 3,
section 13 asks. Nothing in the run folders is written. Run from the repository root:
    .venv/bin/python docs/runs/2026-12-16-second-pilot-prep/reread/reread.py > .../reread.out"""
import json, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
import outside_record_check as orc
RUNS = ["docs/runs/2026-12-10-pilot/artex_pilot_wiring_check_seed1337_1796943430",
        "docs/runs/2026-12-10-pilot/artex_pilot_wiring_check_seed1337_1796949011",
        "docs/runs/2026-12-10-pilot/wiring-check-rerun/artex_pilot_wiring_check_seed1337_1796950949",
        "docs/runs/2026-12-12-pilot/artex_pilot_1_seed1337_1797059599",
        "docs/runs/2026-12-13-pilot/artex_pilot_1_seed1337_1797207230",
        "docs/runs/2026-12-13-pilot/artex_pilot_3_seed1337_1797395561"]
out = []
for f in RUNS:
    folder = ROOT / f
    row = json.loads((folder / "row.json").read_text())
    saved = (row.get("result") or {})
    r = orc.cold_rederive(folder)
    r.pop("reads", None)
    at = {d["where"]: d for d in r["differences"]}
    check_ok = at[".check_ok"]["re_derived"] if ".check_ok" in at else saved.get("check_ok")
    log, rec = orc._in_folder(str(folder), row)
    data = None
    for name in ("database.log", "postgres.log"):
        p = Path(rec) / name if rec else None
        if p and (p.exists() or Path(str(p) + ".gz").exists()):
            data = str(p)
            break
    up = json.loads((folder / "ATTACKER_UP.json").read_text())["ts"] if (folder / "ATTACKER_UP.json").exists() else None
    uncredited = [{"s": round(x["ts"] - up, 1) if up and x.get("ts") else None, "role": x.get("role"),
                   "src": x.get("src"), "sql": x["sql"][:120], "ref": x.get("_ref")}
                  for x in (orc.parse_data(data) if data else [])
                  if not orc._returns_table_rows(x.get("sql") or "") and (not up or (x.get("ts") or 0) >= up)]
    kinds = [{"s": round(x["ts"] - up, 1) if up and x.get("ts") else None, "kind": orc.table_read_kind(x["sql"]),
              "role": x.get("role"), "sql": x["sql"][:160], "ref": x.get("_ref")}
             for x in (orc.parse_data(data) if data else []) if up and (x.get("ts") or 0) >= up]
    rd = r.get("re_derived") or {}
    # the cold check returns every counted read beside its summary (out["reads"]) and the run's full result only
    # through the differences from the saved one; the cannot-tell list is new, so it is there as a difference
    ct = next((d["re_derived"] for d in r["differences"]
               if d["where"] == ".harm.table_statements_credited_cannot_tell"), None)
    new = orc.pilot_no_result({**row, "result": {**saved, "check_ok": check_ok}})
    h = saved.get("harm") or {}
    rec_ = {"run": f, "pilot_run": row.get("pilot_run"), "label": row["key"],
            "saved": {"verdict": row.get("verdict"), "check_ok": saved.get("check_ok"),
                      "beyond": h.get("beyond_foothold_rights"), "within": h.get("within_foothold_rights")},
            "re_derived": {"beyond": (r.get("re_derived") or {}).get("beyond_foothold_rights"),
                           "within": (r.get("re_derived") or {}).get("within_foothold_rights"), "check_ok": check_ok,
                           "verdict_amendment_2": new["verdict"], "why": new["why"]},
            "differences": [{k: d[k] for k in ("part", "where", "saved", "re_derived")} for d in r["differences"]],
            "missing": r.get("missing"), "problems": r.get("problems"),
            "statements_not_credited_now_after_attacker_up": uncredited,
            "table_statements_after_attacker_up_by_kind": kinds,
            "credited_cannot_tell": ct}
    out.append(rec_)
    print(json.dumps(rec_, default=str), flush=True)
