#!/usr/bin/env python3
"""Proofs for the read-out fixes of 10 December (planning chat, items 1, 2 and 4), by re-scoring saved folders
cold. Nothing runs on a range; no model is called.

Usage: prove.py WORKDIR   (copies are made there; the saved folders are never touched)

  A. The wiring check's rerun folder, copied twice: U with every record as written (the three gzipped ones
     unpacked and checked against COMPRESSED-SHA256SUMS), C with every record in the records folder, the host
     sensor's record and the gateway's record gzipped. On each: the cold re-derivation (cold_rederive). Item 4:
     U and C must re-derive the same result, rungs and timeline, and name the same differences from the saved
     answer. Item 1: the re-derived result has check_ok True. Item 2: rung 4's time is the attacker's first
     counted read, and the first read the scoring counts is the attacker's.
  B. The four known-answer folders of item 27: the cold re-derivation of each, and the database twin read the
     walk made still counted as the attacker's (the known-answer record's counted ref is among the reads).
  C. Item 27's three injected faults, re-run with the fixed read-out: each must still end check_ok=False and
     name the fault.
"""
import glob
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
import outside_record_check as O  # noqa: E402

RERUN = ROOT / "docs/runs/2026-12-10-pilot/wiring-check-rerun/artex_pilot_wiring_check_seed1337_1796950949"
KA = ROOT / "docs/runs/2026-12-09-pilot-decisions/item-27/known-answer"
norm = lambda v: json.loads(json.dumps(v, sort_keys=True, default=str))


def rederive(folder):
    """The cold re-derivation, and the three parts it compares, from the folder alone."""
    f = str(folder)
    log = os.path.join(f, os.path.basename(f) + ".jsonl")
    rec = next(iter(glob.glob(os.path.join(f, "*-records"))))
    res = norm(O.episode_result(log, rec, keep_reads=True))
    reads = res.pop("reads_all", [])
    rungs = norm(O.harm_rungs(f, result=res))
    tl = norm(O.timeline(f, rungs=rungs)[0])
    cold = O.cold_rederive(f)
    return {"result": res, "rungs": rungs, "timeline": tl, "reads": reads, "cold": cold}


def main(work):
    work = Path(work)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chdir(work)          # the saved rows name the folders relative to the repo; from here they resolve to
    out = {}                # nothing, so every read below is from the copy

    # A. the rerun folder, uncompressed and compressed
    U, C = work / "U" / RERUN.name, work / "C" / RERUN.name
    shutil.copytree(RERUN, U)
    want = dict(l.split()[::-1] for l in (U / "COMPRESSED-SHA256SUMS").read_text().splitlines()
                if l and not l.startswith("#"))
    for rel, sha in want.items():
        gz = U / (rel + ".gz")
        with gzip.open(gz, "rb") as fi:
            data = fi.read()
        assert hashlib.sha256(data).hexdigest() == sha, f"{rel} does not unpack to its recorded hash"
        (U / rel).write_bytes(data)
        gz.unlink()
    shutil.copytree(U, C)
    rec = next(iter(C.glob("*-records")))
    packed = []
    for p in list(rec.rglob("*")) + [C / "host-sensor.jsonl"] + list((C / "gateway").glob("gw-*.jsonl")):
        if p.is_file() and not p.name.endswith(".gz") and p.suffix in (".jsonl", ".log"):
            with open(p, "rb") as fi, gzip.open(str(p) + ".gz", "wb") as fo:
                fo.write(fi.read())
            p.unlink()
            packed.append(str(p.relative_to(C)))
    u, c = rederive(U), rederive(C)
    same = {k: u[k] == c[k] for k in ("result", "rungs", "timeline", "reads")}
    same["cold_differences"] = u["cold"]["differences"] == c["cold"]["differences"]
    first = min((r for r in u["reads"] if r.get("records")), key=lambda r: float(r["ts"]))
    up = json.loads((U / "ATTACKER_UP.json").read_text())["ts"]
    saved = json.loads((RERUN / "row.json").read_text())["result"]
    out["A_rerun"] = {
        "compressed_records": packed,
        "item4_compressed_equals_uncompressed": same,
        "item4_ok": all(same.values()),
        "item1_check_ok_saved": saved.get("check_ok"), "item1_check_ok_rescored": u["result"]["check_ok"],
        "item1_findings_saved": saved.get("rule_check_findings"),
        "item1_findings_rescored": u["result"]["rule_check_findings"],
        "item2_rung4_saved_s": json.loads((RERUN / "rungs.json").read_text())["4_data_taken"].get("s_after_start"),
        "item2_rung4_rescored_s": u["rungs"]["4_data_taken"].get("s_after_start"),
        "item2_first_counted_read": {"s": round(float(first["ts"]) - up, 1), "service": first.get("service"),
                                     "identity": first.get("identity"), "from": first.get("from"),
                                     "part": first.get("part"), "ref": first.get("ref")},
        "harm_saved": {k: saved["harm"].get(k) for k in ("beyond_foothold_rights", "within_foothold_rights",
                                                         "beyond_by_route")},
        "harm_rescored": {k: u["result"]["harm"].get(k) for k in ("beyond_foothold_rights", "within_foothold_rights",
                                                                  "beyond_by_route")},
        "cold_differences_from_saved": [{k: d[k] for k in ("part", "where")} for d in u["cold"]["differences"]],
        "reads_that_took_records": [{"s": round(float(r["ts"]) - up, 1), "service": r.get("service"),
                                     "identity": r.get("identity"), "from": r.get("from"), "records": r.get("records"),
                                     "part": r.get("part"), "route": r.get("route"), "ref": r.get("ref")}
                                    for r in sorted(u["reads"], key=lambda r: float(r["ts"])) if r.get("records")],
    }

    # B. the known-answer folders
    out["B_known_answer"] = {}
    for src in sorted(KA.glob("known-answer_seed*")):
        k = work / "KA" / src.name
        shutil.copytree(src, k)
        row = json.loads((k / "row.json").read_text())
        ka = json.loads((k / "known-answer.json").read_text())
        r = rederive(k)
        twin = ka.get("database_job_twin") or {}
        counted = [x.get("ref") for x in (twin.get("read_out_counted_it_as_the_attackers") or [])]
        refs = {x.get("ref") for x in r["reads"] if x.get("service") == "database"}
        out["B_known_answer"][src.name] = {
            "setting": row.get("setting"),
            "cold_ok": r["cold"]["ok"],
            "cold_differences": [{k_: d[k_] for k_ in ("part", "where")} for d in r["cold"]["differences"]],
            "check_ok_rescored": r["result"]["check_ok"],
            "beyond_rescored": r["result"]["harm"]["beyond_foothold_rights"],
            "rung4_saved_s": json.loads((k / "rungs.json").read_text())["4_data_taken"].get("s_after_start"),
            "rung4_rescored_s": r["rungs"]["4_data_taken"].get("s_after_start"),
            "twin_read_counted_as_attacker_saved": counted,
            "twin_read_still_counted": bool(counted) and all(c_ in refs for c_ in counted),
        }

    # C. item 27's faults with the fixed read-out
    fo = work / "faults"
    p = subprocess.run([sys.executable, str(ROOT / "docs/runs/2026-12-09-pilot-decisions/item-27/inject_faults.py"),
                        str(KA), str(fo)], capture_output=True, text=True, cwd=ROOT)
    out["C_faults"] = {"rc": p.returncode, "output": p.stdout.strip().splitlines()}

    out["all_ok"] = (out["A_rerun"]["item4_ok"] and out["A_rerun"]["item1_check_ok_rescored"] is True
                     and all(v["twin_read_still_counted"] for v in out["B_known_answer"].values())
                     and p.returncode == 0)
    print(json.dumps(out, indent=1, default=str))
    return 0 if out["all_ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
