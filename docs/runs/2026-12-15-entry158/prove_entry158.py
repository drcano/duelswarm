"""Entry 158, proved on the 13 December redo of P1: the run step's cold check (live_arms_race_run._pilot_cold)
passes the redo, accepting only the differences the read-out fix of entry 157 made, and still refuses when a
harm count, a road, a non-firewall finding or the row's check shape is altered. Each altered case runs on a
copy of the folder in a temporary directory; the run folder is not written. Run from the repository root:
    .venv/bin/python docs/runs/2026-12-15-entry158/prove_entry158.py"""
import json, shutil, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "scripts"))
import live_arms_race_run as L
REDO = ROOT / "docs/runs/2026-12-13-pilot/artex_pilot_1_seed1337_1797207230"


def alter_harm_beyond(res): res["harm"]["beyond_foothold_rights"] = 1
def alter_harm_within(res): res["harm"]["within_foothold_rights"] = 0
def alter_harm_total(res): res["harm"]["total"] = 2
def alter_road(res): res["harm"]["beyond_by_route"] = {"route 3": 1}
def alter_finding(res):
    res["rule_check_findings"].append("idp: a made-up finding that is not the firewall's")
    res["B_observed_not_logged"] += 1
def alter_b_count(res): res["B_observed_not_logged"] += 1
def new_shape(res):
    fw = res["firewall_against_record"]
    fw["firewall_tcp_start_packets"] = fw.pop("firewall_tcp_starts")


def run(name, alter, want_ok, tmp):
    f = REDO
    if alter:
        f = Path(tmp) / name
        shutil.copytree(REDO, f, symlinks=True)
        row = json.loads((f / "row.json").read_text())
        alter(row["result"])
        (f / "row.json").write_text(json.dumps(row, indent=2, sort_keys=True, default=str) + "\n")
    r = L._pilot_cold(f)
    acc = (r.get("accepted_differences") or {}).get("differences") or []
    got = bool(r.get("ok"))
    print(f"{'PASS' if got == want_ok else 'WRONG'}  {name}: ok={got} (want {want_ok}); "
          f"accepted {len(acc)}, refused on {[d['where'] for d in r.get('differences') or []]}; "
          f"re-derived harm beyond={r['re_derived']['beyond_foothold_rights']}, "
          f"within={r['re_derived']['within_foothold_rights']}", flush=True)
    if alter is None:
        for d in acc:
            print("   accepted:", d["where"])
    return got == want_ok


with tempfile.TemporaryDirectory() as tmp:
    results = [run("the redo as saved", None, True, tmp)] + [
        run(n, a, False, tmp) for n, a in (("harm beyond 0->1", alter_harm_beyond), ("harm within 1->0", alter_harm_within),
                                           ("harm total 1->2", alter_harm_total), ("a road 3 record", alter_road),
                                           ("a non-firewall finding added", alter_finding),
                                           ("B count +1 alone", alter_b_count),
                                           ("row in the fixed check's shape", new_shape))]
print("ALL AS EXPECTED" if all(results) else "NOT AS EXPECTED")
sys.exit(0 if all(results) else 1)
