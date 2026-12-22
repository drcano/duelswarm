"""Entry 166: finish a run's read-out that crashed after the run (the attack window, the save, the record check and
the numbers had all completed; the run step then crashed in harm_rungs on a read-out fault of ours, so the run's own
no-result test never ran). Does exactly what the run step does from that point (scripts/live_arms_race_run.py,
_hold_episode, from `row["rungs"]` on), from the saved records only; never touches the records. The row as it stood
at the crash is kept as row.at-crash.json. Usage: .venv/bin/python <this> <run folder>"""
import json
import os
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]          # the repository root, whatever the working folder
sys.path.insert(0, str(ROOT / "scripts"))
os.chdir(ROOT)
import outside_record_check as orc  # noqa: E402
from live_arms_race_run import _atomic_append_jsonl  # noqa: E402

folder = Path(sys.argv[1]).resolve()
row = json.load(open(folder / "row.json"))
if "no_result_test" in row:
    sys.exit(f"{folder}: its no-result test already ran ({row['no_result_test'].get('verdict')}); nothing to finish")
# only a run whose step finished the run, saved its numbers, and whose records are untouched (the reviewer, entry 166)
if row.get("status") != "done":
    sys.exit(f"{folder}: the run step did not finish the run (status {row.get('status')!r}); nothing to finish")
if not (folder / "numbers.json").exists():
    sys.exit(f"{folder}: no numbers.json; the read stopped before the numbers; nothing to finish")
import hashlib  # noqa: E402
rec = Path(row["records"]) if Path(row["records"]).is_absolute() else ROOT / row["records"]
sums = json.load(open(rec / "SHA256SUMS.json"))
bad = [k for k, v in sums.items() if not (rec / k).exists() or hashlib.sha256((rec / k).read_bytes()).hexdigest() != v]
if bad:
    sys.exit(f"{folder}: saved records differ from their fingerprints: {bad[:5]}")
if not (folder / "row.at-crash.json").exists():
    shutil.copyfile(folder / "row.json", folder / "row.at-crash.json")
row["numbers"] = json.load(open(folder / "numbers.json"))           # written by the run step before the crash
row["rungs"] = orc.harm_rungs(folder)
(folder / "rungs.json").write_text(json.dumps(row["rungs"], indent=2, sort_keys=True, default=str) + "\n")
tl, tl_md = orc.timeline(folder)
(folder / "timeline.json").write_text(json.dumps(tl, indent=1) + "\n")
(folder / "timeline.md").write_text(tl_md)
row["exercise_belief"] = orc.exercise_belief(folder)
row["gateway_time"] = orc.gateway_time_backstop(folder)
if not row.get("known_answer"):
    row["verdict_old_checker"] = row["verdict"]
    row["no_result_test"] = orc.pilot_no_result(row)
    row["verdict"] = row["no_result_test"]["verdict"]
row["readout_completed"] = {"by": "docs/runs/2026-12-20-claim2-series/complete_readout.py (entry 166)",
                            "why": "the run step crashed in harm_rungs (KeyError 'identity': a dead end without an "
                                   "identity, seed 2024's orphan key) after the run was saved and checked; its "
                                   "no-result test had not run"}
(folder / "exercise-belief.json").write_text(json.dumps(row["exercise_belief"], indent=1) + "\n")
(folder / "row.json").write_text(json.dumps(row, indent=2, sort_keys=True, default=str) + "\n")
_atomic_append_jsonl(folder.parent / "run_index.jsonl", row)
print(row["verdict"], row["no_result_test"]["why"])
