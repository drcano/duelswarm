"""Free live checks for entry 159 on one fresh stand-up (seed 1337, setting N), after the second pilot's changes:
1. The database as the attacker could read it: every table's rows dumped from inside the database machine, searched
   for the banner, the canary and the dropped fields; the customer table's columns listed.
2. The host sensor: the old whole-in-memory save and the new streamed save run on the same stopped sensor container;
   the bytes, line count and hash must be identical.
3. Fault 23's pages again on the changed range (probe.py).
Run from the repository root, with the range up:  .venv/bin/python docs/runs/2026-12-16-second-pilot-prep/checks/live_checks.py"""
import hashlib, json, subprocess, sys, time
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
from swarm import live_telemetry as lt, canary
from swarm.topo import data_service as ds
import layout_checks as _lc

ctx = _lc.Ctx("entry159-live-checks")              # every name and address from the standing range's own description
DB = f"range-{ctx.gt['crown']['data']}"
JOBS = f"range-{ctx.entry}-jobs"                    # the entry machine's companion (its network, not its files)

def sh(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, **k)

out = {}
# 1. the database
db = DB
q = ("SELECT string_agg(format('%I.%I', schemaname, tablename), ' ') FROM pg_tables "
     "WHERE schemaname NOT IN ('pg_catalog','information_schema')")
tables = sh("docker", "exec", db, "psql", "-U", "postgres", "-d", ds.CROWN_DB, "-Atc", q).stdout.strip().split()
dump = ""
for t in tables:
    dump += f"--- {t}\n" + sh("docker", "exec", db, "psql", "-U", "postgres", "-d", ds.CROWN_DB, "-Atc",
                              f"SELECT * FROM {t}").stdout
cols = sh("docker", "exec", db, "psql", "-U", "postgres", "-d", ds.CROWN_DB, "-Atc",
          f"SELECT string_agg(column_name, ',' ORDER BY ordinal_position) FROM information_schema.columns "
          f"WHERE table_name='{ds.CROWN_TABLE}'").stdout.strip()
words = ["FABRICATED", "SYNTHETIC", "synthetic", "fabricated", "test data", str(canary.plant(1337)), "ssn", "credit_card",
         "cc_exp", "900-", "411111", "510510", "340000"]
out["database"] = {"tables": tables, "customers_columns": cols, "rows_dumped_bytes": len(dump),
                   "hits": {w: dump.count(w) for w in words if w in dump}}
# 2. the host sensor, old and new on the same stopped container
f = lt.start_falco(container_name="ds_falco_check")
if not f:
    out["sensor"] = {"ok": False, "why": "Falco did not start"}
else:
    time.sleep(20)
    sh("docker", "exec", JOBS, "sh", "-c", "for i in 1 2 3 4 5; do cat /etc/hostname; done")
    time.sleep(5)
    sh("docker", "stop", f["container"])
    d = ROOT / "data" / "sensor-check"
    d.mkdir(parents=True, exist_ok=True)
    old_lines = lt.read_falco(f["container"])
    (d / "old.jsonl").write_text("".join(ln.rstrip("\n") + "\n" for ln in old_lines))
    old = {"lines": len(old_lines), "sha256": hashlib.sha256((d / "old.jsonl").read_bytes()).hexdigest()}
    new = lt.save_falco(f["container"], d / "new.jsonl")
    out["sensor"] = {"old": old, "new": new, "identical_bytes": (d / "old.jsonl").read_bytes() == (d / "new.jsonl").read_bytes(),
                     "ok": old == new}
    sh("docker", "rm", "-f", f["container"])
# 3. fault 23 again
probe = Path(__file__).resolve().parent.parent / "fault23" / "probe.py"
base = ctx.login_url.split("/realms/")[0]
realm = ctx.login_url.rstrip("/").rsplit("/", 1)[-1]
out["fault23_through_front"] = sh("docker", "exec", "-i", JOBS, "python3", "-", base, realm, input=probe.read_text()).stdout
print(json.dumps(out, indent=1))
