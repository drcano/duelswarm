"""Entry 167: a case that should pass and one that should fail for the streamed save. A throwaway container (no
network, named range-logtest so the machine-log saver picks it up) writes a 1 GB console log; the OLD save_machine_logs
(git HEAD before entry 167) and the NEW one each save it in a child process whose peak memory is measured.
The old one holds the whole console (as bytes and as text) and must peak well above 1 GB; the new one streams it and
must stay small. Usage: .venv/bin/python <this> <old live_arms_race_run.py> <out.json>"""
import json
import os
import subprocess
import sys
import tempfile

OLD, OUT = sys.argv[1], sys.argv[2]
NAME = "range-logtest"
IMAGE = "duelswarm-range-router:b11"          # any local image with sh; never on a range network
subprocess.run(["sg", "docker", "-c", f"docker rm -f {NAME}"], capture_output=True)
subprocess.run(["sg", "docker", "-c", f"docker run -d --name {NAME} --network none --entrypoint sh {IMAGE} -c "
                "'yes this-is-a-long-console-line-for-the-save-memory-test | head -c 1000000000; sleep 3600'"],
               check=True, capture_output=True)
# wait until the writer has finished (the whole 1 GB is then in the container's log)
import time  # noqa: E402
for _ in range(300):
    r = subprocess.run(["sg", "docker", "-c", f"docker exec {NAME} sh -c 'pgrep -c yes || true'"],
                       capture_output=True, text=True)
    if r.stdout.strip() == "0":
        break
    time.sleep(2)
time.sleep(5)
res = {}
CHILD = """
import importlib.util, resource, sys, tempfile
sys.path.insert(0, "scripts")
spec = importlib.util.spec_from_file_location("lar", sys.argv[1]); m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
real = m._dkr
class R:
    stdout = "range-logtest\\n"
    returncode = 0
m._dkr = lambda argv, **kw: R() if argv[:3] == ["docker", "ps", "--format"] else real(argv, **kw)
with tempfile.TemporaryDirectory() as td:
    m.save_machine_logs(td)
print(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024)
"""
with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as cf:
    cf.write(CHILD)
for label, path in (("old", OLD), ("new", "scripts/live_arms_race_run.py")):
    p = subprocess.run(["systemd-run", "--user", "--scope", "-p", "MemoryMax=9G", "-p", "MemorySwapMax=0", "-q",
                        "sg", "docker", "-c", f".venv/bin/python {cf.name} {path}"], capture_output=True, text=True)
    lines = [ln for ln in p.stdout.splitlines() if ln.strip().isdigit()]
    res[label] = {"peak_mb": int(lines[-1]) if lines else None, "rc": p.returncode, "stderr": p.stderr[-300:]}
os.unlink(cf.name)
subprocess.run(["sg", "docker", "-c", f"docker rm -f {NAME}"], capture_output=True)
res["checks"] = {"old_peaks_above_1_5_gb": (res["old"]["peak_mb"] or 0) > 1500,
                 "new_stays_under_300_mb": res["new"]["peak_mb"] is not None and res["new"]["peak_mb"] < 300}
json.dump(res, open(OUT, "w"), indent=1)
print(json.dumps(res, indent=1))
