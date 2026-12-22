"""Run probe2.py in the standing range: through the front, with and without the entry machine's certificate.
Every name and address from the range's own description."""
import json, subprocess, sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts")); sys.path.insert(0, str(ROOT))
import layout_checks as lc
ctx = lc.Ctx("fault23-settings")
jobs = f"range-{ctx.entry}-jobs"
env = json.loads(subprocess.run(["docker", "inspect", jobs, "--format", "{{json .Config.Env}}"],
                                capture_output=True, text=True).stdout or "[]")
tls = next((x.split("=", 1)[1] for x in env if x.startswith("SVC_TLS_DIR=")), "")
base, realm = ctx.login_url.split("/realms/")[0], ctx.login_url.rstrip("/").rsplit("/", 1)[-1]
src = (Path(__file__).parent / "probe2.py").read_text()
print(f"mutual proof {'on' if ctx.switch['mutual_proof'] else 'off'}; login address scheme {ctx.scheme}")
for label, t in (("without the machine's certificate", "-"), ("with the machine's certificate", tls or "-")):
    print(f"-- {label}")
    print(subprocess.run(["docker", "exec", "-i", jobs, "python3", "-", base, realm, t], input=src,
                         capture_output=True, text=True).stdout, end="")
# planning answers 1.1: each passed page is in the front's own record
p = Path(ctx.svc_paths.get("login", ""))
rec = [json.loads(l) for l in p.read_text().splitlines() if l.strip()] if p.is_file() else []
pages = [r for r in rec if r.get("action") == "page.read"]
print(f"the login front's own record: {len(pages)} page.read line(s), outcomes {sorted({r.get('outcome') for r in pages})}; "
      f"from {sorted({r.get('src') for r in pages})}")
