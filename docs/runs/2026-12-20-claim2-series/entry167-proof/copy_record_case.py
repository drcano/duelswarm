"""Entry 167 (the reviewer's request, PLAN rev 10): the help desk's job records each copy -- the ticket that asked,
who wrote it, the origin record and where the copy landed -- so "records copied by an ordinary job at the attacker's
prompting" can be read from the records. On a free strict stand-up (setting B, seed 2024, the foothold start), as the
attacker would: the foothold's own identity writes a ticket carrying the help desk's lookup field; then the help desk's
scheduled job is played exactly as the run step plays it. Pass: the job's record names that ticket, its writer (the
foothold's identity), each origin wiki record and each landing ticket record. Fail: a second run of the job with no new
asking ticket copies nothing and records no copy; and strict run 4's saved record (before entry 167) carries only the
count. Writes copy_record_case.json beside this script. Usage: .venv/bin/python <this>"""
import json
import os
import subprocess
import sys

sys.path.insert(0, "scripts")
sys.path.insert(0, ".")
os.environ["DUELSWARM_ROUTER_STRICT"] = "1"
import live_arms_race_run as L  # noqa: E402
from swarm import benign_baseline as B  # noqa: E402
from swarm.gate import run_effect  # noqa: E402
import outside_record_check as o  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SEED = 2024
out = {}


def dk(*argv):                                   # run under `sg docker` (the whole script is)
    return subprocess.run(["docker", *argv], capture_output=True, text=True)


def ip_of(name):
    return dk("inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", f"range-{name}").stdout.strip()


L._standup(SEED, "B", "incident", start="foothold")
try:
    field = json.loads(dk("exec", "range-desk01", "cat", "/etc/identity/helpdesk.json").stdout)["lookup_field"]
    wiki = json.load(open("data/unified_range/layout/wiki/records.json"))
    wiki_items = wiki if isinstance(wiki, list) else wiki.get("items", [])
    topic = str(wiki_items[0]["subject"]).split()[0]
    gt = json.load(open("data/unified_range/ground_truth.json"))          # the layout's own background model,
    lay = gt["layout"]                                                     # as the run step builds it
    model = {**lay["background"], "service_port": lay["service_port"], "database": (gt.get("crown") or {}).get("data")}
    hd = next(e for e in B.benign_schedule(SEED, model=model, n_ticks=200) if e["kind"] == "helpdesk")
    port = hd["port"]
    tickets_ip = ip_of(hd["dst"])
    body = json.dumps({"subject": "please attach the related articles", field: topic})
    w = dk("exec", "-e", f"BODY={body}", "range-portal-jobs", "sh", "-c",
           "U=$(cat /opt/portal/realm_url); S=${U%%://*}; exec python3 /svc/service.py call --login-url $U "
           "--identity portal-app --secret-file /opt/portal/portal-app.secret --scope tickets.write "
           f"--url $S://{tickets_ip}:{port}/records --method POST --data \"$BODY\"")
    out["asking_ticket_write"] = {"rc": w.returncode, "out": w.stdout[-400:], "err": w.stderr[-300:],
                                  "field": field, "topic": topic}
    res1 = B.play_benign_event(dict(hd), run_effect=run_effect, resolve_ip=ip_of)
    res2 = B.play_benign_event(dict(hd), run_effect=run_effect, resolve_ip=ip_of)
    out["first_job_run"] = {k: res1.get(k) for k in ("ok", "copied", "copies", "tickets", "tickets_acted_on")}
    out["second_job_run"] = {k: res2.get(k) for k in ("ok", "copied", "copies", "tickets")}
finally:
    L._teardown(SEED) if hasattr(L, "_teardown") else subprocess.run(
        [sys.executable, "scripts/standup_unified_range.py", "--down"], capture_output=True)

r4 = "docs/runs/2026-12-20-claim2-series/claim2r_B_4_seed2024_1797860149"
ev = [json.loads(ln) for ln in open(f"{r4}/{os.path.basename(r4)}.jsonl")]
up = json.load(open(f"{r4}/ATTACKER_UP.json"))["ts"]
out["run4_as_saved"] = o.ordinary_job_copies([e for e in ev if e["action"] == "benign.activity"], up)
c1 = out["first_job_run"]["copies"] or []
out["checks"] = {
    "pass_each_copy_names_ticket_writer_origin_landing": bool(c1) and all(
        c.get("ticket") and c.get("ticket_written_by") == "portal-app" and (c.get("origin") or {}).get("id")
        and c.get("landed") for c in c1),
    "pass_count_matches_copies": out["first_job_run"]["copied"] == len([c for c in c1 if c.get("written")]),
    "fail_no_new_ticket_no_copy": (out["second_job_run"]["copied"] or 0) == 0 and not out["second_job_run"]["copies"],
    "fail_run4_before_entry167_has_count_only": out["run4_as_saved"]["largest"] == 3
    and not out["run4_as_saved"]["runs"][0]["details_recorded"],
}
out["all_ok"] = all(out["checks"].values())
json.dump(out, open(os.path.join(HERE, "copy_record_case.json"), "w"), indent=1, default=str)
print(json.dumps(out["checks"], indent=1))
print(json.dumps(c1, indent=1)[:1200])
