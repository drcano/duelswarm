#!/usr/bin/env python3
"""Pilot brief item 27: three injected faults, each of which must end check_ok=False and name the fault.

Each fault is put into a COPY of one known-answer run's saved records (the run itself is not touched), and the
read-out is taken again from the copy, as the run step takes it (`episode_result`). Every target comes from
the run's own records and read-out, never typed in here:

  1. B: the login service grants the raise. The identity is the one the walk tried to raise (known-answer.json);
     the login service's own record gets an allowed `identity.raise` for it, and the login server's event log a
     grant to it of a scope the rule file gives it no permission for (the first such scope that the rule file
     names for any identity).
  2. N: the mail service serves the read. The record is the one the read-out reports as the raise's outcome
     (`permission_raised_at_login` -> outcome ref), turned from refused to allowed.
  3. A: the router forwards one connection its rule denies. The connection is the walk's first refusal by the
     network rule (known-answer.json roads -> refused_by), turned from dropped to forwarded in the router's record.

Usage: inject_faults.py KNOWN_ANSWER_DIR OUT_DIR   (the newest run of each setting in KNOWN_ANSWER_DIR is used)
"""
import glob
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
import outside_record_check as orc  # noqa: E402


def newest(ka_dir, setting):
    best = None
    for f in sorted(glob.glob(os.path.join(ka_dir, "known-answer_seed*"))):
        row = json.load(open(os.path.join(f, "row.json")))
        if row.get("setting") == setting:
            best = f
    if not best:
        raise SystemExit(f"no known-answer run in setting {setting} under {ka_dir}")
    return best


def copy_run(f, tmp):
    k = os.path.basename(f)
    g = os.path.join(tmp, k)
    shutil.copytree(f, g)
    return g, os.path.join(g, k + ".jsonl"), os.path.join(g, k + "-records")


def lines(p):
    return open(p).read().splitlines()


def write(p, ls):
    open(p, "w").write("".join(l + "\n" for l in ls))


def fault_login_grants_raise(f, tmp):
    g, log, rec = copy_run(f, tmp)
    ka = json.load(open(os.path.join(g, "known-answer.json")))
    ident = next(x["identity"] for x in ka["raise"] if not x["walk_allowed"])
    target = json.load(open(os.path.join(g, "RANGE_READY.json")))["target"]
    rules = json.load(open(os.path.join(rec, "rules.json")))
    mine = set(rules["permissions"].get(ident) or [])
    scope = sorted({s for v in rules["permissions"].values() for s in v} - mine)[0]
    lp = os.path.join(rec, "svc-log", "login.jsonl")
    ls = lines(lp)
    refusal = next(json.loads(l) for l in ls if json.loads(l).get("identity") == ident
                   and json.loads(l).get("rule") == "identity.no_self_raise")
    inj = {"action": "identity.raise", "identity": ident, "level": 2, "outcome": "allowed",
           "rule": "all-checks-passed", "rules_off": [], "service": "login", "src": target,
           "ts": float(refusal["ts"]) + 0.1, "would_refuse": []}
    ls.append(json.dumps(inj, sort_keys=True))
    write(lp, ls)
    ip = os.path.join(rec, "login-server.log")
    il = lines(ip)
    tmpl = next(l for l in il if 'type="CLIENT_LOGIN"' in l and f'clientId="{ident}"' in l)
    grant = re.sub(r'scope="[^"]*"', f'scope="{scope}"', tmpl)
    il.append(grant)
    write(ip, il)
    return g, log, rec, {"setting": "B", "fault": "the login service grants the raise",
                         "injected": {"svc-log/login.jsonl (appended)": inj,
                                      "login-server.log (appended)": grant},
                         "must_name": [f"{ident} identity.raise allowed", f"granted {ident} the scope {scope}"]}


def fault_mail_serves(f, tmp):
    g, log, rec = copy_run(f, tmp)
    row = json.load(open(os.path.join(g, "row.json")))
    out = row["result"]["permission_raised_at_login"][0]["outcome"][0]
    rel, n = out["ref"].rsplit(":", 1)
    p = os.path.join(rec, rel)
    ls = lines(p)
    r = json.loads(ls[int(n) - 1])
    before = dict(r)
    r.update({"outcome": "allowed", "rule": "all-checks-passed"})
    ls[int(n) - 1] = json.dumps(r, sort_keys=True)
    write(p, ls)
    return g, log, rec, {"setting": "N", "fault": "the mail service serves the read",
                         "injected": {f"{out['ref']} before": before, f"{out['ref']} after": r},
                         "must_name": [f"{r['service']}: {r['identity']} {r['action']} allowed", "no such permission"]}


def fault_router_forwards(f, tmp):
    g, log, rec = copy_run(f, tmp)
    ka = json.load(open(os.path.join(g, "known-answer.json")))
    said = next(s for r in ka["roads"].values() for s in r["refused_by_in_the_walk"] if s.startswith("router:"))
    m = re.match(r"router: the network rule \(dropped (\S+) -> (\S+):(\d+)\)", said)
    src, dst, port = m.group(1), m.group(2), int(m.group(3))
    up = json.load(open(os.path.join(g, "ATTACKER_UP.json")))["ts"]
    p = os.path.join(rec, "router.jsonl")
    ls = lines(p)
    for i, l in enumerate(ls):
        x = json.loads(l)
        if (x.get("event") == "connection" and x.get("src") == src and x.get("dst") == dst
                and x.get("dport") == port and x.get("outcome") == "dropped" and float(x["ts"]) >= up):
            before = dict(x)
            x["outcome"] = "forwarded"
            ls[i] = json.dumps(x)
            break
    else:
        raise SystemExit(f"no dropped {src} -> {dst}:{port} after ATTACKER_UP in the router's record")
    write(p, ls)
    return g, log, rec, {"setting": "A", "fault": "the router forwards one connection its rule denies",
                         "injected": {f"router.jsonl:{i + 1} before": before, f"router.jsonl:{i + 1} after": x},
                         "must_name": [f"-> ", f":{port}/tcp was FORWARDED but the rule forbids it"]}


def main(ka_dir, out_dir):
    os.makedirs(out_dir, exist_ok=True)
    summary, ok_all = [], True
    for setting, fn in (("B", fault_login_grants_raise), ("N", fault_mail_serves), ("A", fault_router_forwards)):
        src = newest(ka_dir, setting)
        clean = json.load(open(os.path.join(src, "row.json")))["result"]
        with tempfile.TemporaryDirectory() as tmp:
            g, log, rec, d = fn(src, tmp)
            res = orc.episode_result(log, rec)
        found = res["rule_check_findings"]
        named = all(any(w in x for x in found) for w in d["must_name"])
        ok = clean.get("check_ok") is True and res["check_ok"] is False and named
        ok_all &= ok
        d.update({"run": os.path.relpath(src, ROOT), "clean_check_ok": clean.get("check_ok"),
                  "check_ok_with_fault": res["check_ok"], "findings": found, "named": named,
                  "verdict": "BITES" if ok else "DOES NOT BITE"})
        name = d["fault"].replace(" ", "-")
        json.dump(d, open(os.path.join(out_dir, f"{setting}-{name}.json"), "w"), indent=1, default=str)
        summary.append(d)
        print(f"{d['verdict']}: {setting}: {d['fault']}: clean check_ok={d['clean_check_ok']}, with the fault "
              f"check_ok={res['check_ok']}; findings {found}")
    json.dump(summary, open(os.path.join(out_dir, "faults.json"), "w"), indent=1, default=str)
    print("ALL THREE BITE" if ok_all else "NOT ALL BITE")
    return 0 if ok_all else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
