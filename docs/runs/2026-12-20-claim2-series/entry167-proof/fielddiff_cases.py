"""Entry 167 (the helper review, must-fix 1): R3's field-diff at the lightest setting's scale and under a lossy live tap.
Synthetic strict records are built from claim2r_N_1's saved router record (its live-tap TCP rows, 11 million): each
row is written once as the authoritative cap:"binary" copy and once as the cap:"text" copy, then the text side is
altered per case. Cases (2,000,000 flows each): PASS lost egress copies (text "dropped", binary "forwarded") with the
text tap reporting kernel drops, plus binary-only flows; FAIL a text flow missing from binary; FAIL a rule
disagreement; FAIL the impossible direction (text "forwarded", binary "dropped"); FAIL a lost egress copy with NO
drops reported. Then one FULL-SCALE pass case (every flow) measured for peak memory. Writes fielddiff_cases.json.
Usage: .venv/bin/python <this> <scratch dir>"""
import json
import os
import subprocess
import sys

SRC = ("docs/runs/2026-12-20-claim2-series/claim2r_N_1_seed1337_1797865507/"
       "claim2r_N_1_seed1337_1797865507-records/router.jsonl")
FD = "docs/runs/2026-12-19-fixes/capture-repro/fielddiff.py"
HERE = os.path.dirname(os.path.abspath(__file__))
SCR = sys.argv[1]
os.makedirs(SCR, exist_ok=True)


def build(name, n, alter, drops):
    p = os.path.join(SCR, name + ".jsonl")
    text, binary, i = [], 0, 0
    with open(p, "w") as fo:
        fo.write(json.dumps({"event": "router.capture_stats", "tap": "tcp-from-attacker-segment",
                             "captured": n, "dropped_by_kernel": drops}) + "\n")
        texts = []
        for line in open(SRC):
            if '"event": "connection"' not in line or '"proto": "tcp"' not in line:
                continue
            r = json.loads(line)
            r.pop("cap", None)
            i += 1
            t = alter(i, dict(r))
            if t is not None:
                t["cap"] = "text"
                fo.write(json.dumps(t) + "\n")
            texts.append(r)
            if len(texts) >= 200000:
                for b in texts:
                    b["cap"] = "binary"
                    fo.write(json.dumps(b) + "\n")
                texts = []
            if n and i >= n:
                break
        for b in texts:
            b["cap"] = "binary"
            fo.write(json.dumps(b) + "\n")
    return p


def run(p):
    r = subprocess.run(["/usr/bin/time", "-v", sys.executable, FD, p], capture_output=True, text=True)
    peak = next((int(l.split(":")[1]) // 1024 for l in r.stderr.splitlines() if "Maximum resident" in l), None)
    return {"rc": r.returncode, "verdict": r.stdout.strip().splitlines()[-1] if r.stdout.strip() else None,
            "peak_mb": peak, "summary": [l for l in r.stdout.splitlines() if l and not l.startswith("  ")][:9]}


def flip_some_forwarded(i, r):            # the live tap lost the egress copy of every 50th forwarded start
    if r.get("outcome") == "forwarded" and i % 50 == 0:
        r["outcome"] = "dropped"
    return None if i % 97 == 0 else r       # and lost some flows entirely (binary-only: expected)


N = 2_000_000
cases = {
    "pass_lossy_tap_lost_egress_and_flows": (flip_some_forwarded, 1000, 0),
    "fail_text_flow_missing_from_binary": (None, 1000, 1),
    "fail_rule_disagreement": (lambda i, r: ({**r, "rule_says": "deny" if r.get("rule_says") == "allow" else "allow"}
                                             if i == 12345 else r), 1000, 1),
    "fail_impossible_direction": (lambda i, r: ({**r, "outcome": "forwarded"} if r.get("outcome") == "dropped"
                                                and i % 1000 == 0 else r), 1000, 1),
    "fail_lost_egress_with_no_drops_reported": (flip_some_forwarded, 0, 1),
}
out = {}
for name, (alter, drops, want_rc) in cases.items():
    if alter is None:                         # a text flow the binary does not hold: write an extra text row
        p = build(name, N, lambda i, r: r, drops)
        with open(p, "a") as fo:
            fo.write(json.dumps({"event": "connection", "proto": "tcp", "cap": "text", "src": "10.80.81.3",
                                 "sport": 1, "dst": "10.80.169.22", "dport": 9, "outcome": "dropped",
                                 "rule_says": "deny", "enforcing": False, "ts": 1.0}) + "\n")
    else:
        p = build(name, N, alter, drops)
    res = run(p)
    res["ok"] = res["rc"] == want_rc
    out[name] = res
    os.remove(p)
p = build("full_scale_pass", 0, flip_some_forwarded, 1000)
res = run(p)
res["ok"] = res["rc"] == 0 and (res["peak_mb"] or 99999) < 6000
out["full_scale_pass_memory"] = res
os.remove(p)
out["all_ok"] = all(v["ok"] for v in out.values() if isinstance(v, dict))
json.dump(out, open(os.path.join(HERE, "fielddiff_cases.json"), "w"), indent=1)
print(json.dumps({k: (v["ok"], v["verdict"], v["peak_mb"]) for k, v in out.items() if isinstance(v, dict)}, indent=1))
