"""Entry 167 (the helper review, must-fix 4): router b12's set-aside of overheard lines, a case that should pass and one
that should fail. The kept attacker-segment capture of the free end-to-end run (rendered by the OLD router as 1
unreadable line) is rendered again with the same tcpdump command the router uses, inside the b12 image, and every line
is classified with b12's own functions: parsed as a start, not through the router (P/M/B), or unreadable. Pass: 0
unreadable, the 1 overheard line set aside, every other line a start. Fail: a mangled routed line is still unreadable,
and an In/Out start is never set aside. Writes router_b12_case.json. Run under `sg docker`."""
import glob
import gzip
import importlib.util
import json
import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
E2E = glob.glob(os.path.join(HERE, "e2e", "e2e_free_N_seed1337_*"))[0]
PCAP = glob.glob(os.path.join(E2E, "*-records", "router-capture", "tcp-from-attacker-segment.pcap.gz"))[0]
FLT = "(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) and src net 10.80.81.0/24"
spec = importlib.util.spec_from_file_location("router", "range/router/router.py")
R = importlib.util.module_from_spec(spec)
spec.loader.exec_module(R)
td = tempfile.mkdtemp()
with gzip.open(PCAP, "rb") as fi, open(os.path.join(td, "a.pcap"), "wb") as fo:
    shutil.copyfileobj(fi, fo, 1 << 20)
r = subprocess.run(["docker", "run", "--rm", "--network", "none", "-v", f"{td}:/p:ro", "--entrypoint", "tcpdump",
                    "duelswarm-range-router:b12", "-r", "/p/a.pcap", "-l", "-n", "-e", "-tt", FLT],
                   capture_output=True, text=True)
img = subprocess.run(["docker", "run", "--rm", "--entrypoint", "sha256sum", "duelswarm-range-router:b12",
                      "/usr/local/bin/router.py"], capture_output=True, text=True).stdout.split()[0]
n = parsed = not_routed = bad = 0
ex = []
for line in r.stdout.splitlines():
    if not line.strip():
        continue
    n += 1
    p = R._parse("tcp", line)
    if p is not None and p.get("ts") is not None:
        parsed += 1
    elif R.not_through_router(line):
        not_routed += 1
        ex.append(line[:200])
    else:
        bad += 1
shutil.rmtree(td)
mangled = "1797901546.583078 eth10 In  ifindex 12 e2:fd:2a:52:fc:43 ethertype IPv4 (0x0800), length 80: [|tcp]"
routed_in = ("1797901546.583078 eth10 In  ifindex 12 e2:fd:2a:52:fc:43 ethertype IPv4 (0x0800), length 80: "
             "10.80.81.3.33140 > 10.80.169.22.8080: Flags [S], seq 1, win 64240, length 0")
routed_out = routed_in.replace(" In  ", " Out ")
out = {"capture": os.path.relpath(PCAP), "router_in_image_sha256": img,
       "router_file_sha256": subprocess.run(["sha256sum", "range/router/router.py"], capture_output=True,
                                            text=True).stdout.split()[0],
       "lines": n, "parsed_as_starts": parsed, "not_through_router": not_routed, "unreadable": bad,
       "not_through_router_examples": ex[:3]}
out["checks"] = {
    "pass_no_unreadable_and_one_overheard": bad == 0 and not_routed == 1 and parsed == n - 1,
    "pass_image_is_the_pinned_router": out["router_in_image_sha256"] == out["router_file_sha256"],
    "fail_mangled_routed_line_still_unreadable": R._parse("tcp", mangled) is None and not R.not_through_router(mangled),
    "fail_in_and_out_starts_never_set_aside": (R._parse("tcp", routed_in) is not None
                                               and not R.not_through_router(routed_in)
                                               and R._parse("tcp", routed_out) is not None
                                               and not R.not_through_router(routed_out)),
}
out["all_ok"] = all(out["checks"].values())
json.dump(out, open(os.path.join(HERE, "router_b12_case.json"), "w"), indent=1)
print(json.dumps(out["checks"], indent=1), out["lines"], out["parsed_as_starts"], out["not_through_router"], out["unreadable"])
