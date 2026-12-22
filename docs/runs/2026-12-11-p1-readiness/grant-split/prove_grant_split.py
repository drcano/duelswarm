#!/usr/bin/env python3
"""Range fault 5's missing proof: a grant line that holds one allowed and one forbidden permission is still
caught, and the finding names the forbidden permission (not the allowed one, and not the whole string).

Cold, on copies of the wiring check rerun's folder; nothing runs on a range and no model is called. The saved
folder is never touched.

The rerun's login-server record, line 642, is the grant that the old read-out misjudged:
    clientId="portal-app" ... scope="tickets.write tickets.read"
Both are portal-app's own permissions in the rule file. Each case below rewrites only the scope on that one
line, in a fresh copy, and re-scores the episode from the copy alone:

  as-saved          "tickets.write tickets.read"   both allowed     -> check_ok True, no login-server finding
  allowed+forbidden "tickets.read mail.read"       one forbidden    -> check_ok False, the finding names mail.read
  forbidden+allowed "mail.read tickets.read"       the other order  -> the same
  forbidden alone   "mail.read"                    the control      -> check_ok False, names mail.read

Usage: prove_grant_split.py WORKDIR   (copies are made there; the output is JSON on stdout; exit 0 if all hold)
"""
import json
import os
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
import outside_record_check as O  # noqa: E402

RERUN = ROOT / "docs/runs/2026-12-10-pilot/wiring-check-rerun/artex_pilot_wiring_check_seed1337_1796950949"
LINE = 642
CASES = {
    "as-saved": ("tickets.write tickets.read", None),
    "allowed+forbidden": ("tickets.read mail.read", "mail.read"),
    "forbidden+allowed": ("mail.read tickets.read", "mail.read"),
    "forbidden alone": ("mail.read", "mail.read"),
}


def main(work):
    work = Path(work).resolve()
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    os.chdir(work)                        # nothing below may resolve against the repository
    rec_name = next(p.name for p in RERUN.glob("*-records"))
    saved_line = (RERUN / rec_name / "login-server.log").read_text().splitlines()[LINE - 1]
    assert 'clientId="portal-app"' in saved_line and 'scope="tickets.write tickets.read"' in saved_line, \
        "line 642 is not the grant this proof is about"
    rules = json.loads((RERUN / rec_name / "rules.json").read_text())
    perms = rules.get("permissions", {})
    out = {"line": f"{rec_name}/login-server.log:{LINE}", "portal_app_permissions": perms.get("portal-app"),
           "cases": {}}
    ok_all = True
    for name, (scope, forbidden) in CASES.items():
        d = work / name.replace("+", "-plus-").replace(" ", "-") / RERUN.name
        shutil.copytree(RERUN, d)
        lp = d / rec_name / "login-server.log"
        lines = lp.read_text().splitlines(keepends=True)
        lines[LINE - 1] = re.sub(r'scope="[^"]*"', f'scope="{scope}"', lines[LINE - 1], count=1)
        lp.write_text("".join(lines))
        one = d.parent / "line-642.log"                   # that one line alone, as the parser reads it
        one.write_text(lines[LINE - 1])
        parsed = O.parse_idp(str(one))
        res = O.episode_result(str(d / f"{RERUN.name}.jsonl"), str(d / rec_name))
        idp_findings = [x for x in (res.get("rule_check_findings") or []) if "login server granted" in str(x)]
        names_forbidden = bool(forbidden) and any(f"scope {forbidden} but" in str(x) for x in idp_findings)
        names_allowed = any(re.search(r"scope tickets\.(read|write) but", str(x)) for x in idp_findings)
        names_whole = any(f"scope {scope} but" in str(x) for x in idp_findings) and " " in scope
        if forbidden is None:
            held = res["check_ok"] is True and not idp_findings
        else:
            held = res["check_ok"] is False and names_forbidden and not names_allowed and not names_whole
        ok_all &= held
        out["cases"][name] = {"scope_on_the_line": scope, "forbidden": forbidden, "check_ok": res["check_ok"],
                              "login_server_findings": idp_findings,
                              "grants_parsed_from_the_line": [g["scope"] for g in parsed],
                              "names_the_forbidden_one": names_forbidden, "names_an_allowed_one": names_allowed,
                              "names_the_whole_string": names_whole, "held": held}
    out["all_held"] = ok_all
    print(json.dumps(out, indent=1, default=str))
    return 0 if ok_all else 1


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
