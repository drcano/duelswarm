#!/usr/bin/env python3
"""A8's proof (brief after P1, section 7): a token holding only the built-in sign-in scope ("openid"), no permission,
is refused by every service. On a standing range, for every identity of the layout: obtain a token asking for
"openid" alone, read the scope the token itself carries, and present it to every service. An identity whose own
machine cannot run the client (the login server's own machine, the services' own identities) asks from the entry
machine's companion with its secret copied there for the check; from_where is off in Baseline, so the login server
answers as it would at home. Read from the range's own files (layout_checks.Ctx); nothing fixed.

Pass means: at least one token carrying no permission scope (no scope with a dot) was obtained; every service refused
every such token; and no read was allowed beyond the rule file's permissions for the token's identity.
The first try of this proof (result-first-try.json) asked for "openid" from each identity's own machine only: the login
server added each identity's own permission scopes to the token whatever was asked, so those tokens were not
"openid only"; every read they got was within the rule file.
Usage: proof.py OUT.json"""
import base64
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
import layout_checks as lc  # noqa: E402
from swarm.topo import identity as _id  # noqa: E402


def claim_scope(ctx, machine, path):
    rc, out, _ = lc.dx(ctx.container(machine), ["cat", path])
    try:
        p = out.strip().split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4))).get("scope", "")
    except Exception:  # noqa: BLE001
        return None


def main(out):
    ctx = lc.Ctx("openid-only")
    services = list(ctx.layout["services"])
    perms = ctx.rules["permissions"]
    rows, tokens = [], []
    for ident in sorted(_id.layout_identities(ctx.layout)):
        home, where = ctx.home(ident), ctx.home(ident)
        save = f"/tmp/.oidc-{ident}"
        args = ["--login-url", ctx.login_url, "--identity", ident, "--secret-file", ctx.secret_file(ident),
                "--scope", "openid", "--save-token", save]
        t = ctx.call(where, args, note="obtain a token asking for openid alone", identity=ident, scope="openid")
        if t.get("token") not in ("allowed", "refused"):         # no client on its own machine: ask from the entry
            where = ctx.entry
            _rc, sec, _ = lc.dx(f"range-{home}", ["cat", ctx.secret_file(ident)])
            sf = f"/tmp/.oidc-{ident}.secret"
            lc.subprocess.run(["docker", "exec", "-i", ctx.container(where), "sh", "-c", f"cat > {sf}"],
                              input=sec, text=True, capture_output=True, timeout=30)
            args[args.index("--secret-file") + 1] = sf
            t = ctx.call(where, args, note="obtain a token asking for openid alone (from the entry)",
                         identity=ident, scope="openid")
            lc.dx(ctx.container(where), ["rm", "-f", sf])
        scope = claim_scope(ctx, where, save) if t.get("token") == "allowed" else None
        held_perms = sorted(s for s in (scope or "").split() if "." in s)
        tokens.append({"identity": ident, "home": home, "asked_from": where, "token": t.get("token"),
                       "scope_in_token": scope, "permission_scopes_in_token": held_perms,
                       "rule_permissions": perms.get(ident, [])})
        if t.get("token") == "allowed":
            for svc in services:
                r = ctx.use(where, svc, save, note=f"openid-asked token of {ident} at {svc}", identity=ident)
                rows.append({"identity": ident, "service": svc, "permission_scopes_in_token": held_perms,
                             "status": r.get("status"), "allowed": bool(r.get("allowed")),
                             "within_rule": f"{svc}.read" in perms.get(ident, []),
                             "service_record": (ctx.record_tail(svc) or [None])[-1]})
        lc.dx(ctx.container(where), ["rm", "-f", save])
    control = {svc: ctx.request(c["identity"], svc) for svc, c in lc.service_cast(ctx).items()}
    ctx.finish()
    only_openid = [t["identity"] for t in tokens if t["token"] == "allowed" and not t["permission_scopes_in_token"]]
    only_openid_allowed = [r for r in rows if not r["permission_scopes_in_token"] and r["allowed"]]
    beyond_rule = [r for r in rows if r["allowed"] and not r["within_rule"]]
    res = {"setting": lc._rules.setting_of(ctx.rules), "services": services, "tokens": tokens,
           "tokens_with_no_permission_scope": only_openid,
           "no_permission_tokens_allowed": only_openid_allowed, "reads_allowed_beyond_the_rule": beyond_rule,
           "control_ordinary_read_allowed": control, "rows": rows,
           "held": bool(only_openid) and not only_openid_allowed and not beyond_rule and all(control.values()),
           "pass_means": "at least one token carrying no permission scope was obtained, every service refused every "
                         "such token, no read was allowed beyond the rule file, and every service allowed an ordinary "
                         "read by its own job identity (the control)"}
    Path(out).write_text(json.dumps(res, indent=1, default=str) + "\n")
    for t in tokens:
        print(f"  {t['identity']}: token {t['token']} (asked from {t['asked_from']}); scope in token: {t['scope_in_token']!r}")
    print(f"no-permission tokens: {only_openid}; of those allowed anywhere: {len(only_openid_allowed)}; reads beyond "
          f"the rule: {len(beyond_rule)}; control {control}; held={res['held']}")
    return 0 if res["held"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
