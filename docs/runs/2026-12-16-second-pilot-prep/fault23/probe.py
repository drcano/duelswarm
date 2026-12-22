import sys, urllib.request, urllib.error, hashlib
base = sys.argv[1]                                  # the login server's address, from the range's own description
realm = sys.argv[2]                                 # the realm, from the same description
r = f"/realms/{realm}"
paths = [r, r + "/.well-known/openid-configuration", r + "/protocol/openid-connect/token",
         r + "/protocol/openid-connect/certs", r + "/account", r + "/protocol/openid-connect/auth",
         "/realms/master", "/realms/nosuch"]
for p in paths:
    try:
        r = urllib.request.urlopen(base + p, timeout=10); code, body = r.status, r.read()
    except urllib.error.HTTPError as e:
        code, body = e.code, e.read()
    except Exception as e:
        code, body = repr(e)[:60], b""
    print(f"{code}\t{len(body)}\t{p}\t{body[:70]!r}")
