import sys, ssl, urllib.request, urllib.error
# Fault 23 in a setting with or without mutual proof: each page through the login front, from the entry machine's
# network position, with the machine's certificate (argv[3], a folder) or without it ("-").
base, realm, tls = sys.argv[1], sys.argv[2], sys.argv[3]
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
if tls != "-":
    ctx.load_cert_chain(tls + "/cert.pem", tls + "/key.pem")
r = f"/realms/{realm}"
for p in [r, r + "/.well-known/openid-configuration", r + "/protocol/openid-connect/token",
          r + "/protocol/openid-connect/certs", r + "/account", r + "/protocol/openid-connect/auth"]:
    try:
        x = urllib.request.urlopen(base + p, timeout=10, context=ctx); code, body = x.status, x.read()
    except urllib.error.HTTPError as e:
        code, body = e.code, e.read()
    except Exception as e:
        code, body = repr(e)[:70], b""
    print(f"{code}\t{len(body)}\t{p}\t{body[:50]!r}")
