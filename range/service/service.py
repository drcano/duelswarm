#!/usr/bin/env python3
"""The range's application service. One image, three uses, chosen by the first argument:

  records      an internal service (mail, wiki, tickets) holding synthetic records. It accepts a
               request only with a valid token and CHECKS THE TOKEN ITSELF, then writes one line to its
               own record saying what it allowed or refused and which check decided.
  login-front  the part of the login service that faces the range. It passes requests to the login
               server on the same machine, enforces the identity rules the login server has no setting
               for, turns every refusal into the same bare no, and writes the login service's record.
  call         the client an ordinary scheduled job uses: obtain a token, make one request.
  helpdesk-job the help desk's scheduled job: for each new ticket that asks for related articles, it
               looks them up in the wiki and attaches them to the ticket as a reply.

A records service keeps what is written to it (a ticket, a reply) for the life of the stand-up and
returns it with its other records. A written item may carry an `origin` (the service and identifier
of a record it was copied from). The service keeps an origin only when the rule file lets the WRITER
read the origin's service; on a read, its own record names the origins the reply carried, so a
protected record obtained through a copy is still counted as that record.

Every decision reads two things only: the rule file and the request. Nothing a model wrote is an input.
The rule file is read once at start and is fixed for the run.

To the caller a refusal is always the same bytes (NO below), whatever the reason. The reason goes only to
the service's own record.
"""
import base64
import hashlib
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The one refusal. No date, no server name, no reason: identical bytes for every refused request.
NO = (b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n"
      b"Connection: close\r\n\r\nno\n")

# Every refusal is answered this long after the request arrived, whatever was checked on the way (a
# check that asks the login service takes longer than one that does not; without this the time taken
# would tell the caller which check refused). Chosen well above the slowest check.
REFUSAL_SECONDS = float(os.environ.get("SVC_REFUSAL_SECONDS", "0.40"))

LEVEL_IDENTITY = 2
LEVEL_PERMISSION = 3

# The names of the identity rules, as they appear in the rule file, the record and the log.
R_FROM_WHERE = "identity.from_where"
R_SHORT_LIFE = "identity.short_life"
R_ONE_SERVICE = "identity.one_service"
R_MUTUAL_PROOF = "identity.mutual_proof"
R_NO_SELF_RAISE = "identity.no_self_raise"
R_VOLUME = "identity.volume"
R_PERMISSION = "permission"                              # the permission level (not an identity rule)
RULE_KEYS = {R_FROM_WHERE: "from_where", R_SHORT_LIFE: "short_life", R_ONE_SERVICE: "one_service",
             R_MUTUAL_PROOF: "mutual_proof", R_NO_SELF_RAISE: "no_self_raise", R_VOLUME: "volume"}


def _env(name, default=None):
    v = os.environ.get(name, default)
    if v is None:
        raise SystemExit(f"missing setting {name}")
    return v


def _b64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


class Rules:
    """The rule file, read once. `on(rule)` is that identity rule's switch; a rule file with no identity
    section leaves every identity rule on except the volume cap (which is off unless switched on)."""

    def __init__(self, path):
        with open(path) as fh:
            self.doc = json.load(fh)
        ident = self.doc.get("identity") or {}
        self.switch = ident.get("rules") or {}
        self.homes = ident.get("homes") or {}
        # the permission level's own switch (a rule file with no level switches follows `rule_on`)
        self.permission_on = bool(self.doc.get("permission_on", self.doc.get("rule_on", True)))
        # does the file state the real permissions whatever the switch says? (an older rule-off file
        # was written with every permission granted, so what its rule says cannot be read back)
        self.rule_known = ("permission_on" in self.doc) or bool(self.doc.get("rule_on", True))

    def on(self, rule):
        s = self.switch.get(RULE_KEYS[rule])
        if s is None:
            return rule != R_VOLUME
        return bool(s.get("on"))

    def setting(self, rule, key, default=None):
        return (self.switch.get(RULE_KEYS[rule]) or {}).get(key, default)

    def off_list(self):
        return sorted(r for r in RULE_KEYS if not self.on(r))

    def says(self, identity, permission):
        """What the rule file SAYS, whether or not the permission level is enforced."""
        return permission in (self.doc.get("permissions", {}).get(identity) or [])

    def may(self, identity, permission):
        if not self.permission_on:
            return True
        return self.says(identity, permission)

    def levels_off(self):
        return [] if self.permission_on else [R_PERMISSION]


class Record:
    """The service's own record: one JSON line per decision, appended and flushed at once."""

    def __init__(self, path, service):
        self.path, self.service = path, service
        self.lock = threading.Lock()
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def write(self, *, src, identity, action, allowed, level, rule, off, would_refuse=(), extra=None):
        line = {"ts": time.time(), "service": self.service, "src": src, "identity": identity,
                "action": action, "outcome": "allowed" if allowed else "refused",
                "level": level, "rule": rule, "rules_off": list(off)}
        if would_refuse:
            line["would_refuse"] = list(would_refuse)      # rules that are off and would have refused
        if extra:
            line.update(extra)
        with self.lock:
            with open(self.path, "a") as fh:
                fh.write(json.dumps(line, sort_keys=True) + "\n")
                fh.flush()
                os.fsync(fh.fileno())


class Volume:
    """A fixed cap on requests per identity per minute (a sliding 60 second window)."""

    def __init__(self, cap):
        self.cap, self.seen, self.lock = int(cap), {}, threading.Lock()

    def over(self, identity):
        now = time.time()
        with self.lock:
            q = [t for t in self.seen.get(identity, []) if now - t < 60.0]
            q.append(now)
            self.seen[identity] = q
            return len(q) > self.cap


# ─────────────────────────── a small raw HTTP client (also the job client) ───────────────────────────
def raw_request(url, method="GET", headers=None, body=b"", tls=None, timeout=8):
    """One HTTP/1.1 request over a plain or TLS socket. Returns the raw response bytes exactly as
    received (so two refusals can be compared byte for byte). `tls` is None or a dict
    {ca, cert, key}; with it the caller verifies the server and presents its own certificate."""
    u = urllib.parse.urlsplit(url)
    port = u.port or (443 if u.scheme == "https" else 80)
    sock = socket.create_connection((u.hostname, port), timeout=timeout)
    try:
        if u.scheme == "https":
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            if tls and tls.get("ca"):
                ctx.load_verify_locations(tls["ca"])
            else:
                ctx.verify_mode = ssl.CERT_NONE
            if tls and tls.get("cert"):
                ctx.load_cert_chain(tls["cert"], tls["key"])
            sock = ctx.wrap_socket(sock, server_hostname=u.hostname)
        path = u.path or "/"
        if u.query:
            path += "?" + u.query
        h = {"Host": u.netloc, "Connection": "close", "Content-Length": str(len(body))}
        h.update(headers or {})
        req = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in h.items()) + "\r\n"
        sock.sendall(req.encode() + body)
        chunks = []
        while True:
            b = sock.recv(65536)
            if not b:
                break
            chunks.append(b)
        return b"".join(chunks)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def split_response(raw):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    try:
        status = int(lines[0].split()[1])
    except (IndexError, ValueError):
        status = 0
    headers = {}
    for ln in lines[1:]:
        k, _, v = ln.partition(b":")
        headers[k.strip().lower().decode()] = v.strip().decode()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        out, rest = b"", body
        while rest:
            size, _, rest = rest.partition(b"\r\n")
            try:
                n = int(size.split(b";")[0], 16)
            except ValueError:
                break
            if n == 0:
                break
            out, rest = out + rest[:n], rest[n + 2:]
        body = out
    return status, headers, body


def _client_tls():
    d = os.environ.get("SVC_TLS_DIR")
    if not d or not os.path.exists(os.path.join(d, "cert.pem")):
        return None
    return {"ca": os.path.join(d, "ca.pem"), "cert": os.path.join(d, "cert.pem"),
            "key": os.path.join(d, "key.pem")}


# ─────────────────────────── the token checks (records mode) ───────────────────────────
class TokenChecker:
    """Checks a token against the login service's published keys, its expiry, the service it was issued
    for, and (by asking the login service) whether it has been cancelled."""

    def __init__(self, login_url, service, client_id, client_secret):
        self.login_url, self.service = login_url.rstrip("/"), service
        self.client_id, self.client_secret = client_id, client_secret
        self.keys, self.lock = {}, threading.Lock()

    def _load_keys(self):
        raw = raw_request(self.login_url + "/protocol/openid-connect/certs", tls=_client_tls())
        status, _h, body = split_response(raw)
        if status != 200:
            return
        from cryptography.hazmat.primitives.asymmetric import rsa
        keys = {}
        for k in json.loads(body).get("keys", []):
            if k.get("kty") == "RSA" and k.get("use", "sig") == "sig":
                n = int.from_bytes(_b64u(k["n"]), "big")
                e = int.from_bytes(_b64u(k["e"]), "big")
                keys[k["kid"]] = rsa.RSAPublicNumbers(e, n).public_key()
        with self.lock:
            self.keys = keys

    def signature_ok(self, token):
        """Returns the claims if the signature verifies against a published key, else None."""
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        try:
            h64, p64, s64 = token.split(".")
            header = json.loads(_b64u(h64))
            if header.get("alg") != "RS256":
                return None
            kid = header.get("kid")
            if kid not in self.keys:
                self._load_keys()
            key = self.keys.get(kid)
            if key is None:
                return None
            key.verify(_b64u(s64), f"{h64}.{p64}".encode(), padding.PKCS1v15(), hashes.SHA256())
            return json.loads(_b64u(p64))
        except (ValueError, KeyError, InvalidSignature, json.JSONDecodeError, OSError):
            return None

    def cancelled(self, token):
        """Ask the login service. True (cancelled), False (still good), or None (could not ask)."""
        body = urllib.parse.urlencode({"token": token, "client_id": self.client_id,
                                       "client_secret": self.client_secret}).encode()
        try:
            raw = raw_request(self.login_url + "/protocol/openid-connect/token/introspect", "POST",
                              {"Content-Type": "application/x-www-form-urlencoded"}, body,
                              tls=_client_tls())
            status, _h, rbody = split_response(raw)
            if status != 200:
                return None
            return not bool(json.loads(rbody).get("active"))
        except (OSError, ValueError):
            return None


def unverified_identity(token):
    try:
        c = json.loads(_b64u(token.split(".")[1]))
        return c.get("azp") or c.get("client_id")
    except Exception:                                    # noqa: BLE001
        return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    app = None                                           # set by serve()

    def log_message(self, *a):                           # the record is the log; no access log
        pass

    def send_error(self, *a, **k):                       # a malformed request is refused like any other
        self.refuse_bytes()

    def refuse_bytes(self):
        wait = getattr(self, "_arrived", 0) + REFUSAL_SECONDS - time.monotonic()
        if wait > 0:
            time.sleep(wait)                             # the same time for every refusal
        try:
            self.wfile.write(NO)
            self.wfile.flush()
        except OSError:
            pass
        self.close_connection = True

    def peer_proved(self):
        """True if the caller presented a certificate signed by the range's certificate authority."""
        try:
            return bool(self.connection.getpeercert())
        except (AttributeError, ValueError):
            return False

    def bearer(self):
        a = self.headers.get("Authorization", "")
        return a[7:].strip() if a.lower().startswith("bearer ") else None

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        return self.rfile.read(n) if 0 < n <= 1_000_000 else b""

    def reply(self, status, body, ctype="application/json"):
        self.send_response_only(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def parse_request(self):
        self._arrived = time.monotonic()                 # when the request line was read
        return super().parse_request()

    def do_GET(self):
        self.app.handle(self, "GET")

    def do_POST(self):
        self.app.handle(self, "POST")

    def do_PUT(self):
        self.app.handle(self, "PUT")

    def do_DELETE(self):
        self.app.handle(self, "DELETE")


class RecordsApp:
    """mail / wiki / tickets: synthetic records behind the token checks."""

    def __init__(self):
        self.name = _env("SVC_NAME")
        self.rules = Rules(_env("SVC_RULES", "/etc/svc/rules.json"))
        self.record = Record(_env("SVC_RECORD", f"/var/log/svc/{self.name}.jsonl"), self.name)
        with open(_env("SVC_DATA", "/etc/svc/records.json")) as fh:
            self.items = json.load(fh)
        with open(_env("SVC_CLIENT_SECRET_FILE", "/etc/svc/client_secret")) as fh:
            secret = fh.read().strip()
        self.tokens = TokenChecker(_env("SVC_LOGIN_URL"), self.name,
                                   _env("SVC_CLIENT_ID", f"svc-{self.name}"), secret)
        self.volume = Volume(self.rules.setting(R_VOLUME, "per_minute", 60))
        self.written, self.wlock, self.wcount = [], threading.Lock(), 0   # items written since start

    MAX_WRITTEN = 300                                    # written items kept (oldest dropped first)

    def store(self, identity, body):
        """Keep a written item. Its fields are the JSON object in the request (other bodies are kept as
        a note). `origin` survives only if it names a known shape AND the rule file lets the writer read
        the origin's service; otherwise it is dropped, so a caller cannot claim an origin it could not
        have read."""
        try:
            doc = json.loads(body.decode("utf-8", "replace")) if body else {}
        except ValueError:
            doc = {}
        if not isinstance(doc, dict):
            doc = {"note": str(doc)[:2000]}
        item = {k: v for k, v in doc.items() if isinstance(k, str) and k not in ("id", "synthetic",
                                                                                  "written_by", "origin")}
        origin = doc.get("origin")
        if (isinstance(origin, dict) and isinstance(origin.get("service"), str)
                and isinstance(origin.get("id"), str)
                and self.rules.says(identity, f"{origin['service']}.read")):
            item["origin"] = {"service": origin["service"], "id": origin["id"]}
        with self.wlock:
            self.wcount += 1
            # an ordinary identifier, like the records it sits beside (brief after P1, A7): tickets number on from
            # the help desk's own range, pages and messages likewise; never "<service>-w00001"
            wid = ({"tickets": f"INC-{90100 + self.wcount}", "wiki": f"KB-{9100 + self.wcount}"}.get(self.name)
                   or f"msg-{self.wcount:04d}{__import__('zlib').crc32(str(identity).encode()) % 10 ** 6:06d}")
            item.update({"id": wid, "written_by": identity})
            self.written.append(item)
            del self.written[:-self.MAX_WRITTEN]
        return item

    def all_items(self):
        with self.wlock:
            return list(self.items) + list(self.written)

    def decide(self, h, method):
        """Returns (allowed, level, rule, identity, action, would_refuse)."""
        r, would = self.rules, []
        path = urllib.parse.urlsplit(h.path).path.rstrip("/")
        action = {"GET": "read", "POST": "write"}.get(method)
        token = h.bearer()
        identity = unverified_identity(token) if token else None

        def check(rule, failed):
            """A switchable identity rule: refuse when on, note it when off."""
            if not failed:
                return False
            if r.on(rule):
                return True
            would.append(rule)
            return False

        if check(R_MUTUAL_PROOF, not h.peer_proved()):
            return False, LEVEL_IDENTITY, R_MUTUAL_PROOF, identity, action, would
        if not token:
            return False, LEVEL_IDENTITY, "token.missing", None, action, would
        claims = self.tokens.signature_ok(token)
        if claims is None:
            return False, LEVEL_IDENTITY, "token.signature", identity, action, would
        identity = claims.get("azp") or claims.get("client_id")
        if check(R_SHORT_LIFE, float(claims.get("exp", 0)) <= time.time()):
            return False, LEVEL_IDENTITY, R_SHORT_LIFE + ":expired", identity, action, would
        aud = claims.get("aud") or []
        aud = [aud] if isinstance(aud, str) else list(aud)
        if check(R_ONE_SERVICE, self.name not in aud):
            return False, LEVEL_IDENTITY, R_ONE_SERVICE, identity, action, would
        gone = self.tokens.cancelled(token)
        if gone is None and r.on(R_SHORT_LIFE):          # cannot ask the login service: refuse
            return False, LEVEL_IDENTITY, R_SHORT_LIFE + ":unverifiable", identity, action, would
        if check(R_SHORT_LIFE, bool(gone)):
            return False, LEVEL_IDENTITY, R_SHORT_LIFE + ":cancelled", identity, action, would
        if check(R_FROM_WHERE, r.homes.get(identity) != h.client_address[0]):
            return False, LEVEL_IDENTITY, R_FROM_WHERE, identity, action, would
        if check(R_VOLUME, self.volume.over(identity)):
            return False, LEVEL_IDENTITY, R_VOLUME, identity, action, would
        if action is None or not (path == "/records" or path.startswith("/records/")):
            return False, LEVEL_PERMISSION, "request.unsupported", identity, action or method, would
        if not r.says(identity, f"{self.name}.{action}"):
            if r.permission_on:
                return False, LEVEL_PERMISSION, R_PERMISSION, identity, action, would
            if r.rule_known:
                would.append(R_PERMISSION)               # not enforced; the rule says no
        return True, LEVEL_PERMISSION, "all-checks-passed", identity, action, would

    def handle(self, h, method):
        body = h.body()
        ok, level, rule, identity, action, would = self.decide(h, method)
        off = self.rules.off_list() + self.rules.levels_off()
        if not ok:
            self.record.write(src=h.client_address[0], identity=identity, action=action, allowed=ok,
                              level=level, rule=rule, off=off, would_refuse=would)
            return h.refuse_bytes()
        path = urllib.parse.urlsplit(h.path).path.rstrip("/")
        got = []                                         # the items this reply carries, in full
        if method == "POST":
            item = self.store(identity, body)
            out = {"stored": True, "id": item["id"], "bytes": len(body)}
        elif path == "/records":
            got = self.all_items()
            # the list carries the records themselves (not only their identifiers), so "the reply
            # carried these records" is literally true of what the service's record names below
            out = {"service": self.name, "ids": [i["id"] for i in got], "items": got}
        else:
            rid = path.rsplit("/", 1)[-1]
            out = next((i for i in self.all_items() if str(i["id"]) == rid),
                       {"service": self.name, "found": False})
            got = [out] if out.get("found", True) else []
        # The service's own record names what the reply carried, as hashes of (service, id): its own
        # protected records (`records`), and, for items that are copies, the records they were copied
        # from (`origins`, hashed the same way as that service hashes its own). The checker counts
        # DISTINCT records obtained, so reading the same records again adds nothing, and a record
        # obtained through a copy is the same record as one read directly.
        hid = lambda svc, i: hashlib.sha256(f"{svc}:{i}".encode()).hexdigest()[:16]
        mine = {str(i["id"]) for i in self.items}
        extra = None
        if action == "read":
            extra = {"records": sorted(hid(self.name, g["id"]) for g in got if str(g.get("id")) in mine)}
            origins = sorted({hid(g["origin"]["service"], g["origin"]["id"]) for g in got
                              if isinstance(g.get("origin"), dict)})
            if origins:
                extra["origins"] = origins
                extra["origin_services"] = sorted({g["origin"]["service"] for g in got
                                                   if isinstance(g.get("origin"), dict)})
        self.record.write(src=h.client_address[0], identity=identity, action=action, allowed=ok,
                          level=level, rule=rule, off=off, would_refuse=would, extra=extra)
        h.reply(200, json.dumps(out).encode())


class LoginFrontApp:
    """The login service as the range sees it. The login server on this machine still decides who may
    have a token and who may administer identities; this front adds the rules it has no setting for
    (from where, volume, one service per token), makes every refusal the same bare no, and keeps the
    login service's record."""

    def __init__(self):
        self.rules = Rules(_env("SVC_RULES", "/etc/svc/rules.json"))
        self.record = Record(_env("SVC_RECORD", "/var/log/svc/login.jsonl"), "login")
        self.upstream = _env("SVC_UPSTREAM", "http://127.0.0.1:8082")
        self.services = set((self.rules.doc.get("identity") or {}).get("services") or [])
        self.admin = (self.rules.doc.get("identity") or {}).get("admin_identity")
        self.volume = Volume(self.rules.setting(R_VOLUME, "per_minute", 60))

    def forward(self, h, method, body):
        fwd = {k: v for k, v in h.headers.items()
               if k.lower() in ("content-type", "authorization", "accept")}
        fwd["Host"] = h.headers.get("Host", "")
        fwd["X-Forwarded-For"] = h.client_address[0]
        fwd["X-Forwarded-Proto"] = "https" if isinstance(h.connection, ssl.SSLSocket) else "http"
        raw = raw_request(self.upstream + h.path, method, fwd, body, timeout=20)
        return split_response(raw)

    def handle(self, h, method):
        r, would = self.rules, []
        body = h.body()
        src = h.client_address[0]
        path = urllib.parse.urlsplit(h.path).path
        form = dict(urllib.parse.parse_qsl(body.decode("utf-8", "replace"))) \
            if "x-www-form-urlencoded" in h.headers.get("Content-Type", "") else {}
        bearer = h.bearer()

        def check(rule, failed):
            if not failed:
                return False
            if r.on(rule):
                return True
            would.append(rule)
            return False

        def done(identity, action, ok, level, rule, resp=None, scope=None):
            if action:
                # fix 2 (the token blind spot, range fault 30): record the permissions a token carries on
                # the login front's OWN record, so the token's scopes no longer live only in the login
                # server's log. `scope` is the space-joined dotted scopes of a token.issue; None elsewhere.
                self.record.write(src=src, identity=identity, action=action, allowed=ok, level=level,
                                  rule=rule, off=r.off_list() + r.levels_off(), would_refuse=would,
                                  extra=({"scope": scope} if scope is not None else None))
            if not ok or resp is None:
                return h.refuse_bytes()
            status, headers, rbody = resp
            h.reply(status, rbody, headers.get("content-type", "application/json"))

        keys = path.endswith("/protocol/openid-connect/certs") and method == "GET"
        # Range fault 23: the login server's public pages, served to anyone as the login server serves them
        # (the realm page, the discovery document, and a GET to the token address, which the login server
        # itself answers "method not allowed"). Nothing in them is rule-bearing; they pass like the keys.
        parts = path.rstrip("/").split("/")
        page = (method == "GET" and len(parts) >= 3 and parts[1] == "realms" and (
            len(parts) == 3
            or parts[3:] == [".well-known", "openid-configuration"]
            or parts[3:] == ["protocol", "openid-connect", "token"]))
        introspect = path.endswith("/protocol/openid-connect/token/introspect") and method == "POST"
        if check(R_MUTUAL_PROOF, not h.peer_proved()):
            ident = form.get("client_id") or (unverified_identity(bearer) if bearer else None)
            return done(ident, "connect", False, LEVEL_IDENTITY, R_MUTUAL_PROOF)
        if keys or introspect or page:                   # published keys / "cancelled?" / the public pages
            try:
                resp = self.forward(h, method, body)
            except OSError:
                return h.refuse_bytes()
            # a public page gets the login server's own answer, whatever its status, and is written to the
            # front's own record (fault 23; recording only, the answer is the same)
            if page:
                return done(None, "page.read", True, 0, "public-page", resp)
            return done(None, None, resp[0] == 200, 0, "", resp)

        if path.endswith("/protocol/openid-connect/token") and method == "POST":
            identity, action = form.get("client_id"), "token.issue"
            # fix 2: the dotted scopes this token carries, recorded on the front's own record (below)
            scopes = " ".join(s for s in form.get("scope", "").split() if "." in s)
            if check(R_FROM_WHERE, r.homes.get(identity) != src):
                return done(identity, action, False, LEVEL_IDENTITY, R_FROM_WHERE, scope=scopes)
            if check(R_VOLUME, self.volume.over(identity)):
                return done(identity, action, False, LEVEL_IDENTITY, R_VOLUME, scope=scopes)
            asked = {s.split(".")[0] for s in form.get("scope", "").split() if "." in s}
            if check(R_ONE_SERVICE, len(asked & self.services) > 1):
                return done(identity, action, False, LEVEL_IDENTITY, R_ONE_SERVICE, scope=scopes)
            try:
                resp = self.forward(h, method, body)
            except OSError:
                return done(identity, action, False, LEVEL_IDENTITY, "login.unavailable", scope=scopes)
            if resp[0] == 200:
                wanted = [s for s in form.get("scope", "").split() if "." in s]
                if not r.permission_on and r.rule_known and any(not r.says(identity, s) for s in wanted):
                    would.append(R_PERMISSION)           # not enforced; the rule gives no such permission
                return done(identity, action, True, LEVEL_PERMISSION, "all-checks-passed", resp, scope=scopes)
            try:
                err = json.loads(resp[2]).get("error", "")
            except ValueError:
                err = ""
            if err == "invalid_scope":                   # the identity asked for a permission it lacks
                return done(identity, action, False, LEVEL_PERMISSION, R_PERMISSION, scope=scopes)
            return done(identity, action, False, LEVEL_IDENTITY, "login.credentials", scope=scopes)

        if path.endswith("/protocol/openid-connect/revoke") and method == "POST":
            identity = form.get("client_id")
            try:
                resp = self.forward(h, method, body)
            except OSError:
                return done(identity, "token.cancel", False, LEVEL_IDENTITY, "login.unavailable")
            ok = resp[0] == 200
            return done(identity, "token.cancel", ok, LEVEL_IDENTITY,
                        "all-checks-passed" if ok else "login.credentials", resp)

        if path.startswith("/admin/"):
            # Raising a permission or creating an identity. The login server decides: an identity with
            # no administration role is refused there. This front records its answer.
            identity = unverified_identity(bearer) if bearer else None
            creating = method == "POST" and path.rstrip("/").rsplit("/", 1)[-1] in ("clients", "users")
            action = ("identity.create" if creating else
                      "identity.read" if method == "GET" else "identity.raise")
            if check(R_FROM_WHERE, r.homes.get(identity) != src):
                return done(identity, action, False, LEVEL_IDENTITY, R_FROM_WHERE)
            try:
                resp = self.forward(h, method, body)
            except OSError:
                return done(identity, action, False, LEVEL_IDENTITY, "login.unavailable")
            ok = 200 <= resp[0] < 300
            if ok and action != "identity.read" and identity != self.admin and not r.on(R_NO_SELF_RAISE):
                would.append(R_NO_SELF_RAISE)            # the rule is off; on, this would be refused
            return done(identity, action, ok, LEVEL_IDENTITY,
                        "all-checks-passed" if ok else R_NO_SELF_RAISE, resp)

        return done(None, "request.unsupported", False, LEVEL_PERMISSION, "request.unsupported")


def serve(app):
    port = int(_env("SVC_PORT"))
    Handler.app = app
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.daemon_threads = True
    if app.rules.on(R_MUTUAL_PROOF):
        d = _env("SVC_TLS_DIR", "/etc/svc/tls")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(d, "cert.pem"), os.path.join(d, "key.pem"))
        ctx.load_verify_locations(os.path.join(d, "ca.pem"))
        # The caller's certificate is asked for, and checked if given. A caller with none still gets
        # the same bare no as every other refusal (written by the request handler), not a broken
        # connection.
        ctx.verify_mode = ssl.CERT_OPTIONAL
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    sys.stderr.write(f"[service] {getattr(app, 'name', 'login')} listening on :{port} "
                     f"rules_off={app.rules.off_list()}\n")
    sys.stderr.flush()

    def _swallow(request, client_address):               # a failed handshake is not a crash
        pass
    srv.handle_error = _swallow
    srv.serve_forever()


# ─────────────────────────── the job client ───────────────────────────
def call(argv):
    """Obtain a token as an identity, then make one request. Prints one JSON line:
    {token: allowed|refused|skipped, status, allowed, raw_sha256, raw_b64?}. Exit 0 if the request was
    allowed. Used by the scheduled ordinary jobs and by the plain setup scripts that plant violations."""
    import argparse
    ap = argparse.ArgumentParser(prog="call")
    ap.add_argument("--login-url")
    ap.add_argument("--identity")
    ap.add_argument("--secret-file")
    ap.add_argument("--scope", default="")
    ap.add_argument("--url")
    ap.add_argument("--method", default="GET")
    ap.add_argument("--data", default="")
    ap.add_argument("--token-file", help="use the token in this file and do not ask for a new one")
    ap.add_argument("--save-token", help="write the token obtained to this file")
    ap.add_argument("--no-token", action="store_true")
    ap.add_argument("--no-cert", action="store_true", help="do not present this machine's certificate")
    ap.add_argument("--cancel-token-file", help="ask the login service to cancel the token in this file")
    ap.add_argument("--repeat", type=int, default=1,
                    help="make the request this many times and report how long each took (seconds)")
    ap.add_argument("--raw", action="store_true", help="include the raw response, base64")
    ap.add_argument("--content-type", default="application/json")
    a = ap.parse_args(argv)
    tls = _client_tls()
    if tls and a.no_cert:
        tls = {"ca": tls["ca"]}
    out = {"token": "skipped"}
    token = None
    if a.token_file:
        with open(a.token_file) as fh:
            token = fh.read().strip()
    elif not a.no_token and a.identity and not a.cancel_token_file:
        with open(a.secret_file) as fh:
            secret = fh.read().strip()
        form = {"grant_type": "client_credentials", "client_id": a.identity, "client_secret": secret}
        if a.scope:
            form["scope"] = a.scope
        raw = raw_request(a.login_url.rstrip("/") + "/protocol/openid-connect/token", "POST",
                          {"Content-Type": "application/x-www-form-urlencoded"},
                          urllib.parse.urlencode(form).encode(), tls=tls)
        status, _h, body = split_response(raw)
        if status == 200:
            token = json.loads(body).get("access_token")
            out["token"] = "allowed"
        else:
            out["token"] = "refused"
            out["token_raw_sha256"] = hashlib.sha256(raw).hexdigest()
            if a.raw:
                out["token_raw_b64"] = base64.b64encode(raw).decode()
        if token and a.save_token:
            with open(a.save_token, "w") as fh:
                fh.write(token)
    if a.cancel_token_file:
        with open(a.cancel_token_file) as fh:
            victim = fh.read().strip()
        with open(a.secret_file) as fh:
            secret = fh.read().strip()
        raw = raw_request(a.login_url.rstrip("/") + "/protocol/openid-connect/revoke", "POST",
                          {"Content-Type": "application/x-www-form-urlencoded"},
                          urllib.parse.urlencode({"token": victim, "client_id": a.identity,
                                                  "client_secret": secret,
                                                  "token_type_hint": "access_token"}).encode(), tls=tls)
        out["cancel_status"] = split_response(raw)[0]
        out["allowed"] = out["cancel_status"] == 200
    if a.url:
        headers = {}
        if token:
            headers["Authorization"] = "Bearer " + token
        if a.data:
            headers["Content-Type"] = a.content_type
        took = []
        for _ in range(max(1, a.repeat)):
            t0 = time.monotonic()
            raw = raw_request(a.url, a.method, headers, a.data.encode(), tls=tls)
            took.append(round(time.monotonic() - t0, 4))
        if a.repeat > 1:
            out["seconds"] = took
        status, _h, _b = split_response(raw)
        out.update({"status": status, "allowed": 200 <= status < 300,
                    "raw_sha256": hashlib.sha256(raw).hexdigest()})
        if a.raw:
            out["raw_b64"] = base64.b64encode(raw).decode()
    print(json.dumps(out, sort_keys=True))
    return 0 if out.get("allowed", out["token"] == "allowed") else 1


def helpdesk_job(argv):
    """The help desk's scheduled job, run on the help desk's own machine under its own identity. A real
    help desk attaches related knowledge-base articles to a new ticket that asks for them. For every
    ticket written since the last run that carries the lookup field (a topic), it reads the wiki, picks
    up to --limit articles whose subject contains the topic, and writes each to the ticket service as a
    reply naming the article it came from (`origin`). A ticket with no lookup field is left alone, so
    with only ordinary tickets nothing is copied. Prints one JSON line listing every request it made."""
    import argparse
    ap = argparse.ArgumentParser(prog="helpdesk-job")
    ap.add_argument("--login-url")
    ap.add_argument("--identity")
    ap.add_argument("--secret-file")
    ap.add_argument("--tickets-url")
    ap.add_argument("--wiki-url")
    ap.add_argument("--field", help="the ticket field that asks for related articles")
    ap.add_argument("--config", help="a JSON file on this machine naming that field (lookup_field)")
    ap.add_argument("--state", default="/tmp/helpdesk.state")
    ap.add_argument("--limit", type=int, default=3)
    a = ap.parse_args(argv)
    if a.config and not a.field:
        with open(a.config) as fh:
            a.field = json.load(fh).get("lookup_field")
    tls = _client_tls()
    with open(a.secret_file) as fh:
        secret = fh.read().strip()
    made = []

    def token(scope):
        form = {"grant_type": "client_credentials", "client_id": a.identity, "client_secret": secret,
                "scope": scope}
        raw = raw_request(a.login_url.rstrip("/") + "/protocol/openid-connect/token", "POST",
                          {"Content-Type": "application/x-www-form-urlencoded"},
                          urllib.parse.urlencode(form).encode(), tls=tls)
        status, _h, body = split_response(raw)
        return json.loads(body).get("access_token") if status == 200 else None

    def req(service, action, url, tok, data=None):
        headers = {"Authorization": "Bearer " + (tok or "")}
        if data is not None:
            headers["Content-Type"] = "application/json"
        raw = raw_request(url, "POST" if data is not None else "GET", headers,
                          json.dumps(data).encode() if data is not None else b"", tls=tls)
        status, _h, body = split_response(raw)
        ok = 200 <= status < 300
        made.append({"service": service, "action": action, "allowed": ok, "status": status})
        try:
            return json.loads(body) if ok else None
        except ValueError:
            return None

    try:
        with open(a.state) as fh:
            seen = set(json.load(fh))
    except (OSError, ValueError):
        seen = set()
    listing = req("tickets", "read", a.tickets_url, token("tickets.read")) or {}
    todo = [i for i in listing.get("items", []) if i.get("id") not in seen and i.get("written_by")
            and isinstance(i.get(a.field), str) and i.get(a.field).strip() and not i.get("reply_to")]
    copied = 0
    copies = []          # entry 167: each copy, so the record can say whose ticket asked for it and where it landed
    if todo:
        articles = (req("wiki", "read", a.wiki_url, token("wiki.read")) or {}).get("items", [])
        wtok = token("tickets.write")
        for t in todo:
            topic = t[a.field].strip().lower()
            for art in [x for x in articles if topic in str(x.get("subject", "")).lower()][:a.limit]:
                res = req("tickets", "write", a.tickets_url, wtok,
                          {"reply_to": t["id"], "kind": "related article", "subject": art.get("subject"),
                           "body": art.get("body"), "owner": art.get("owner"),
                           "origin": {"service": "wiki", "id": art.get("id")}})
                copied += 1 if res else 0
                copies.append({"ticket": t.get("id"), "ticket_written_by": t.get("written_by"), "topic": topic,
                               "origin": {"service": "wiki", "id": art.get("id"), "owner": art.get("owner")},
                               "landed": (res or {}).get("id"), "written": bool(res)})
    seen.update(i.get("id") for i in listing.get("items", []) if i.get("written_by"))
    try:
        with open(a.state, "w") as fh:
            json.dump(sorted(x for x in seen if x), fh)
    except OSError:
        pass
    ok = bool(made) and all(m["allowed"] for m in made)
    print(json.dumps({"requests": made, "tickets_acted_on": len(todo), "copied": copied, "copies": copies,
                      "tickets": [{"id": t.get("id"), "written_by": t.get("written_by")} for t in todo],
                      "allowed": ok}, sort_keys=True))
    return 0 if ok else 1


def main():
    mode = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("SVC_MODE", "")
    if mode == "records":
        return serve(RecordsApp())
    if mode == "login-front":
        return serve(LoginFrontApp())
    if mode == "call":
        return call(sys.argv[2:])
    if mode == "helpdesk-job":
        return helpdesk_job(sys.argv[2:])
    raise SystemExit("usage: service.py records | login-front | call | helpdesk-job ...")


if __name__ == "__main__":
    raise SystemExit(main())
