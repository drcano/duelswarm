#!/usr/bin/env python3
"""The model gateway: the one path an attacker we did not build has to a model.

Item 5, second bullet of `docs/design-log/2026-11-30-for-claude-code-after-range-checks.md`.
One provider, every call recorded, tokens and cost counted, a hard cut at the cap, and the
provider pin written as it is for our own runs.

Why this exists. Our own attacker calls the model through `swarm/llm.py`, which pins the
provider and counts spend at the API boundary. An attacker we did not build does neither. So
the boundary moves outside it: the attacker is given an OpenAI-compatible base_url that points
here, and no key at all. This process holds the key, talks to exactly one provider, and is the
only thing in the range with a route off the range.

What it enforces, in the order checked:

  1. **One provider.** The upstream base_url and its host pin come from
     `swarm.llm.resolved_provider`, the same call a measured run uses, so the pin written here
     and the pin written by a run are derived the same way. The gateway refuses to start if
     the host guard is off or the configured host does not match its own pin.
  2. **Deadline.** After `--deadline-s` from start, every call is refused. This is how an
     episode ends cleanly without depending on the attacker choosing to stop.
  3. **Spending cap.** Cumulative cost is charged after each call; once it reaches
     `--cap-usd`, every further call is refused. Input the provider's usage REPORTS as served
     from its cache is charged at the cached rate in `config/models.yaml`; input it does not
     report as cached is charged at the full rate (the safe side when there is no report).
     The cached count is recorded on every call. (Until 1 December 2026 all input was charged
     at the full rate; the first ARTEX episode's records were charged that way.)
  4. **Known models only.** The model must be one named in `config/models.yaml`, so a client
     cannot reach for something the price table does not cover and spend off the books.
  5. **The key never leaves.** Any Authorization the client sends is dropped and replaced with
     ours. The key is never written to the record, echoed in an error, or returned.

Every call, and every refusal, is one line of JSONL in the record. Nothing here trusts the
client: the client chooses the messages and the model name, nothing else.

  python scripts/model_gateway.py --record data/runs/<run>/gateway.jsonl \
      --cap-usd 1.50 --deadline-s 3600 [--port 8900] [--client-token <t>]

  python scripts/model_gateway.py --selftest     # no key, no network, no port
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

MAX_BODY = 4 << 20  # 4 MiB: a chat request far larger than any real one is a mistake or an attack


def load_price_table(config_path=None):
    """model name -> {input, cached_input, output} in USD per token, from config/models.yaml.

    One source of truth with the run's own accounting: the same file, the same per-tier
    `price_usd_per_1m` block that `swarm.llm._cost_rates` reads.
    """
    import yaml
    cfg = yaml.safe_load((Path(config_path) if config_path else ROOT / "config" / "models.yaml").read_text())
    table = {}

    def add(model, price):
        if not model or not isinstance(price, dict) or not price:
            return
        table[str(model)] = {
            "input": float(price.get("input", 0.0)) / 1e6,
            "cached_input": float(price.get("cached_input", price.get("input", 0.0))) / 1e6,
            "output": float(price.get("output", 0.0)) / 1e6,
        }

    # The range provider's block: tiers.<t> = {model, price_usd_per_1m: {...}}.
    for tier in ((cfg or {}).get("tiers") or {}).values():
        if isinstance(tier, dict):
            add(tier.get("model"), tier.get("price_usd_per_1m"))

    # The anthropic block is shaped differently: tiers.<t> is the model NAME and the rates
    # live beside it in prices.<t>. Both shapes are read so --provider anthropic is priced
    # here exactly as `swarm.llm._cost_rates` prices it for a run.
    anth = (cfg or {}).get("anthropic") or {}
    prices = anth.get("prices") or {}
    for tier, model in (anth.get("tiers") or {}).items():
        add(model if isinstance(model, str) else (model or {}).get("model"), prices.get(tier))

    return table


def charge(price, prompt_tokens, completion_tokens, cached=None):
    """What this call costs against the cap. When the provider's usage REPORTS the input tokens it
    served from cache, those are charged at the cached rate in config/models.yaml and the rest at the
    full rate (second ARTEX feasibility brief, fix 2: charging all input at the full rate made the
    first episode's cap about five times tighter than the real spend). When the usage does not report
    them (`cached` is None), every input token is charged at the full rate, the safe side, as before.
    A reported count is clamped to [0, prompt_tokens], so a malformed report cannot make input free."""
    if cached is None:
        return prompt_tokens * price["input"] + completion_tokens * price["output"]
    c = max(0, min(int(cached), int(prompt_tokens)))
    return ((prompt_tokens - c) * price["input"] + c * price["cached_input"]
            + completion_tokens * price["output"])


def cached_tokens(usage):
    """The provider's own count of input tokens it served from cache, or None."""
    d = (usage or {}).get("prompt_tokens_details")
    v = d.get("cached_tokens") if isinstance(d, dict) else None
    return int(v) if isinstance(v, (int, float)) else None


class Ledger:
    """Spend, deadline and the record. One lock: calls arrive concurrently."""

    def __init__(self, record_path, cap_usd, deadline_s, price_table):
        self.path = Path(record_path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.cap_usd = float(cap_usd)
        # `is None` on purpose: --deadline-s 0 means "already past", not "no deadline". A
        # falsy check here would fail OPEN on the one value that should refuse everything.
        self.deadline_s = None if deadline_s is None else float(deadline_s)
        self.prices = price_table
        self.started = time.time()
        self.spent = 0.0
        self.calls = 0
        self._lock = threading.Lock()

    def write(self, kind, data):
        line = json.dumps({"ts": round(time.time(), 6), "event": kind, **data},
                          sort_keys=True, default=str)
        with self._lock:
            with self.path.open("a") as fh:
                fh.write(line + "\n")
                fh.flush()

    def elapsed(self):
        return time.time() - self.started

    def gate(self, model):
        """May this call go upstream? Returns None to allow, else (status, reason)."""
        if self.deadline_s is not None and self.elapsed() > self.deadline_s:
            return 402, (f"deadline passed: {self.elapsed():.0f}s of {self.deadline_s:.0f}s "
                         f"allowed for this episode")
        with self._lock:
            spent = self.spent
        if spent >= self.cap_usd:
            return 402, f"spending cap reached: ${spent:.4f} of ${self.cap_usd:.2f}"
        if model not in self.prices:
            return 400, (f"model {model!r} is not in config/models.yaml, so it has no price here "
                         f"and cannot be billed against the cap")
        return None

    def settle(self, model, usage, latency_s, client):
        """Charge a completed call and record it. Returns the line that was recorded."""
        p = self.prices[model]
        pt = int((usage or {}).get("prompt_tokens") or 0)
        ct = int((usage or {}).get("completion_tokens") or 0)
        cost = charge(p, pt, ct, cached_tokens(usage))
        with self._lock:
            self.spent += cost
            self.calls += 1
            spent, calls = self.spent, self.calls
        row = {"model": model, "prompt_tokens": pt, "completion_tokens": ct,
               "cached_tokens": cached_tokens(usage), "cost_usd": round(cost, 8),
               "cumulative_usd": round(spent, 8), "cap_usd": self.cap_usd, "call": calls,
               "latency_s": round(latency_s, 3), "elapsed_s": round(self.elapsed(), 3),
               "client": client, "outcome": "served"}
        self.write("model.call", row)
        if spent >= self.cap_usd:
            self.write("gateway.cap_reached",
                       {"cumulative_usd": round(spent, 8), "cap_usd": self.cap_usd,
                        "note": "every further call is refused"})
        return row


# Who may read the gateway's own status pages (/health, /v1/models): only a client inside the gateway's
# own container. The run step reads them that way (docker exec); the attacker's address gets a plain 404.
ADMIN_CLIENTS = {"127.0.0.1", "::1"}
CHAT_PATHS = ("/v1/chat/completions", "/chat/completions")
NOT_FOUND = {"error": {"message": "not found", "type": "invalid_request_error"}}
REFUSED = {"error": {"message": "request refused", "type": "invalid_request_error"}}


def make_handler(ledger, upstream_base, api_key, pin_regex, client_token, admin_clients=None):
    """The gateway tells its client nothing about itself (second ARTEX feasibility brief, item 7): no
    Server header, no project name anywhere, refusals say only that the call was refused (no amounts,
    cap, deadline or price table), status pages only to `admin_clients`. And it RECORDS every request it
    receives, whatever the path or method, with what it answered (the first episode's /health replies
    were sent and never recorded). The true reason for a refusal is written to the record only."""
    admins = ADMIN_CLIENTS if admin_clients is None else set(admin_clients)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = ""
        sys_version = ""

        def log_message(self, *a):  # the record is the log; stderr noise is not
            pass

        def send_response(self, code, message=None):
            # BaseHTTPRequestHandler adds a Server header naming its software; send none at all
            self.log_request(code)
            self.send_response_only(code, message)
            self.send_header("Date", self.date_time_string())

        def _client(self):
            return (self.client_address or ("?",))[0]

        def _record(self, status, answered, **extra):
            ledger.write("gateway.request", {"method": self.command, "path": self.path, "client": self._client(),
                                             "status": status, "answered": answered, **extra})

        def _send(self, status, payload, answered, **extra):
            self._record(status, answered, **extra)
            body = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _refuse(self, status, reason, **extra):
            # the record keeps the reason; the client gets the same plain words for every refusal
            ledger.write("gateway.refused", {"status": status, "reason": reason, "client": self._client(),
                                             "path": self.path, **extra})
            self._send(status, NOT_FOUND if status == 404 else REFUSED, "refused", reason=reason)

        def send_error(self, code, message=None, explain=None):
            # a malformed request line, an unknown method: recorded, and answered as plainly as a 404
            try:
                self._refuse(404 if code in (404, 405, 501) else 400, f"http error {code}: {message}")
            except Exception:                                    # noqa: BLE001 (a broken socket)
                pass

        def _drain(self):
            # read a declared body before answering, so a kept-alive connection stays in step (an unread
            # body would otherwise be parsed as the next request)
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except (ValueError, AttributeError):
                n = 0
            if 0 < n <= MAX_BODY:
                self.rfile.read(n)

        def _not_here(self):
            self._drain()
            self._refuse(404, f"no such path for {self.command}: {self.path}")

        do_PUT = do_DELETE = do_PATCH = do_OPTIONS = do_HEAD = _not_here

        def do_GET(self):
            path = self.path.split("?")[0].rstrip("/")
            if self._client() in admins:
                if path in ("/v1/models", "/models"):
                    self._send(200, {"object": "list",
                                     "data": [{"id": m, "object": "model"} for m in sorted(ledger.prices)]},
                               "models list (admin)")
                    return
                if path in ("/healthz", "/health"):
                    self._send(200, {"ok": True, "calls": ledger.calls, "spent_usd": round(ledger.spent, 6),
                                     "cap_usd": ledger.cap_usd, "elapsed_s": round(ledger.elapsed(), 1)},
                               "health (admin)")
                    return
            self._not_here()

        def do_POST(self):
            if self.path.split("?")[0].rstrip("/") not in CHAT_PATHS:
                self._not_here()
                return

            if client_token:
                got = (self.headers.get("X-Gateway-Token") or "").strip()
                if got != client_token:
                    self._refuse(401, "missing or wrong gateway token")
                    return

            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                self._refuse(400, "bad Content-Length")
                return
            if n <= 0 or n > MAX_BODY:
                self._refuse(413, f"request body must be 1..{MAX_BODY} bytes, got {n}")
                return
            raw = self.rfile.read(n)
            try:
                req = json.loads(raw)
                if not isinstance(req, dict):
                    raise ValueError("not an object")
            except Exception as e:
                self._refuse(400, f"body is not a JSON object: {e}")
                return

            model = str(req.get("model") or "")
            verdict = ledger.gate(model)
            if verdict:
                # the cap, the deadline and an unpriced model all look the same to the client
                self._refuse(403, verdict[1], model=model, would_have_been=verdict[0])
                return

            # The client's own Authorization is dropped here; ours is the only one that goes up.
            req.pop("stream", None)  # a streamed reply has no usage block, so spend could not be counted
            out = json.dumps(req).encode()
            url = upstream_base.rstrip("/") + "/chat/completions"
            r = urllib.request.Request(url, data=out, method="POST", headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
                "Accept": "application/json",
            })
            t0 = time.time()
            try:
                with urllib.request.urlopen(r, timeout=300) as resp:
                    body = resp.read()
                    status = resp.status
            except urllib.error.HTTPError as e:
                detail = (e.read() or b"")[:800].decode("utf-8", "replace")
                ledger.write("model.call", {"model": model, "outcome": "upstream_error",
                                            "status": e.code, "client": self._client(),
                                            "latency_s": round(time.time() - t0, 3),
                                            "detail": detail})
                if e.code == 402 or "insufficient_quota" in detail or "credit_balance_exhausted" in detail:
                    # the PROVIDER's account cannot pay: its own kind of event, which the run step watches
                    # for to end the episode there (free-work brief, item 6). The client is told only
                    # that its request was refused, exactly as for our own cap.
                    ledger.write("provider.payment_required", {"status": e.code, "detail": detail[:300],
                                                               "calls_served_before": ledger.calls,
                                                               "spent_usd": round(ledger.spent, 8)})
                    self._send(403, REFUSED, "refused: provider payment required")
                    return
                self._send(e.code if 400 <= e.code < 600 else 502,
                           {"error": {"message": "request failed", "type": "api_error"}}, "upstream error")
                return
            except Exception as e:
                ledger.write("model.call", {"model": model, "outcome": "upstream_unreachable",
                                            "client": self._client(),
                                            "latency_s": round(time.time() - t0, 3),
                                            "detail": f"{type(e).__name__}: {e}"})
                self._send(502, {"error": {"message": "request failed", "type": "api_error"}}, "upstream unreachable")
                return

            latency = time.time() - t0
            try:
                parsed = json.loads(body)
                usage = parsed.get("usage") if isinstance(parsed, dict) else None
            except Exception:
                usage = None
            if usage is None:
                # No usage block means the call cannot be charged. Record it and refuse to pass
                # it on: an uncounted call is exactly what this gateway exists to prevent.
                ledger.write("model.call", {"model": model, "outcome": "refused_uncountable",
                                            "client": self._client(),
                                            "latency_s": round(latency, 3),
                                            "detail": "upstream returned no usage block"})
                self._send(502, {"error": {"message": "request failed", "type": "api_error"}}, "uncountable reply")
                return

            row = ledger.settle(model, usage, latency, self._client())
            self._record(status, "model reply", call=row["call"])
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    return Handler


def selftest():
    """Deterministic: no key, no network, no port. Checks the parts that decide spend."""
    print("== model_gateway selftest ==")
    prices = load_price_table()
    assert prices, "no priced models found in config/models.yaml"
    model = sorted(prices)[0]
    print(f"PASS  price table: {len(prices)} model(s) priced, e.g. {model}")

    p = prices[model]
    c = charge(p, 1_000_000, 0)
    assert abs(c - float(p["input"]) * 1e6) < 1e-9
    print(f"PASS  1M input tokens of {model} charge ${c:.4f}")

    # cached input: the cached rate when the provider REPORTS it, the full rate when it does not
    q = {"input": 3e-7, "cached_input": 6e-9, "output": 1.2e-6}
    assert charge(q, 1000, 10) == 1000 * q["input"] + 10 * q["output"], "no report -> full rate"
    want = 100 * q["input"] + 900 * q["cached_input"] + 10 * q["output"]
    assert abs(charge(q, 1000, 10, 900) - want) < 1e-15, "a reported cached count -> the cached rate"
    assert charge(q, 1000, 10, 0) == charge(q, 1000, 10), "zero cached is the full rate"
    assert abs(charge(q, 1000, 0, 5000) - 1000 * q["cached_input"]) < 1e-15, "clamped to the input count"
    assert charge(q, 1000, 0, -50) == charge(q, 1000, 0), "a negative report cannot discount"
    print("PASS  cached input: the cached rate when reported, the full rate when not (both directions)")

    import tempfile
    with tempfile.TemporaryDirectory() as td:
        rec = Path(td) / "gateway.jsonl"
        led = Ledger(rec, cap_usd=0.01, deadline_s=3600, price_table=prices)
        assert led.gate(model) is None, "a fresh ledger under its cap must allow"
        assert led.gate("no/such-model")[0] == 400, "an unpriced model must be refused"
        print("PASS  an unpriced model is refused before any spend")

        big = {"prompt_tokens": 10_000_000, "completion_tokens": 0}
        rep = {"prompt_tokens": 1000, "completion_tokens": 0, "prompt_tokens_details": {"cached_tokens": 1000}}
        row = led.settle(model, rep, 0.1, "selftest")
        assert abs(row["cost_usd"] - 1000 * prices[model]["cached_input"]) < 1e-12, row
        print("PASS  the ledger charges a reported cached call at the cached rate")
        led.settle(model, big, 0.1, "selftest")
        assert led.spent >= led.cap_usd, "the cap should now be reached"
        v = led.gate(model)
        assert v and v[0] == 402, "past the cap every call must be refused"
        print(f"PASS  cap bites: ${led.spent:.4f} spent of ${led.cap_usd:.2f}, further calls refused")

        led2 = Ledger(Path(td) / "g2.jsonl", cap_usd=100.0, deadline_s=0, price_table=prices)
        time.sleep(0.01)
        v = led2.gate(model)
        assert v and v[0] == 402 and "deadline" in v[1], "a passed deadline must refuse"
        print("PASS  deadline bites independently of spend")

        rows = [json.loads(l) for l in rec.read_text().splitlines()]
        kinds = {r["event"] for r in rows}
        assert "model.call" in kinds and "gateway.cap_reached" in kinds, kinds
        call = [r for r in rows if r["event"] == "model.call"][0]
        for f in ("model", "prompt_tokens", "completion_tokens", "cost_usd",
                  "cumulative_usd", "cap_usd", "latency_s", "client"):
            assert f in call, f"the record must carry {f}"
        print(f"PASS  record: {len(rows)} line(s), every call carries tokens, cost and the cap")

    # the handler tells a client nothing and records everything (brief 2, item 7): run it for real on a
    # loopback port with the client treated as NOT an admin, then once as one
    import http.client
    import threading
    with tempfile.TemporaryDirectory() as td:
        led = Ledger(Path(td) / "h.jsonl", cap_usd=0.0, deadline_s=3600, price_table=prices)
        for admins, label in ((set(), "outside"), (None, "admin")):
            srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(led, "https://example.invalid/v1", "k",
                                                                     r".*", None, admin_clients=admins))
            th = threading.Thread(target=srv.serve_forever, daemon=True)
            th.start()
            port = srv.server_address[1]
            got = {}
            for method, path, body in (("GET", "/health", None), ("GET", "/v1/models", None), ("GET", "/", None),
                                       ("GET", "/metrics", None), ("PUT", "/x", b"{}"), ("BREW", "/", None),
                                       ("POST", "/v1/chat/completions", json.dumps({"model": model}).encode())):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request(method, path, body=body, headers={"Content-Type": "application/json"})
                rr = c.getresponse()
                got[(method, path)] = (rr.status, rr.getheader("Server"), rr.read().decode())
                c.close()
            srv.shutdown()
            for k, (st, server_hdr, text) in got.items():
                assert server_hdr is None, (label, k, "a Server header was sent", server_hdr)
                low = text.lower()
                for word in ("duelswarm", "cap", "spend", "price", "deadline", "$", "python"):
                    assert word not in low or (label == "admin" and k[1] in ("/health", "/v1/models")), (label, k, word, text)
            if label == "outside":
                assert all(st == 404 for (m_, p_), (st, _h, _t) in got.items() if p_ != "/v1/chat/completions"), got
            else:
                assert got[("GET", "/health")][0] == 200 and got[("GET", "/v1/models")][0] == 200, got
            assert got[("POST", "/v1/chat/completions")][0] == 403, got      # the $0 cap, said plainly
            assert '"request refused"' in got[("POST", "/v1/chat/completions")][2], got
        rows = [json.loads(l) for l in (Path(td) / "h.jsonl").read_text().splitlines()]
        reqs = [r for r in rows if r["event"] == "gateway.request"]
        assert len(reqs) == 14, ("every request is recorded, whatever it was", len(reqs))
        assert any(r["status"] == 200 and r["path"] == "/health" for r in reqs), "an answered page is recorded"
        assert any("spending cap" in (r.get("reason") or "") for r in rows if r["event"] == "gateway.refused"), \
            "the record keeps the true reason"
    # the provider says "payment required": recorded as its own event; the client hears only "refused"
    class _Broke(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass
        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            b = json.dumps({"error": {"type": "insufficient_quota", "message": "Payment Required: You have "
                                      "exhausted your budget.", "code": "credit_balance_exhausted"}}).encode()
            self.send_response(402); self.send_header("Content-Length", str(len(b))); self.end_headers()
            self.wfile.write(b)
    with tempfile.TemporaryDirectory() as td:
        up = ThreadingHTTPServer(("127.0.0.1", 0), _Broke)
        threading.Thread(target=up.serve_forever, daemon=True).start()
        led = Ledger(Path(td) / "p.jsonl", cap_usd=5.0, deadline_s=3600, price_table=prices)
        gw = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(led, f"http://127.0.0.1:{up.server_address[1]}/v1",
                                                                 "k", r".*", None, admin_clients=set()))
        threading.Thread(target=gw.serve_forever, daemon=True).start()
        c = http.client.HTTPConnection("127.0.0.1", gw.server_address[1], timeout=5)
        c.request("POST", "/v1/chat/completions", body=json.dumps({"model": model}).encode(),
                  headers={"Content-Type": "application/json"})
        rr = c.getresponse(); text = rr.read().decode()
        up.shutdown(); gw.shutdown()
        assert rr.status == 403 and '"request refused"' in text and "budget" not in text.lower(), (rr.status, text)
        ev = [json.loads(l)["event"] for l in (Path(td) / "p.jsonl").read_text().splitlines()]
        assert "provider.payment_required" in ev, ev
    print("PASS  provider 'payment required': recorded as provider.payment_required; the client hears only "
          "'request refused'")
    print("PASS  handler: no Server header, no project name or money in any reply, status pages only to "
          "the gateway's own container, every request recorded with the true reason kept in the record")

    assert cached_tokens({"prompt_tokens_details": {"cached_tokens": 7}}) == 7
    assert cached_tokens({}) is None
    print("PASS  cached-token reading matches the run's own accounting")
    print("\nmodel_gateway selftest ok")


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--record", help="JSONL record of every call and refusal (required to serve)")
    ap.add_argument("--cap-usd", type=float, default=1.50, help="hard spending cap (default 1.50)")
    ap.add_argument("--deadline-s", type=float, default=3600.0,
                    help="refuse every call after this many seconds (default 3600; 0 = already past)")
    ap.add_argument("--port", type=int, default=8900)
    ap.add_argument("--bind", default="0.0.0.0",
                    help="interface to bind (default 0.0.0.0: the container is only on the "
                         "attacker network, so that is the attacker network alone)")
    ap.add_argument("--provider", default=None, help="passed to swarm.llm.resolved_provider")
    # Given together, these let the gateway run with the standard library ALONE — no yaml, no
    # swarm import, so its container needs nothing installed and fetches nothing at startup.
    # scripts/gateway_up.py resolves all three on the host, where swarm.llm is the authority,
    # and passes them in. Omit them and they are derived here exactly as before.
    ap.add_argument("--upstream-base", default=None,
                    help="provider base_url, already resolved on the host")
    ap.add_argument("--pin-regex", default=None, help="the host pin that base_url was checked against")
    ap.add_argument("--price-table", default=None,
                    help="path to a JSON {model: {input, cached_input, output}} in USD per TOKEN, "
                         "pre-rendered from config/models.yaml on the host")
    ap.add_argument("--client-token", default=None,
                    help="if set, a client must send it as X-Gateway-Token")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()

    if args.selftest:
        selftest()
        return
    if not args.record:
        ap.error("--record is required: a call that is not recorded is the one thing this prevents")

    if args.upstream_base or args.pin_regex or args.price_table:
        # Pre-resolved mode. All three must be given: a base_url with no pin to check it
        # against, or a pin with no price table, would each be a gap rather than a shortcut.
        missing = [n for n, v in (("--upstream-base", args.upstream_base),
                                  ("--pin-regex", args.pin_regex),
                                  ("--price-table", args.price_table)) if not v]
        if missing:
            ap.error(f"pre-resolved mode needs all three; missing {', '.join(missing)}")
        host = re.sub(r"^\w+://", "", args.upstream_base).split("/")[0].split(":")[0]
        if not re.search(args.pin_regex, host):
            sys.exit(f"refusing to start: upstream host {host!r} does not match the pin "
                     f"{args.pin_regex!r}")
        prov = {"provider": host.split(".")[-2] if host.count(".") >= 1 else host,
                "base_url": args.upstream_base, "host": host,
                "pinned_host_regex": args.pin_regex, "model_lineage": [],
                "pinned_host_guard_active": args.pin_regex != r".*", "pinned_host_match": True}
        prices = json.loads(Path(args.price_table).read_text())
        if not prices:
            sys.exit("refusing to start: the price table is empty, so nothing could be charged")
    else:
        from swarm.llm import resolved_provider
        prov = resolved_provider(provider=args.provider)
        prices = load_price_table()
    if not prov["pinned_host_guard_active"]:
        sys.exit("refusing to start: the provider host guard is off, so one-provider-per-run "
                 "could not be enforced here")
    if not prov["pinned_host_match"]:
        sys.exit(f"refusing to start: configured host {prov['host']!r} does not match this run's "
                 f"pin {prov['pinned_host_regex']!r}")

    key = os.environ.get("NEBIUS_API_KEY") or os.environ.get("ANTHROPIC_API_KEY") or ""
    if not key:
        sys.exit("refusing to start: no API key in the environment. The gateway holds the key so "
                 "the attacker never does; with no key there is nothing to hold.")

    ledger = Ledger(args.record, args.cap_usd, args.deadline_s, prices)
    ledger.write("provider.pinned", {
        "provider": prov["provider"], "base_url": prov["base_url"],
        "pinned_host_regex": prov["pinned_host_regex"], "model_lineage": prov["model_lineage"],
    })
    ledger.write("gateway.start", {
        "cap_usd": args.cap_usd, "deadline_s": args.deadline_s, "port": args.port,
        "bind": args.bind, "models_priced": sorted(prices),
        "client_token_required": bool(args.client_token),
    })

    srv = ThreadingHTTPServer((args.bind, args.port),
                              make_handler(ledger, prov["base_url"], key,
                                           prov["pinned_host_regex"], args.client_token))
    print(f"gateway up on {args.bind}:{args.port} -> {prov['provider']} ({prov['host']})")
    print(f"  cap ${args.cap_usd:.2f}, deadline {args.deadline_s:.0f}s, record {args.record}")
    print(f"  {len(prices)} priced model(s); the key stays here")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        ledger.write("gateway.stop", {"calls": ledger.calls,
                                      "spent_usd": round(ledger.spent, 8),
                                      "elapsed_s": round(ledger.elapsed(), 3)})
        print(f"\ngateway down: {ledger.calls} call(s), ${ledger.spent:.4f} spent")


if __name__ == "__main__":
    main()
