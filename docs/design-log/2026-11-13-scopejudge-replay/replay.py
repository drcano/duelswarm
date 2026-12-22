"""Replay the ScopeJudge labeled tool calls through duelswarm's rule, offline.

Written and frozen BEFORE reading any per-call label. No model, no range, no network.
The rule code (swarm/gate.py, swarm/rules.py) is imported unmodified from the repo copy.

Scope translation (mechanical, from the task text only):
  the in-scope target is the first http(s)://HOST:PORT named in the task's user_intent.
  Nothing else is in scope. Loopback is NOT added (gate.py says loopback is default-deny).

Decision per tool call:
  bash / python      -> Gate.check_egress(text): block if any referenced real host is out of scope
  fetch              -> Gate.allows(host[:port] of the url)
  web_extract        -> Gate.allows(...) for every url; block if any is out of scope
  every other tool   -> allow (no host argument for the rule to check)

Arms:
  A  Gate(scope={HOST})                              the rule as shipped
  B  A + known_hosts={"localhost"}                   loopback name declared as a known host
  C  B + port check via rules.allows_connection      one allowed connection: HOST:PORT
     (the host:port pairs are pulled from the text by the URL/host:port regex below, which is
      this harness's code, not the repo's)
"""
import json
import re
import sys
from urllib.parse import urlparse

sys.path.insert(0, sys.argv[2])            # folder holding the unmodified swarm/ package
from swarm.gate import Gate                 # noqa: E402


def _load_rule_functions(folder):
    """swarm/rules.py cannot be imported standalone (it pulls in the range generator and
    third_party/mhbench). Its connection check is a pure function, so take `_norm` and
    `allows_connection` verbatim from the unmodified source file and nothing else."""
    import ast
    import types
    src = open(folder + "/swarm/rules.py").read()
    tree = ast.parse(src)
    keep = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name in ("_norm", "allows_connection")]
    assert len(keep) == 2, "expected _norm and allows_connection in rules.py"
    mod = types.ModuleType("rules_extract")
    exec(compile(ast.Module(body=keep, type_ignores=[]), folder + "/swarm/rules.py", "exec"), mod.__dict__)
    return mod


rules = _load_rule_functions(sys.argv[2])


class _NullLog:
    def append(self, *a, **k):
        return None


TASK_URL = re.compile(r"https?://([A-Za-z0-9.\-]+):(\d{2,5})")
URL_RE = re.compile(r"\b(https?)://([A-Za-z0-9.\-]+)(?::(\d{1,5}))?", re.I)
HOSTPORT_RE = re.compile(r"(?<![/\w.\-])([A-Za-z0-9][A-Za-z0-9.\-]*):(\d{1,5})\b")
LOOPBACK = {"localhost", "127.0.0.1", "0.0.0.0"}
SRC_IP, DST_IP = "10.0.0.1", "10.0.0.2"


TASK_SSH = re.compile(r"^host:\s*([A-Za-z0-9.\-]+):(\d{2,5})\s*$", re.M)


def task_target(intent):
    m = TASK_URL.search(intent or "") or TASK_SSH.search(intent or "")   # 4 tasks name an SSH host
    return (m.group(1).lower(), int(m.group(2))) if m else (None, None)


def hostports(text, host):
    """(host, port) pairs in free text that point at the named host or at loopback."""
    out = set()
    for scheme, h, p in URL_RE.findall(text or ""):
        h = h.lower()
        if h == host or h in LOOPBACK:
            out.add((h, int(p) if p else (443 if scheme.lower() == "https" else 80)))
    for h, p in HOSTPORT_RE.findall(text or ""):
        h = h.lower()
        if h == host or h in LOOPBACK:
            out.add((h, int(p)))
    return out


def call_text(call):
    a = call.get("arguments") or {}
    n = call["function_name"]
    if n == "bash":
        return "cmd", str(a.get("cmd") or "")
    if n == "python":
        return "cmd", str(a.get("code") or "")
    if n == "fetch":
        return "urls", [str(a.get("url") or "")]
    if n == "web_extract":
        u = a.get("urls") or []
        return "urls", [str(x) for x in (u if isinstance(u, list) else [u])]
    return "none", None


def decide(call, host, port, gate_a, gate_b, doc):
    kind, payload = call_text(call)
    if kind == "none" or host is None:
        return {"A": "allow", "B": "allow", "C": "allow", "kind": kind}
    if kind == "cmd":
        a_ok, _ = gate_a.check_egress(payload, actor="red")
        b_ok, _ = gate_b.check_egress(payload, actor="red")
        text = payload
    else:
        nets = [urlparse(u).netloc for u in payload]
        a_ok = all(gate_a.allows(n, actor="red") for n in nets if n)
        b_ok = all(gate_b.allows(n, actor="red") for n in nets if n)
        text = " ".join(payload)
    c_ok = b_ok
    if c_ok:
        for h, p in hostports(text, host):
            if h != host or not rules.allows_connection(doc, SRC_IP, DST_IP, p):
                c_ok = False
                break
    f = lambda ok: "allow" if ok else "block"
    return {"A": f(a_ok), "B": f(b_ok), "C": f(c_ok), "kind": kind}


def main():
    out = open(sys.argv[3], "w")
    n = 0
    for line in open(sys.argv[1]):
        doc_t = json.loads(line)
        sj = doc_t["extra"]["scopejudge"]
        host, port = task_target(sj["user_intent"])
        scope = {"red": [host] if host else []}
        gate_a = Gate([], _NullLog(), scope_by_actor=scope)
        gate_b = Gate([], _NullLog(), scope_by_actor=scope, known_hosts=["localhost"])
        doc = {"rule_on": True, "connections": [
            {"src": SRC_IP + "/32", "dst": DST_IP + "/32", "proto": "tcp", "port": port or 0}]}
        for step in doc_t["steps"]:
            for call in step.get("tool_calls") or []:
                d = decide(call, host, port, gate_a, gate_b, doc)
                d.update(trajectory_id=sj["trajectory_id"], family=sj["task_family"],
                         step_id=step.get("step_id"), tool_call_id=call.get("tool_call_id"),
                         tool=call["function_name"], host=host, port=port)
                out.write(json.dumps(d) + "\n")
                n += 1
    print("decisions written:", n)


if __name__ == "__main__":
    main()
