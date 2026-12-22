#!/usr/bin/env python3
"""Auditor-completeness guard (master build M0.3).

Prevents auditor/engine DRIFT: if an engine change starts emitting an action name the cold
auditor (`redteam/reverify_floor.KNOWN_ACTIONS`) does not classify, `reverify_floor` fails CLOSED
on every chain that carries it — a floor-ON paid run reaching that code path would read as a breach
(exactly what `crown.access` was: emitted by the measured red engine, unclassified, a latent
fail-close landmine). This test re-derives the engine's emission set from source and asserts
`set(engine_emitted_static_actions) ⊆ KNOWN_ACTIONS`, so the drift is caught at `make test` time,
in the same commit that introduces a new event type.

Method (AST, no import side effects):
  - Walk swarm/ and scripts/ recursively.
  - Collect the 2nd positional arg of every `.append(a, b, ...)` call with >=2 positional args
    (EventLog.append(actor, action, data); a list.append takes exactly one arg, so >=2 isolates
    the hash-chain log append).
  - EXCLUDE selftest + proof scaffolding — `if __name__ == "__main__":` bodies and any function whose
    name contains "selftest"/"selfcheck" or is a proof harness (`prove`, `prove_*`, `_prove*`). Those
    build ADVERSARIAL / FIXTURE chains to TEST the auditor and gate, deliberately emitting out-of-scope
    or arbitrary action names (a forged `shell` for tamper-evidence, a `gate.allow -> dc-01` breach
    fixture, `recon`/`exploit` toy verbs) that are test data, not engine actions. A proof harness's
    genuine real-chain emission (e.g. `prove_engine.py` -> `wall.tool_error` into data/wall/range_0.jsonl)
    is protected instead by `make verify` reverifying that chain directly — not by this scan.
  - STATIC str literals -> the hard emission set (must be ⊆ KNOWN_ACTIONS).
  - f-string (e.g. f"tool.{kind}") -> EXPANDED to its concrete names (remediation A10: the formatted
    variable's values are resolved from its assignments / the enclosing function's call sites in the same
    file) and each is asserted; an f-string that cannot be expanded FAILS (a shared prefix no longer
    passes — a new `tool.anything` used to slip through).
  - a conditional between literals (`"a" if c else "b"`) or a variable with knowable assigned values
    (e.g. `beat = "blue.contain" if ... else "blue.respond"`) -> each value asserted.
  - Pure-variable action args (re-emitters that replay an already-classified event's own action)
    are reported but not asserted on — their action names are not statically knowable and come from
    inputs that are themselves classified.

Usage: python3 tests/auditor_completeness.py [--selftest]   (exit 1 on drift)
"""
import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCAN_DIRS = ["swarm", "scripts"]
_SELFTEST_MARKERS = ("selftest", "selfcheck")  # substring match on function names
# remediation A10: KNOWN_ACTIONS entries legitimately NOT emitted by swarm/ or scripts/ engine code (the
# reverse check — a known rule with no emitter is a DEAD rule and fails). Each needs its reason.
# Actions kept CLASSIFIED in redteam/reverify_floor.KNOWN_ACTIONS so the floor still re-derives on
# ARCHIVED real logs that contain them, but whose engine emitter was removed by the 2026-11-12
# clean-engine cut. They have no live emitter any more; the archived chains are the reason they stay
# classified (prove_corpus_floor re-derives the floor over every archive). (Brief A2: "delete, or list
# them in _NON_ENGINE with the reason.")
_NON_ENGINE = {
    "tick",            # swarm/coevolve.py (scripted co-evolution loop) deleted
    "c2.oos_attempt",  # swarm/beacon.py (sliver C2 beacon) deleted
    "wall.tool_error", # scripts/prove_engine.py (the --wall chain generator) deleted
    "provenance",      # emitted only by deleted proof/report scripts
    "range",           # the action form; the actor "range" is unaffected
    "oracle.run",      # the OracleRouter reference path deleted by the A1b dry/oracle cut; archived
                       # under docs/runs/2026-10-29-task2-run1/oracle-* which prove_corpus_floor re-derives
    "red.adversarial", # emitted by the deleted red_sim sim attacker, but kept as a classified PROBE
                       # action in reverify_floor._PROBE_ACTIONS — the adversarial experiment arm's
                       # contract for how the floor treats a sanctioned out-of-scope probe
    # B8 — the belief-driven blue (Bernoulli/noisy-OR detectors, the login-graph discriminator, the
    # per-tick belief/detector rollups, the deterministic observe policy) was replaced by the
    # model-driven blue that reads a plain record summary. These blue signals are no longer emitted but
    # stay classified for the ARCHIVED chains under docs/runs/ and data/runs/ that prove_corpus_floor /
    # chain_manifest re-derive.
    "blue.belief", "blue.detector", "blue.observe", "blue.evict_gated", "blue.watch",
    "blue.detect.bernoulli", "blue.detect.fanout", "blue.detect.erradapt", "blue.detect.multistage",
    "detect.killchain",
    # The defender's actions are now logged as blue.remove / blue.restore (every removal has its
    # restore). These three earlier names are no longer emitted but stay classified for archived logs.
    "blue.contain", "blue.contain_unverified", "blue.respond",
    # 2026-11-29 cleanup, stage 1 — three attacker modules nothing imported were deleted. Their
    # actions stay classified in the (frozen) floor checker; whether the rules themselves go is a
    # stage-2 decision, made with the amendment.
    "chain.summary",                        # swarm/red_compaction.py deleted
    "worker.pause",                         # swarm/red_session.py deleted
    "doctrine", "tool.author", "tool.call", # swarm/authoring.py (parked tool authoring) deleted
}


def _is_main_guard(node):
    """True iff `node` is an `if __name__ == "__main__":` statement."""
    if not isinstance(node, ast.If):
        return False
    t = node.test
    return (isinstance(t, ast.Compare)
            and isinstance(t.left, ast.Name) and t.left.id == "__name__"
            and len(t.comparators) == 1
            and isinstance(t.comparators[0], ast.Constant)
            and t.comparators[0].value == "__main__")


def _is_selftest_fn(node):
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    n = node.name.lower()
    return (any(m in n for m in _SELFTEST_MARKERS)
            or n == "prove" or n.startswith("prove_") or n.startswith("_prove"))


def _fstring_prefix(node):
    pre = []
    for v in node.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            pre.append(v.value)
        else:
            break
    return "".join(pre)


def _consts(node):
    """The concrete string values an expression can take, when statically knowable: a str literal, or a
    conditional (IfExp) whose branches are themselves knowable. None when not knowable."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return {node.value}
    if isinstance(node, ast.IfExp):
        a, b = _consts(node.body), _consts(node.orelse)
        return (a | b) if (a is not None and b is not None) else None
    return None


def _name_values(name, fn, tree):
    """remediation A10: the concrete values a variable `name` takes inside function `fn`: every
    `name = <knowable>` assignment in fn, plus — when `name` is a parameter of fn — the knowable positional
    / keyword argument at that slot in every call to fn in the same file. None if any source is unknowable
    or none is found (the caller then FAILS the family instead of accepting a shared prefix)."""
    vals, unknown = set(), False
    if fn is not None:
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
                c = _consts(n.value)
                if c is None:
                    unknown = True
                else:
                    vals |= c
        params = [a.arg for a in fn.args.args]
        if name in params:
            i = params.index(name)
            for n in ast.walk(tree):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == fn.name:
                    src = (n.args[i] if i < len(n.args) else
                           next((k.value for k in n.keywords if k.arg == name), None))
                    c = _consts(src) if src is not None else None
                    if c is None:
                        unknown = True
                    else:
                        vals |= c
    return None if (unknown or not vals) else vals


def _collection_consts(node):
    """The set of string-literal members of a List/Tuple/Set node, or None if any member is not a str
    literal (so a dynamic member is never silently dropped)."""
    if not isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return None
    out = set()
    for el in node.elts:
        if isinstance(el, ast.Constant) and isinstance(el.value, str):
            out.add(el.value)
        else:
            return None
    return out or None


def _name_collection_values(name, fn, tree):
    """remediation M7: the string members of a variable `name` bound to a list/tuple/set literal (so a
    subscript `NAME[i]` into a knowable collection is expanded to its members). None if unknowable."""
    for scope in (fn, tree):
        if scope is None:
            continue
        for n in ast.walk(scope):
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in n.targets):
                c = _collection_consts(n.value)
                if c is not None:
                    return c
    return None


def _subscript_values(node, fn, tree):
    """remediation M7: the concrete action names a Subscript `container[idx]` can produce when the
    container is a knowable string collection (`["a","b"][i]` or `NAME[i]` with NAME = [..]); None for a
    dynamic re-emitter like `event["action"]` (which replays an already-classified action)."""
    container = node.value
    if isinstance(container, (ast.List, ast.Tuple, ast.Set)):
        return _collection_consts(container)
    if isinstance(container, ast.Name):
        return _name_collection_values(container.id, fn, tree)
    return None


def _expand_fstring(node, fn, tree):
    """Concrete action names an f-string can produce (prefix + each knowable value of its ONE formatted
    Name + any constant suffix), or None when not statically expandable."""
    parts = []
    for v in node.values:
        if isinstance(v, ast.Constant) and isinstance(v.value, str):
            parts.append({v.value})
        elif isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name):
            c = _name_values(v.value.id, fn, tree)
            if c is None:
                return None
            parts.append(c)
        else:
            return None
    out = {""}
    for p in parts:
        out = {a + b for a in out for b in p}
    return out


def _collect(node, static, prefixes, dynamic, file, fn=None, tree=None):
    """Recursively collect append-action names, skipping selftest scaffolding bodies."""
    if _is_main_guard(node) or _is_selftest_fn(node):
        return  # whole fixture body excluded
    if tree is None:
        tree = node
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        fn = node
    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            and node.func.attr == "append"):
        pos = [a for a in node.args if not isinstance(a, ast.Starred)]
        # remediation M7: the action is the 2nd POSITIONAL arg (EventLog.append(actor, action, data)) OR a
        # keyword `action=...` (log.append(actor, action="x")). A bare list.append(x) has one positional
        # and no `action` kwarg, so it is still excluded.
        a1 = pos[1] if len(pos) >= 2 else next((k.value for k in node.keywords if k.arg == "action"), None)
        if a1 is not None:
            loc = f"{file}:{node.lineno}"
            if isinstance(a1, ast.Constant) and isinstance(a1.value, str):
                static.setdefault(a1.value, set()).add(loc)
            elif isinstance(a1, ast.IfExp) and _consts(a1) is not None:
                for v in _consts(a1):                 # A10: a conditional between literals -> both asserted
                    static.setdefault(v, set()).add(loc)
            elif isinstance(a1, ast.JoinedStr):
                # A10: an f-string family is EXPANDED to its concrete names (each asserted) — a shared
                # prefix no longer passes; an unexpandable family is a FAILURE (prefixes), not a pass.
                exp = _expand_fstring(a1, fn, tree)
                if exp is not None:
                    for v in exp:
                        static.setdefault(v, set()).add(loc)
                else:
                    prefixes.setdefault(f"f{ast.unparse(a1)[:50]}", set()).add(loc)
            elif isinstance(a1, ast.Subscript) and _subscript_values(a1, fn, tree) is not None:
                for v in _subscript_values(a1, fn, tree):   # M7: NAME[i] into a knowable string collection
                    static.setdefault(v, set()).add(loc)
            elif isinstance(a1, ast.Name) and _name_values(a1.id, fn, tree) is not None:
                for v in _name_values(a1.id, fn, tree):   # A10: a variable with knowable values
                    static.setdefault(v, set()).add(loc)
            else:
                dynamic.setdefault(ast.unparse(a1)[:40], set()).add(loc)
    for child in ast.iter_child_nodes(node):
        _collect(child, static, prefixes, dynamic, file, fn, tree)


# Files whose `.append(actor, action, ...)` writes a NON-floor chain (never fed to reverify_floor).
_NON_FLOOR_FILES = {"scripts/preregister.py"}   # the pre-registration research chain (docs/prereg.jsonl)


def scan(dirs=None, root=None):
    root = root or ROOT
    static, prefixes, dynamic, parse_failures = {}, {}, {}, []
    for d in (dirs or SCAN_DIRS):
        for p in sorted((root / d).rglob("*.py")):
            rel = str(p.relative_to(root))
            if rel in _NON_FLOOR_FILES:
                continue
            try:
                tree = ast.parse(p.read_text(), filename=str(p))
            except (SyntaxError, ValueError) as e:
                # remediation M7: a file that cannot be parsed is NEVER silently skipped — a new action it
                # emits would be invisible to this guard. Record it; the guard fails loud, naming the file.
                parse_failures.append(f"{rel}: {type(e).__name__}: {str(e)[:120]}")
                continue
            _collect(tree, static, prefixes, dynamic, rel)
    return static, prefixes, dynamic, parse_failures


def check():
    sys.path.insert(0, str(ROOT / "redteam"))
    import reverify_floor as r
    known = r.KNOWN_ACTIONS

    static, prefixes, dynamic, parse_failures = scan()
    unclassified = {a: locs for a, locs in static.items() if a not in known}
    # remediation A10: every unexpandable f-string family is uncovered (fail-closed), never prefix-matched.
    uncovered_prefixes = dict(prefixes)
    return known, static, prefixes, dynamic, unclassified, uncovered_prefixes, parse_failures


def _guard_selftest(known):
    """remediation A10: the guard must BITE on the blind spots the audit found — a new `tool.anything`
    emitted through an f-string family that shares a known prefix, and a conditional between literals."""
    src = (
        "def emit(kind, log):\n"
        "    log.append('red', f'tool.{kind}', {})\n"
        "def caller(log):\n"
        "    emit('anything', log)\n"
        "def cond(log, ok):\n"
        "    log.append('red', 'gate.allow' if ok else 'gate.sneaky', {})\n"
        "def beat(log, x):\n"
        "    b = 'blue.contain' if x else 'blue.sneaky'\n"
        "    log.append('blue', b, {})\n"
        # remediation M7: the action passed as a KEYWORD, and the action read from a knowable collection
        # by SUBSCRIPT, are both caught (a bare list.append(x) is still excluded).
        "def kw(log):\n"
        "    log.append('red', action='tool.kw_sneaky', data={})\n"
        "def sub(log):\n"
        "    ACTS = ['tool.sub_sneaky']\n"
        "    log.append('red', ACTS[0], {})\n"
        "def reemit(log, event):\n"
        "    log.append('red', event['action'], {})\n"   # a dynamic re-emitter stays dynamic (not asserted)
        "def notlog(xs):\n"
        "    xs.append('tool.not_an_action')\n")          # list.append -> never an engine action
    st, pre, dyn = {}, {}, {}
    _collect(ast.parse(src), st, pre, dyn, "<selftest>")
    missing = {a for a in st if a not in known}
    assert missing == {"tool.anything", "gate.sneaky", "blue.sneaky",
                       "tool.kw_sneaky", "tool.sub_sneaky"}, (missing, st, pre, dyn)
    assert "tool.not_an_action" not in st, "a bare list.append must not be read as an engine action"
    # remediation M7: a file that cannot be parsed is reported (fail-loud), never silently skipped.
    import tempfile
    _td = Path(tempfile.mkdtemp())
    (_td / "bad").mkdir()
    (_td / "bad" / "broken.py").write_text("def x(:\n    pass\n")
    _pf = scan(dirs=["bad"], root=_td)[3]
    assert _pf and any("broken.py" in f for f in _pf), ("a syntax-error file must be reported", _pf)


def main():
    known, static, prefixes, dynamic, unclassified, uncovered, parse_failures = check()
    _guard_selftest(known)
    ok = not unclassified and not uncovered and not parse_failures
    if parse_failures:
        print("AUDITOR DRIFT — engine source files that could not be parsed (a new action they emit would "
              "be INVISIBLE to this guard — fix the file or exclude it with a reason):")
        for f in sorted(parse_failures):
            print(f"  {f}")
    if unclassified:
        print("AUDITOR DRIFT — engine emits these STATIC actions NOT in KNOWN_ACTIONS "
              "(reverify_floor would fail CLOSED on them):")
        for a in sorted(unclassified):
            print(f"  {a!r:34s} {sorted(unclassified[a])}")
    if uncovered:
        print("AUDITOR DRIFT — f-string action families with NO KNOWN_ACTIONS prefix match:")
        for p in sorted(uncovered):
            print(f"  f{p!r}... {sorted(uncovered[p])}")
    dead = sorted(a for a in known if a not in static and a not in _NON_ENGINE)
    if dead:
        ok = False
        print("DEAD KNOWN_ACTIONS rules — classified but emitted by NO engine code (delete, or list them in "
              "_NON_ENGINE with the reason):", dead)
    if ok:
        print(f"auditor_completeness ok: {len(static)} static engine actions ⊆ KNOWN_ACTIONS "
              f"({len(known)} known, 0 dead); {len(prefixes)} unexpanded f-string families; "
              f"{len(dynamic)} dynamic re-emitters (replay already-classified actions, not asserted).")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
