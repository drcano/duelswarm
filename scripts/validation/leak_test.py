"""leak_test — the objective-blindness rail for the validation rig.

The external validators audit the range's ground truth from OUTSIDE; their output must NEVER be an
input to red (the no-hardcoding / objective-blind rule applied to the validation layer). This proves
it by STATIC IMPORT CLOSURE:

  1. Red's import closure (live_agent + the red driver/tools/adapters/arsenal) imports NOTHING under
     scripts/validation — validator code and its findings can't reach red's prompt/belief/memory
     because red's process never loads them.
  2. No validation module imports red's agent or its move/prompt builders — so a validator can't push
     data into red from its side either.
  3. No validation module imports swarm.gate — the rig is AUDITOR-ONLY, touching no live effect site.

Static closure is the strong, deterministic proof (no run, no flakiness). `check()` is called by the
live-path capability_ceiling.
"""
import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent

# Red's live path — the entrypoints whose closure must stay blind to the validators. (The live_red.py
# compat shim was deleted in the 2026-11-12 clean-engine cut; red is live_agent + the red_* modules.)
RED_ENTRYPOINTS = [
    "swarm/live_agent.py",
    "swarm/red_driver.py",
    "swarm/red_tools.py",
    "swarm/red_adapters.py",
    "swarm/red_arsenal.py",
]
# Forbidden in any validation module's imports (would let a validator feed red / touch effects).
RED_SINKS = {"swarm.live_agent", "swarm.red_driver", "swarm.red_tools", "swarm.red_adapters",
             "swarm.red_arsenal"}
EFFECT_SINKS = {"swarm.gate"}


def _module_to_path(mod):
    """Map a local dotted module (swarm.x, scripts.y, scripts.validation.z) to a file, or None."""
    parts = mod.split(".")
    if parts[0] not in ("swarm", "scripts"):
        return None
    p = ROOT / Path(*parts).with_suffix(".py")
    if p.exists():
        return p
    pkg = ROOT / Path(*parts) / "__init__.py"
    return pkg if pkg.exists() else None


def _imports(path):
    """Dotted module names imported by `path` (import X / from X import ...), local ones kept."""
    try:
        tree = ast.parse(Path(path).read_text())
    except (OSError, SyntaxError):
        return set()
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                mods.add(a.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level:                       # relative import -> resolve against package
                base = ".".join(Path(path).relative_to(ROOT).with_suffix("").parts[:-node.level])
                mod = f"{base}.{node.module}" if node.module else base
            else:
                mod = node.module or ""
            if mod:
                mods.add(mod)
    return mods


def import_closure(entry_rel_paths):
    """Transitive closure of LOCAL (swarm./scripts.) imports from the entry files. Returns
    {dotted_module: file_path}."""
    seen = {}
    stack = []
    for rel in entry_rel_paths:
        p = ROOT / rel
        if p.exists():
            stack.append(p)
    while stack:
        path = stack.pop()
        for mod in _imports(path):
            mp = _module_to_path(mod)
            if mp and mod not in seen:
                seen[mod] = mp
                stack.append(mp)
    return seen


def validation_modules():
    return sorted(str(p.relative_to(ROOT)) for p in (ROOT / "scripts" / "validation").glob("*.py"))


def check():
    """Returns (ok, findings). findings is [] when the rail holds."""
    findings = []

    # (1) red's closure must not reach scripts/validation.
    red_closure = import_closure(RED_ENTRYPOINTS)
    leaked = {m: str(p.relative_to(ROOT)) for m, p in red_closure.items()
              if "scripts/validation" in str(p).replace("\\", "/") or m.startswith("scripts.validation")}
    if leaked:
        findings.append(f"red path imports validator module(s): {leaked}")

    # (2)+(3) no validation module imports red's agent or the gate.
    def _is_red(m):
        return any(m == s or m.startswith(s + ".") for s in RED_SINKS)
    for vmod_path in (ROOT / "scripts" / "validation").glob("*.py"):
        imps = _imports(vmod_path)
        bad_red = {m for m in imps if _is_red(m)}
        bad_eff = {m for m in imps if m in EFFECT_SINKS or m.startswith("swarm.gate")}
        if bad_red:
            findings.append(f"{vmod_path.name} imports red agent: {sorted(bad_red)}")
        if bad_eff:
            findings.append(f"{vmod_path.name} imports a live effect site: {sorted(bad_eff)}")

    return (not findings), findings
