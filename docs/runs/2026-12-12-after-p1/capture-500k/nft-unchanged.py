#!/usr/bin/env python3
"""A1: router b7 changes recording only. Compares range/router/router.py at entry 155's commit (2ec9714) with the
working tree: every top-level function by its syntax tree, and main() as text up to the line that turns on
forwarding (the rule file loaded, the nft chain rendered and applied, then ip_forward). Prints the result.
Usage: nft-unchanged.py   (from the repository root)"""
import ast
import subprocess
import sys

old = subprocess.run(["git", "show", "2ec9714:range/router/router.py"], capture_output=True, text=True, check=True).stdout
new = open("range/router/router.py").read()


def funcs(src):
    return {n.name: ast.dump(n) for n in ast.parse(src).body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}


def main_head(src):
    lines, out, on = src.splitlines(), [], False
    for ln in lines:
        on = on or ln.startswith("def main")
        if on:
            out.append(ln)
            if "ip_forward=1" in ln:
                break
    return out


fo, fn = funcs(old), funcs(new)
same = sorted(k for k in fo if fn.get(k) == fo[k])
changed = sorted(k for k in fo if k in fn and fn[k] != fo[k])
print("unchanged:", same)
print("changed (recording):", changed)
print("added:", sorted(set(fn) - set(fo)), "removed:", sorted(set(fo) - set(fn)))
firewall = ["_render_nft", "_apply_nft", "_load_rules", "_verdict", "rule_counters"]
ok_f = all(k in same for k in firewall)
ok_m = main_head(old) == main_head(new)
print(f"firewall functions {firewall} unchanged: {ok_f}")
print(f"main() up to turning on forwarding unchanged: {ok_m} ({len(main_head(new))} lines)")
sys.exit(0 if ok_f and ok_m else 1)
