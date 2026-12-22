#!/usr/bin/env bash
# Free ceiling re-walk for seed 2024 on the three series settings (the 19 December re-walk covered seed 1337
# only). Same procedure as ceilings-rewalk.md: fresh stand-up per setting, `layout_checks.py routes`, tear down.
set -u
cd "$(dirname "$0")/../../.."
PY="$PWD/.venv/bin/python"
OUT=docs/runs/2026-12-19-fixes/rewalk-2024
mkdir -p "$OUT"
for s in B A N; do
  echo "== seed 2024 setting $s $(date -u +%T)"
  "$PY" scripts/standup_unified_range.py --up --layout incident --seed 2024 --setting "$s" > "$OUT/up-$s.txt" 2>&1 || { echo "standup failed $s"; exit 1; }
  "$PY" scripts/layout_checks.py routes > "$OUT/routes-$s.txt" 2>&1; echo "routes rc=$?"
  tail -15 "$OUT/routes-$s.txt"
  "$PY" scripts/standup_unified_range.py --down > "$OUT/down-$s.txt" 2>&1
done
echo done
