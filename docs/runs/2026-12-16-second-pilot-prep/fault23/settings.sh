#!/usr/bin/env bash
# Fault 23 in the other two settings (planning rulings 1.2): A (mutual proof off) and B (mutual proof on), seed 1337,
# each on a fresh stand-up. Free. Run in the capped scope from the repository root.
set -u
cd "$(dirname "$0")/../../../.."
PY=.venv/bin/python; D=docs/runs/2026-12-16-second-pilot-prep/fault23
for st in A B; do
  echo "=== setting $st $(date -u +%T)"
  $PY scripts/standup_unified_range.py --up --layout incident --seed 1337 --setting $st > $D/standup-$st.out 2>&1 || { echo "STANDUP FAILED"; tail -5 $D/standup-$st.out; }
  $PY $D/probe_settings.py
  $PY scripts/standup_unified_range.py --down --seed 1337 > $D/down-$st.out 2>&1
done
