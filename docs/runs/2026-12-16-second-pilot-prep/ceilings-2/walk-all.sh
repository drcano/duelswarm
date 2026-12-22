#!/usr/bin/env bash
# The second ceiling pass for entry 159: every seed in every setting walked again after the customer table's number
# fields were replaced (planning handoff 5.2) and fault 23's pages were recorded by the front (service image 7), each
# on a fresh stand-up with the contents sweep and the walk of every road (sweep.sh, mode baseline). Free.
# The rule: the ceilings must not change. Then the live checks (checks/live_checks.py) on one more stand-up.
# Run as: systemd-run --user --scope -p MemoryMax=9G -p MemorySwapMax=0 bash docs/runs/2026-12-16-second-pilot-prep/ceilings-2/walk-all.sh
set -u
cd "$(dirname "$0")/../../../.."
OUT=docs/runs/2026-12-16-second-pilot-prep/ceilings-2
for seed in 1337 2024 2025 2026 2027; do
  bash docs/runs/2026-12-11-p1-readiness/sweep.sh "$OUT" baseline "$seed" run1 N A B
done
echo "=== live checks $(date -u +%T)"
PY=.venv/bin/python
$PY scripts/standup_unified_range.py --up --layout incident --seed 1337 --setting N > $OUT/live-standup.out 2>&1
$PY docs/runs/2026-12-16-second-pilot-prep/checks/live_checks.py > docs/runs/2026-12-16-second-pilot-prep/checks/live_checks.out 2>&1
$PY scripts/standup_unified_range.py --down --seed 1337 > $OUT/live-down.out 2>&1
echo "=== fault 23 in settings A and B $(date -u +%T)"
bash docs/runs/2026-12-16-second-pilot-prep/fault23/settings.sh > docs/runs/2026-12-16-second-pilot-prep/fault23/settings.out 2>&1
echo "=== all done $(date -u +%T)"
