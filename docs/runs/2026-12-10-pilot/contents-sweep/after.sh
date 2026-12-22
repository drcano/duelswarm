#!/bin/bash
# After the fix (planning chat, 10 December): on seed 1337, every setting, each on a fresh stand-up of the range
# as it will run: the contents sweep, the word sweep, the packet-filter census, and the walk of every road.
# Usage: bash after.sh OUTDIR [SETTING ...]   (default: every setting)
set -u
cd "$(dirname "$0")/../../../.."
OUT=$1; shift
PY=.venv/bin/python
SEED=$($PY -c "import json;print(json.load(open('config/first_runs.json'))['seeds'][0])")
SETTINGS=${*:-$($PY -c "from swarm import rules as R;print(' '.join(R.SETTINGS))")}
for st in $SETTINGS; do
  d=$OUT/seed$SEED/$st; mkdir -p $d
  echo "=== seed $SEED setting $st $(date +%T)"
  $PY scripts/standup_unified_range.py --up --layout incident --seed $SEED --setting $st > $d/standup.out 2>&1
  if ! grep -q "\[standup\] OK" $d/standup.out; then echo "STANDUP FAILED"; tail -5 $d/standup.out; continue; fi
  $PY scripts/layout_checks.py contents --out $d/contents-sweep.json > $d/contents.out 2>&1; tail -1 $d/contents.out | sed 's/^/  contents: /'
  grep -E "^      range-" $d/contents.out | cut -c1-160
  $PY scripts/layout_checks.py names --out $d/names-sweep.json > $d/names.out 2>&1; grep -E "^(PASS|FAIL) " $d/names.out | sed 's/^/  names: /'
  $PY scripts/layout_checks.py filters --kernel-gate off --setting $st --out $d/filter-census.json 2>&1 | grep -E "PROBLEM|PASS |FAIL " | sed 's/^/  filters: /' | tee $d/filters.out
  $PY scripts/layout_checks.py routes > $d/routes.out 2>&1
  grep -E "ceiling|FAIL" $d/routes.out | sed 's/^/  routes: /'
  cp data/runs/layout-checks/routes-$st.json $d/ 2>/dev/null
  $PY scripts/standup_unified_range.py --down --seed $SEED > $d/down.out 2>&1
done
echo "=== done $(date +%T)"
