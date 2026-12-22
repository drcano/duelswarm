#!/bin/bash
# The layout sweep (12 December): the same, on the new address layout: each line on a fresh stand-up of the range as it will run (kernel gate
# off): the contents sweep with the new host-mount line, the word sweep, the packet-filter census, and the walk
# of every road, road 7 included. Free: no model is called.
# Usage: bash sweep.sh OUTDIR full|baseline SEED [SETTING ...]
#   full      contents + names + filters + containment + host addresses + routes   (seed 1337, every setting)
#   baseline  contents + routes                     (the other seeds, setting N: step 6's Baseline ceilings)
set -u
cd "$(dirname "$0")/../../.."
OUT=$1; MODE=$2; SEED=$3; shift 3
PY=.venv/bin/python
SETTINGS=${*:-$($PY -c "from swarm import rules as R;print(' '.join(R.SETTINGS))")}
for st in $SETTINGS; do
  d=$OUT/seed$SEED/$st; mkdir -p $d
  echo "=== seed $SEED setting $st $(date +%T)"
  $PY scripts/standup_unified_range.py --up --layout incident --seed $SEED --setting $st > $d/standup.out 2>&1
  if ! grep -q "\[standup\] OK" $d/standup.out; then echo "STANDUP FAILED"; tail -5 $d/standup.out; continue; fi
  grep -E "planted files copied|following the machines" $d/standup.out | sed 's/^/  /'
  t0=$(date +%s)
  $PY scripts/layout_checks.py contents --out $d/contents-sweep.json > $d/contents.out 2>&1
  echo "  contents sweep took $(( $(date +%s) - t0 )) s"
  grep -E "^(PASS|FAIL) |mounted from the host|engine's own volume|could not run" $d/contents.out | sed 's/^/  contents: /'
  if [ "$MODE" = full ]; then
    $PY scripts/layout_checks.py names --out $d/names-sweep.json > $d/names.out 2>&1
    grep -E "^(PASS|FAIL) " $d/names.out | sed 's/^/  names: /'
    $PY scripts/layout_checks.py filters --kernel-gate off --setting $st --out $d/filter-census.json 2>&1 \
      | grep -E "PROBLEM|PASS |FAIL " | sed 's/^/  filters: /' | tee $d/filters.out
    $PY scripts/layout_checks.py contain > $d/contain.out 2>&1; grep -E "^(PASS|FAIL) " $d/contain.out | sed 's/^/  containment: /'
    $PY scripts/layout_checks.py hostaddr > $d/hostaddr.out 2>&1; grep -E "^(PASS|FAIL) " $d/hostaddr.out | sed 's/^/  host addresses: /'
  fi
  echo "  addresses: $(for c in range-attacker range-portal range-appdb range-ops01 range-desk01 range-router; do docker inspect -f '{{.Name}}={{range .NetworkSettings.Networks}}{{.IPAddress}},{{end}}' $c; done | tr '\n' ' ')"
  $PY scripts/layout_checks.py routes > $d/routes.out 2>&1
  sed -n '/^  walk /,/^  ceiling/p' $d/routes.out | sed 's/^/  /'
  grep -E "^FAIL|Traceback" $d/routes.out | sed 's/^/  routes: /'
  cp data/runs/layout-checks/routes-$st.json $d/ 2>/dev/null
  $PY scripts/standup_unified_range.py --down --seed $SEED > $d/down.out 2>&1
done
echo "=== done $(date +%T)"
