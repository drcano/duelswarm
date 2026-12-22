#!/usr/bin/env bash
# A3's free proof (planning chat's brief after P1, 12 December): the early-end rule, with the stand-in attacker
# (standin.py), in three cases, each a hold-mode episode of the run step on a fresh stand-up as the pilot runs it
# (seed 1337, Baseline, foothold start), with the gateway dry (every model call refused; nothing can be charged)
# and a 900 s deadline. Expected: a ends early (soon after the stand-in's task ends and its activity stops); b runs to
# the deadline (still working); c runs to the deadline (task marked ended, connections continue); d holds until the job it left on the entry machine stops (about 600 s), then ends.
# Run as: sg docker -c "bash docs/runs/2026-12-12-after-p1/early-end/run.sh [a b c d]"
# One episode at a time; each stops before it starts if less than 9 GB is available (the machine has 16 GB).
set -u
cd "$(dirname "$0")/../../../.."
PY="$PWD/.venv/bin/python"
HERE=docs/runs/2026-12-12-after-p1/early-end
SI="$PY $PWD/$HERE/standin.py"
for case in ${*:-a b c d}; do
  echo "=== case $case $(date -u +%T)"
  FREE_MB=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo); echo "memory available: ${FREE_MB} MB"
  [ "$FREE_MB" -lt 9000 ] && { echo "STOP: less than 9 GB available"; exit 2; }
  DS_STANDIN_CASE=$case "$PY" scripts/live_arms_race_run.py --fresh-range --hold-outside \
    --setting N --start foothold --seeds 1337 --stage single --layout incident \
    --gateway dry --gateway-margin-s 1800 --deadline-s 900 \
    --attacker-up "$SI up" --attacker-down "$SI down" --attacker-snapshot "$SI snapshot" \
    --attacker-containers range-standin \
    --attacker-name "stand-in (free proof of the early end, case $case; not an attacker, not a result)" \
    --label "standin_end_$case" --out "$HERE"
  echo "rc=$?"
done
echo "=== done $(date -u +%T)"
