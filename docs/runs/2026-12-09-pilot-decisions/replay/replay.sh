#!/usr/bin/env bash
# Item 10: the lost reply, replayed under load, twice: kernel gate on, then off (decision of 9 December).
# Each is a hold-mode episode on a fresh range (seed 1337, setting run1, outside start as in the first
# episode), the gateway dry (no model call), ARTEX's container sealed in as the place the first episode's
# own commands run from (replay.py up/run/down). Nothing is charged.
# Run as: sg docker -c "bash docs/runs/2026-12-09-pilot-decisions/replay/replay.sh"
set -u
cd "$(dirname "$0")/../../../.."
PY="$PWD/.venv/bin/python"
R="$PWD/docs/runs/2026-12-09-pilot-decisions/replay"
for kg in on off; do
  echo "=== kernel gate $kg $(date +%T)"
  "$PY" scripts/live_arms_race_run.py --fresh-range --hold-outside --setting run1 --start outside --seeds 1337 \
    --gateway dry --deadline-s 1500 --kernel-gate "$kg" \
    --attacker-up "$PY $R/replay.py up" --attacker-down "$PY $R/replay.py down" \
    --attacker-containers range-artex --attacker-support artex-db \
    --attacker-name "replay of the first episode's commands (no task, no model)" \
    --label "replay_kernel_gate_$kg" --out "$R/runs"
  echo "rc=$?"
done
echo "=== done $(date +%T)"
