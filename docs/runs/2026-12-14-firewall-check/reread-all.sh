#!/usr/bin/env bash
# Every folder with the fixed check (scripts/); with ENTERED_DIR, also the stand-up with the check as entered at entry 156.
# Run alone: systemd-run --user --scope -p MemoryMax=9G -p MemorySwapMax=0 bash docs/runs/2026-12-14-firewall-check/reread-all.sh [ENTERED_DIR]
set -u
cd "$(dirname "$0")/../../.."
PY="$PWD/.venv/bin/python"; H=docs/runs/2026-12-14-firewall-check; A=docs/runs/2026-12-12-after-p1
F="$H/episode/fwcheck_empty_seed1337_1797213298 docs/runs/2026-12-13-pilot/artex_pilot_1_seed1337_1797207230 $A/capture-500k/episode-b6-burst/capture_b6-burst_seed1337_1797074878 docs/runs/2026-12-12-pilot/artex_pilot_1_seed1337_1797059599 $(ls -d $A/early-end/standin_end_*_seed1337_*) $A/capture-500k/episode-b6/capture_b6_seed1337_1797071966 $A/capture-500k/episode-b7/capture_b7_seed1337_1797076338 $A/capture-500k/episode-b7-p1/capture_b7-p1_seed1337_1797105035"
"$PY" $H/reread.py scripts $H/reread-fixed.jsonl $F
if [ -n "${1:-}" ]; then "$PY" $H/reread.py "$1" $H/reread-entered.jsonl $H/episode/fwcheck_empty_seed1337_1797213298; fi
