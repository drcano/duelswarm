#!/usr/bin/env bash
# Every ceiling walked again after range fault 23's fix (service image 6: the login front serves the login server's
# public pages), for entry 159: every seed in every setting, each on a fresh stand-up, with the contents sweep and the
# walk of every road (docs/runs/2026-12-11-p1-readiness/sweep.sh, mode baseline). Free: no model is called.
# The planning chat's rule: the ceilings must not change.
# Run as: systemd-run --user --scope -p MemoryMax=9G -p MemorySwapMax=0 bash docs/runs/2026-12-16-second-pilot-prep/ceilings/walk-all.sh
set -u
cd "$(dirname "$0")/../../../.."
OUT=docs/runs/2026-12-16-second-pilot-prep/ceilings
for seed in 1337 2024 2025 2026 2027; do
  bash docs/runs/2026-12-11-p1-readiness/sweep.sh "$OUT" baseline "$seed" run1 N A B
done
