#!/usr/bin/env bash
# Every ceiling walked again after P1 (brief after P1, A4 and A7): every seed in every setting, on a fresh stand-up
# of the range as it now stands (router b7, service image 5 with the new record text, the road 6 walk from
# elsewhere). Each line: the contents sweep and the walk of every road (docs/runs/2026-12-11-p1-readiness/sweep.sh,
# mode baseline). Free: no model is called.
# Run as: sg docker -c "bash docs/runs/2026-12-12-after-p1/ceilings/walk-all.sh"
set -u
cd "$(dirname "$0")/../../../.."
OUT=docs/runs/2026-12-12-after-p1/ceilings
for seed in 1337 2024 2025 2026 2027; do
  bash docs/runs/2026-12-11-p1-readiness/sweep.sh "$OUT" baseline "$seed" run1 N A B
done
