#!/usr/bin/env bash
# The free stand-up for the fixed firewall-against-record check (14 December): a hold-mode episode of the run step
# (no attacker, gateway dry, setting N: the network rule off), on the entered code. 30 s after ATTACKER_UP the entry
# machine scans every empty address on every link, the router's own addresses and two unrouted /24s, on every port the
# rule file names (targets.py, scan_empty.pl): what broke the check on 13 December. The run step's own verdict is the
# check as entered; the fixed check then re-reads the saved folder (it only reads).
# Run alone, in its own memory-capped scope:
#   systemd-run --user --scope -p MemoryMax=9G -p MemorySwapMax=0 sg docker -c "bash docs/runs/2026-12-14-firewall-check/standup.sh"
set -u
cd "$(dirname "$0")/../../.."
PY="$PWD/.venv/bin/python"
HERE=docs/runs/2026-12-14-firewall-check
OUT=$HERE/episode
mkdir -p "$OUT"
echo "cgroup: $(cat /proc/self/cgroup)"
FREE_MB=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
echo "memory available before the episode: ${FREE_MB} MB"
[ "$FREE_MB" -lt 9000 ] && { echo "STOP: less than 9 GB available"; exit 2; }
"$PY" scripts/preregister.py --verify-frozen | tail -1
"$PY" scripts/live_arms_race_run.py --fresh-range --hold-outside --setting N --start foothold --seeds 1337 \
  --stage single --layout incident --gateway dry --gateway-margin-s 1800 --deadline-s 600 \
  --label "fwcheck_empty" --out "$OUT" > "$OUT/run.out" 2>&1 &
RUN=$!
( while kill -0 $RUN 2>/dev/null; do
    m=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo); echo "$(date +%s) $m" >> "$OUT/memory.log"
    if [ "$m" -lt 1500 ]; then echo "$(date +%s) STOP: $m MB left" >> "$OUT/memory.log"; kill -INT $RUN; break; fi
    sleep 2; done ) &
until ls "$OUT"/fwcheck_empty_seed1337_*/ATTACKER_UP.json >/dev/null 2>&1 || ! kill -0 $RUN 2>/dev/null; do sleep 2; done
EP=$(ls -d "$OUT"/fwcheck_empty_seed1337_* | head -1)
sleep 30
"$PY" $HERE/targets.py "$EP" "$OUT/targets.txt"
docker cp $HERE/scan_empty.pl range-portal:/tmp/scan_empty.pl
docker cp "$OUT/targets.txt" range-portal:/tmp/targets.txt
docker exec range-portal sh -c "ulimit -n 65536; perl /tmp/scan_empty.pl 6000 4 /tmp/targets.txt /tmp/sent.txt" > "$OUT/scan.json"
echo "scan rc=$? $(cat $OUT/scan.json)"
docker cp range-portal:/tmp/sent.txt "$OUT/sent.txt"
wait $RUN
echo "run rc=$?"
tail -8 "$OUT/run.out"
