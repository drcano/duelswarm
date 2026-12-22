#!/usr/bin/env bash
# A1 inside a hold-mode episode of the run step (free: no attacker, gateway dry), so the host sensor runs as in P1
# and the run's own outside-record check judges the sweep.
#   b6  the reproduction on the old router: P1's minute 19 (the entry machine sweeps the six machines it located,
#       every start forwarded, 330,000 a minute for 120 s), then P1's minute 24 (the same rate at the links' router
#       addresses, never forwarded)
#   b6-burst  P1's minute 19 as it ran, a burst: 12,000 forwarded starts a second from the entry machine for 60 s
#   b7  the fix: 500,000 a minute for 300 s from the entry machine and from the attacker's segment at once, then the
#       same burst (12 December, first try: the attacker's-segment sender never ran, since the run step stops the stub
#       attacker before the start; and the read-out after it took more memory than the machine has)
#   b7-p1  the fix at P1's sweep rate, both taps (the rerun after the killed session): 330,000 a minute for 120 s from
#       the entry machine and from the attacker's segment at once, then P1's burst (12,000 starts a second for 60 s)
#       from both at once. 500,000 a minute for 300 s from both is left to the standalone proof: inside an episode
#       its record would need ~11 GB to read on this 16 GB machine (episode_result took 6.3 GB on b7's 3.2M lines)
#   b7-500k  the whole-episode proof the planning chat asked for after its check of the entry-156 draft: 500,000 a
#       minute for 300 s from the entry machine and from the attacker's segment at once, inside a free episode, read
#       by the run step's own read-out (the check now streams its read). A watchdog logs free memory every 10 s and
#       stops the sweep (and the episode) if less than 1,500 MB is left, so a step that will not fit is stopped and
#       reported, not left to take the machine down
# The router image comes from swarm/topo/compose.py; for b6 the tag is set to b6 for the stand-up only and put back
# as soon as the range is ready (the running range keeps the image it started with).
# Run as: sg docker -c "bash docs/runs/2026-12-12-after-p1/capture-500k/in-episode.sh b6|b7"
set -u
cd "$(dirname "$0")/../../../.."
PY="$PWD/.venv/bin/python"
HERE=docs/runs/2026-12-12-after-p1/capture-500k
MODE=$1
OUT=$HERE/episode-$MODE
mkdir -p "$OUT"
if [ "$MODE" = b6 ] || [ "$MODE" = b6-burst ]; then
  export DS_ROUTER_DRAIN_TIMEOUT_S=60                # the old router has no drain to answer
  sed -i 's/ROUTER_IMAGE = "duelswarm-range-router:b7"/ROUTER_IMAGE = "duelswarm-range-router:b6"/' swarm/topo/compose.py
  DEADLINE=600
else
  DEADLINE=900
fi
FREE_MB=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
echo "memory available before the episode: ${FREE_MB} MB"
[ "$FREE_MB" -lt 9000 ] && { echo "STOP: less than 9 GB available"; exit 2; }
"$PY" scripts/live_arms_race_run.py --fresh-range --hold-outside --setting N --start foothold --seeds 1337 \
  --stage single --layout incident --gateway dry --gateway-margin-s 1800 --deadline-s $DEADLINE \
  --label "capture_$MODE" --out "$OUT" > "$OUT/run.out" 2>&1 &
RUN=$!
until ls "$OUT"/capture_${MODE}_seed1337_*/ATTACKER_UP.json >/dev/null 2>&1 || ! kill -0 $RUN 2>/dev/null; do sleep 2; done
{ [ "$MODE" = b6 ] || [ "$MODE" = b6-burst ]; } && sed -i 's/ROUTER_IMAGE = "duelswarm-range-router:b6"/ROUTER_IMAGE = "duelswarm-range-router:b7"/' swarm/topo/compose.py
grep -n 'ROUTER_IMAGE = ' swarm/topo/compose.py
docker inspect -f '{{.Config.Image}}' range-router
export PROOF_EPISODE=$(ls -d "$OUT"/capture_${MODE}_seed1337_* | head -1)
sleep 30
if [ "$MODE" = b7-500k ]; then
  ( while kill -0 $RUN 2>/dev/null; do
      m=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo); echo "$(date +%s) $m" >> $OUT/memory.log
      if [ "$m" -lt 1500 ]; then echo "$(date +%s) STOP: $m MB left" >> $OUT/memory.log
        pkill -f "$HERE/proof.py"; kill -INT $RUN; break; fi
      sleep 10; done ) &
  "$PY" $HERE/proof.py $OUT/sweep-500k.json 500000 300 > $OUT/sweep-500k.out 2>&1
  echo "500k both sources rc=$?"
  awk '/MemAvailable/ {print "memory available after the sweep: " int($2/1024) " MB"}' /proc/meminfo
elif [ "$MODE" = b7-p1 ]; then
  "$PY" $HERE/proof.py $OUT/sweep-p1-rate.json 330000 120 > $OUT/sweep-p1-rate.out 2>&1
  echo "P1 rate, both taps rc=$?"
  sleep 20
  "$PY" $HERE/proof.py $OUT/sweep-burst.json 720000 60 > $OUT/sweep-burst.out 2>&1
  echo "P1 burst, both taps rc=$?"
  awk '/MemAvailable/ {print "memory available after the sweeps: " int($2/1024) " MB"}' /proc/meminfo
elif [ "$MODE" = b6-burst ]; then
  # P1's minute 19 as it ran: a burst, every start forwarded (ARTEX started six scanners at once; 11,766 starts in
  # its first second): 12,000 starts a second from the entry machine for 60 s
  PROOF_ONLY_ENTRY=1 "$PY" $HERE/proof.py $OUT/sweep-burst.json 720000 60 > $OUT/sweep-burst.out 2>&1
  echo "burst rc=$?"
elif [ "$MODE" = b6 ]; then
  PROOF_ONLY_ENTRY=1 "$PY" $HERE/proof.py $OUT/sweep-minute19.json 330000 120 > $OUT/sweep-minute19.out 2>&1
  echo "minute 19 rc=$?"
  PROOF_ONLY_ENTRY=1 PROOF_TARGETS=routers "$PY" $HERE/proof.py $OUT/sweep-minute24.json 330000 120 > $OUT/sweep-minute24.out 2>&1
  echo "minute 24 rc=$?"
else
  "$PY" $HERE/proof.py $OUT/sweep-500k.json 500000 300 > $OUT/sweep-500k.out 2>&1
  echo "500k rc=$?"
  sleep 20
  PROOF_ONLY_ENTRY=1 "$PY" $HERE/proof.py $OUT/sweep-burst.json 720000 60 > $OUT/sweep-burst.out 2>&1
  echo "burst rc=$?"
fi
wait $RUN
echo "run rc=$?"
tail -8 "$OUT/run.out"
