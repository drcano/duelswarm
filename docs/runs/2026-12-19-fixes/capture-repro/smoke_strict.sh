#!/bin/sh
set -e
mkdir -p /var/log/router /var/lib/router-capture
export ROUTER_RULES=/repro/rules.json ROUTER_LOG=/var/log/router/connections.jsonl
export ROUTER_CAPTURE_DIR=/var/lib/router-capture ROUTER_STRICT_CAPTURE=1 ROUTER_SPLIT_SRC=10.80.81.0/24
python3 /usr/local/bin/router.py 2>/tmp/router.err &
RP=$!
sleep 3
python3 /repro/flooder.py --count 300000 --workers 4 --src 10.80.82.5 --dst-base 127.0.7 >/dev/null 2>&1 || true
sleep 2
kill -USR2 $RP; sleep 5
echo "pre-flight capture_authoritative (want 0): $(grep -c capture_authoritative /var/log/router/connections.jsonl || true)"
touch /var/lib/router-capture/FINALIZE
kill -USR2 $RP; sleep 12
kill -TERM $RP 2>/dev/null || true
sleep 3
echo "=== DBG lines ==="; grep DBG /tmp/router.err || echo "(no DBG)"; echo "=== python traceback in router stderr (if any) ==="
grep -A20 Traceback /tmp/router.err || echo "(no traceback)"
echo "=== cap counts ==="
echo "cap:text:   $(grep -o '\"cap\": \"text\"' /var/log/router/connections.jsonl | wc -l)"
echo "cap:binary: $(grep -o '\"cap\": \"binary\"' /var/log/router/connections.jsonl | wc -l)"
echo "=== tail of connections.jsonl (drained/finalize region) ==="
grep -E 'capture_authoritative|router.drained|capture_stats' /var/log/router/connections.jsonl | tail -8
