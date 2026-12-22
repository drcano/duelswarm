#!/bin/sh
set -e
FLT="(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) and not src net 10.80.81.0/24"
tcpdump -n -s 128 -B 262144 -w /out/t.pcap -i any "$FLT" >/dev/null 2>/tmp/cap.err &
CP=$!
sleep 1
python3 /repro/flooder.py --count 200000 --workers 4 --src 10.80.82.5 --dst-base 127.0.7 >/dev/null 2>&1 || true
sleep 2
kill -INT $CP; wait $CP 2>/dev/null || true
echo "pcap size: $(wc -c < /out/t.pcap)"
echo "=== render command, timed, first line + count ==="
timeout 30 sh -c 'tcpdump -r /out/t.pcap -l -n -e -tt "'"$FLT"'" 2>/tmp/rd.err | tee /out/rendered.txt | head -1'
echo "rendered line count: $(wc -l < /out/rendered.txt 2>/dev/null || echo FAILED)"
echo "exit/timeout rc: $?"
echo "=== render stderr ==="; cat /tmp/rd.err 2>/dev/null | head -3
