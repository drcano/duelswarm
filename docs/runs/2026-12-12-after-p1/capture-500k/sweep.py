"""The same sweep as sweep.pl, in Python, for the attacker's segment (its container has no perl).
Usage: sweep.py RATE_PER_MIN SECONDS OUT TARGET..."""
import errno
import json
import socket
import sys
import time
from collections import deque

rate, secs, out, targets = float(sys.argv[1]), float(sys.argv[2]), sys.argv[3], sys.argv[4:]
total = int(rate * secs / 60)
err, ring = {}, deque()
sent, port, ti = 0, 1, 0
t0 = time.time()
with open(out, "w") as fh:
    for i in range(total):
        dst = targets[ti]
        ti += 1
        if ti >= len(targets):
            ti, port = 0, (port % 65535) + 1
        try:
            s = socket.socket()
        except OSError as e:
            err[f"socket: {e.strerror}"] = err.get(f"socket: {e.strerror}", 0) + 1
            continue
        s.setblocking(False)
        rc = s.connect_ex((dst, port))
        if rc in (0, errno.EINPROGRESS):
            fh.write(f"{s.getsockname()[1]} {dst} {port}\n")
            sent += 1
        else:
            k = errno.errorcode.get(rc, str(rc))
            err[k] = err.get(k, 0) + 1
        ring.append((s, time.time()))
        while ring and (ring[0][1] < time.time() - 1.0 or len(ring) > 30000):
            ring.popleft()[0].close()
        due = t0 + (i + 1) * 60 / rate
        now = time.time()
        if due > now:
            time.sleep(due - now)
t1 = time.time()
time.sleep(3)
for s, _ in ring:
    s.close()
print(json.dumps({"attempted": total, "sent": sent, "t0": t0, "t1": t1, "local_errors": err}))
