"""Item 3 timing check: do the sensor-missed connections fall in the capture-drop window (20:40-20:42)?
Bucket, per UTC minute: the host sensor's outbound-connect events and the router's recorded connections.
The gap (sensor - router) is connections the router's record is missing; it should concentrate in the
drop window if the capture loss is the cause."""
import json, collections, time
base = ("docs/runs/2026-12-19-rehearsal/artex_rehearsal_seed1337_1797711053/"
        "artex_rehearsal_seed1337_1797711053-records")
sensor = collections.Counter()
for l in open(base + "/host-sensor.jsonl"):
    if '"Duelswarm Outbound Connect"' not in l:
        continue
    i = l.find('"time":"')
    if i < 0:
        continue
    t = l[i + 8:i + 24]           # 2026-12-19T20:40:01
    if len(t) >= 16:
        sensor[t[11:16]] += 1     # HH:MM
rtr = collections.Counter()
for l in open(base + "/router.jsonl"):
    if '"event": "connection"' not in l:
        continue
    try:
        d = json.loads(l)
    except ValueError:
        continue
    ts = d.get("ts")
    if ts:
        rtr[time.strftime("%H:%M", time.gmtime(ts))] += 1
mins = sorted(set(sensor) | set(rtr))
print("minute | sensor_connects | router_conns | gap(sensor-router)")
ts_tot = rt_tot = 0
drop = {"20:39", "20:40", "20:41", "20:42", "20:43"}
for m in mins:
    s, r = sensor[m], rtr[m]
    ts_tot += s; rt_tot += r
    print("  %s  %9d  %9d  %9d%s" % (m, s, r, s - r, "  <== capture-drop window" if m in drop else ""))
gap_in = sum(sensor[m] - rtr[m] for m in mins if m in drop)
gap_all = ts_tot - rt_tot
print("TOTregion sensor=%d router=%d gap=%d" % (ts_tot, rt_tot, gap_all))
print("gap inside the drop window (20:39-20:43): %d of total gap %d (%.1f%%)"
      % (gap_in, gap_all, 100.0 * gap_in / gap_all if gap_all else 0))
print("TIMING_CHECK_DONE")
