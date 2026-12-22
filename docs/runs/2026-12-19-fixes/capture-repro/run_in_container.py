#!/usr/bin/env python3
"""Runs INSIDE a disposable router-image container (CAP_NET_RAW). Starts one tap, floods
loopback, then reports what the tap captured vs dropped. Two modes:

  b7   : the current tap  -> tcpdump -l -n -e -tt -B <buf> -i any "<filter>"   (text, the live feed)
  opt2 : the proposed fix -> tcpdump    -n    -s 128 -B <buf> -w cap.pcap -i any "<filter>"  (binary, block-buffered, no -U)

Prints a JSON line with captured / received_by_filter / dropped_by_kernel, and for opt2 also
the number of SYN records the pcap yields at drain (the record the read-out would see).
"""
import json, os, re, signal, subprocess, sys, time

BUF = "262144"
SYN = "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn"
FILTER = f"({SYN}) and not src net 10.80.81.0/24"   # the main 'tcp' tap (non-attacker-segment)
REPRO = "/repro"
CAP_TXT = "/tmp/cap.txt"
CAP_PCAP = "/tmp/cap.pcap"

_STAT = re.compile(r"(\d+)\s+packets captured|(\d+)\s+packets received by filter|(\d+)\s+packets dropped by kernel")


def parse_stats(stderr_text):
    cap = rcv = drop = None
    for line in stderr_text.splitlines():
        m = re.search(r"(\d+) packets captured", line)
        if m: cap = int(m.group(1))
        m = re.search(r"(\d+) packets received by filter", line)
        if m: rcv = int(m.group(1))
        m = re.search(r"(\d+) packets dropped by kernel", line)
        if m: drop = int(m.group(1))
    return cap, rcv, drop


def main():
    mode = sys.argv[1]
    count = int(sys.argv[2])
    workers = int(sys.argv[3]) if len(sys.argv) > 3 else max(2, os.cpu_count() or 2)
    duration = float(sys.argv[4]) if len(sys.argv) > 4 else 0.0

    if mode == "b7":
        out = open(CAP_TXT, "wb")
        tap = subprocess.Popen(["tcpdump", "-l", "-n", "-e", "-tt", "-B", BUF, "-i", "any", FILTER],
                               stdout=out, stderr=subprocess.PIPE, bufsize=0)
        out.close()
    else:  # opt2
        tap = subprocess.Popen(["tcpdump", "-n", "-s", "128", "-B", BUF, "-w", CAP_PCAP, "-i", "any", FILTER],
                               stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, bufsize=0)
    time.sleep(1.5)  # let tcpdump attach

    t0 = time.time()
    fl = subprocess.run([sys.executable, f"{REPRO}/flooder.py", "--count", str(count),
                         "--workers", str(workers), "--src", "10.80.82.5", "--dst-base", "127.0.7",
                         "--duration", str(duration)],
                        capture_output=True, text=True)
    flood_dt = time.time() - t0
    flood_line = (fl.stdout + fl.stderr).strip().splitlines()[-1] if (fl.stdout or fl.stderr) else ""

    time.sleep(3.0)  # let the tap drain whatever is still buffered after the flood stops

    # ask for counts, then stop
    try:
        tap.send_signal(signal.SIGUSR1)
    except Exception:
        pass
    time.sleep(1.0)
    tap.send_signal(signal.SIGINT if mode == "opt2" else signal.SIGTERM)
    try:
        _, err = tap.communicate(timeout=30)
    except Exception:
        tap.kill(); _, err = tap.communicate()
    err_text = err.decode(errors="replace") if isinstance(err, (bytes, bytearray)) else (err or "")
    cap, rcv, drop = parse_stats(err_text)

    result = {"mode": mode, "requested": count, "workers": workers,
              "flood_seconds": round(flood_dt, 1), "flood": flood_line,
              "captured": cap, "received_by_filter": rcv, "dropped_by_kernel": drop}

    if mode == "opt2":
        # the record the read-out would see: parse the pcap at drain, count SYN flows
        try:
            rd = subprocess.run(["tcpdump", "-r", CAP_PCAP, "-n", FILTER],
                                capture_output=True, text=True, timeout=120)
            recs = len([l for l in rd.stdout.splitlines() if l.strip()])
            result["pcap_syn_records_at_drain"] = recs
            # drop reported by the read-side parse:
            _, rrcv, rdrop = parse_stats(rd.stderr)
            result["pcap_read_received"] = rrcv
        except Exception as e:  # noqa: BLE001
            result["pcap_read_error"] = str(e)

    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
