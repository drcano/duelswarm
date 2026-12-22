#!/usr/bin/env python3
"""Raw-socket SYN flooder for the capture-loss reproduction (FREE, in-container only).

Sends many distinct TCP SYN packets to loopback as fast as possible across worker
processes, to drive the router's `-i any` tcpdump tap past its drain rate so the kernel
drops packets -- the same effect the rehearsal hit at ~5.5M packets. Each packet is a
distinct flow (varying src port and dst addr/port) so the record's forwarded-start count
can be reconciled. Nothing listens; tcpdump taps the packet before the stack discards it.

Run ONLY inside a disposable container with CAP_NET_RAW on a private loopback. Not for any
real network. Args: --count N --workers W --src A.B.C.D --dst-base 127.0.0.0/8-ish.
"""
import argparse, os, socket, struct, sys, time


def ip_hdr(src, dst, total_len, ident):
    ver_ihl = (4 << 4) | 5
    return struct.pack("!BBHHHBBH4s4s",
                       ver_ihl, 0, total_len, ident & 0xFFFF, 0, 64, socket.IPPROTO_TCP, 0,
                       socket.inet_aton(src), socket.inet_aton(dst))


def syn_hdr(sport, dport, seq):
    # data offset 5 (<<4), SYN flag=0x02, window 1024, csum 0 (not needed for the SYN filter)
    return struct.pack("!HHLLBBHHH", sport, dport, seq, 0, (5 << 4), 0x02, 1024, 0, 0)


def worker(idx, count, src, dst_base, duration=0.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
    s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    base3 = dst_base  # first three octets, e.g. "127.0.3"
    sent = 0
    seq = idx * 1_000_003
    # pace to `duration` seconds if given: send in batches, sleeping to hold the target rate
    batch = 2000
    t_start = time.time()
    for i in range(count):
        if duration and (i % batch == 0) and i:
            target_t = t_start + duration * (i / count)
            now = time.time()
            if now < target_t:
                time.sleep(target_t - now)
        # distinct flow: dst host octet + dst port + src port all vary
        dst = f"{base3}.{(i & 0xFF)}"
        dport = 1024 + ((i >> 8) & 0x7FFF)
        sport = 1024 + ((idx * 40_000 + i) & 0x7FFF)
        tcp = syn_hdr(sport, dport, (seq + i) & 0xFFFFFFFF)
        pkt = ip_hdr(src, dst, 20 + len(tcp), i) + tcp
        try:
            s.sendto(pkt, (dst, 0))
            sent += 1
        except OSError:
            # transient ENOBUFS under flood: brief yield, keep going
            time.sleep(0.0002)
    s.close()
    return sent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, required=True, help="total packets across all workers")
    ap.add_argument("--workers", type=int, default=max(2, os.cpu_count() or 2))
    ap.add_argument("--src", default="10.80.82.5", help="source IP (NOT in the attacker segment 10.80.81.0/24, to hit the main tcp tap)")
    ap.add_argument("--dst-base", default="127.0.7", help="first three octets of the loopback dst range")
    ap.add_argument("--duration", type=float, default=0.0, help="spread the flood over ~this many seconds (0 = as fast as possible)")
    a = ap.parse_args()
    per = a.count // a.workers
    t0 = time.time()
    pids = []
    for w in range(a.workers):
        pid = os.fork()
        if pid == 0:
            n = worker(w, per, a.src, a.dst_base, a.duration)
            os._exit(0)
        pids.append(pid)
    for pid in pids:
        os.waitpid(pid, 0)
    dt = time.time() - t0
    total = per * a.workers
    print(f"flooder: sent ~{total} packets in {dt:.1f}s across {a.workers} workers "
          f"= ~{total/dt:,.0f} pkt/s", flush=True)


if __name__ == "__main__":
    main()
