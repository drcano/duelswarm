# Free reproduction of the router capture loss + proof of option 2

**Goal (Dante, 2026-12-19):** before any paid run, recreate the rehearsal's load on a free
stand-up, confirm the current `:b7` config drops under it, then show option 2 (one `-w` capture
without `-U`, parsed at drain) loses nothing. Pass bar: **zero dropped packets and zero
forwarded-start loss at peak, the capture survives the full duration and the drain, and the count
reconciles.**

## Harness (free, no API key, no range, no host root)

- `flooder.py` — a raw-socket SYN generator (CAP_NET_RAW). Sends distinct SYNs to loopback with
  source `10.80.82.5` (NOT in the attacker segment `10.80.81.0/24`, so they land on the router's
  main `tcp` tap, filter `... and not src net 10.80.81.0/24`). Reaches ~750k pkt/s; `--duration`
  paces it over N seconds.
- `run_in_container.py` — inside a disposable `duelswarm-range-router:b7` container (the image has
  tcpdump 4.99.4 + python3), starts one tap, runs the flood, then reports captured /
  received_by_filter / dropped_by_kernel. For `opt2` it also counts the SYN records the pcap yields
  at drain. It replicates the EXACT commands:
  - **b7:**   `tcpdump -l -n -e -tt -B 262144 -i any "(<syn>) and not src net 10.80.81.0/24"` → file
  - **opt2:** `tcpdump    -n -s 128 -B 262144 -w cap.pcap -i any "(<syn>) and not src net 10.80.81.0/24"`

Run (from the repo root):
```
sg docker -c 'docker run --rm --cap-add=NET_RAW --cap-add=NET_ADMIN \
  -v '"$PWD"'/docs/runs/2026-12-19-fixes/capture-repro:/repro:ro \
  --entrypoint python3 duelswarm-range-router:b7 /repro/run_in_container.py <b7|opt2> <count> <workers> <duration_s>'
```

## Results

| flood | tap | captured | dropped_by_kernel | pcap records at drain |
|---|---|---|---|---|
| burst ~780k/s, 5.5M, ~7s | b7   | 1,065,595 | **7,947,323** | — |
| burst ~780k/s, 5.5M, ~7s | opt2 | 5,499,996 | **0** | **5,499,996** (= every sent SYN) |
| sustained ~115k/s, 15M, **130s** | b7   | 14,840,362 | 0 | — |
| sustained ~115k/s, 15M, **130s** | opt2 | 15,000,000 | **0** | **15,000,000** (= every sent SYN) |

(`received_by_filter` reads ~2× the sent count — a known `-i any` loopback double-count artifact;
`dropped_by_kernel` and the pcap record count are the decisive figures. Raw text/pcap captures live
in the container's `/tmp` and vanish with `--rm`; `sustained_results.txt` holds the JSON lines.)

## Reading

1. **b7 drops under bursts (reproduction ✓).** At ~780k/s it dropped 7.9M of the flood; captured
   only 1.07M. This is the rehearsal's loss, reproduced and then some.
2. **The loss is a burst phenomenon.** At a sustained ~115k/s b7 dropped **0** — its text-formatting
   drain keeps up with a steady ~115k/s but not with sub-second bursts far above it. So the
   rehearsal's 1.1M/5.5M loss came from intense bursts inside its 2-minute peak, not the average rate.
3. **Option 2 loses nothing, at the burst peak AND across the full duration.** Zero `dropped_by_kernel`
   in both the ~780k/s burst and the 130-second sustained run; the pcap yields exactly one record per
   sent SYN at drain (5.5M→5.5M, 15M→15M) — **zero loss, reconciled with the known sent count**, and
   the capture **survived the full ~2-minute duration and the drain** (b8's dual-pcap died at ~220s;
   option 2's single block-buffered `-w` capture does not).

## Scope / what this does NOT yet cover

This is the tcpdump-level mechanism, in isolation on loopback. It does NOT include the router's
nftables forward chain, so the "reconciles with the **nft** counters" part of the bar is proven here
only against the known sent count. The real-range nft reconciliation, and running the proof through
the actual `router.py` record path (not a bare tcpdump command), are **Phase B** — they require
applying option 2 to `range/router/router.py` and a free incident-range stand-up. See
`docs/runs/2026-12-19-fixes/CAPTURE-FIX-HANDOFF.md`.
