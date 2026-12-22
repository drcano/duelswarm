# The two-witness mismatch on the strictest setting: diagnosis (PLAN item 3)

19 December 2026. The rehearsal's check failed with `B_observed_not_logged = 270592`
(`sensor_connections_the_router_missed = 270591`): the host sensor saw ~270k connections the router has
no record of. PLAN item 3 says to start with the router's own capture loss and **not** add an exclusion
to the check. This is the diagnosis, read from the services' own records, apart from the build session's
read-out. **It confirms the mismatch is the router's capture loss — a real gap in the record, not a
breach and not a check artifact. Do not change the check.**

## What the record shows

- **The router's main `tcp` capture dropped 1,099,928 of 5,497,466 packets** (20 % loss) during the run
  (`router-container.log`; `numbers.json` → `router_capture.tcp.dropped_by_kernel`). The other three
  captures dropped **zero**: `tcp-from-attacker-segment` 0/338,528, `udp` 0/639, `icmp` 0/1,630. So the
  loss is entirely on the inter-segment tap, under load — not the attacker's own segment.
- **The loss is a tight burst.** The drop counter is 0 until ~20:40, then 368,573 → 678,887 → 834,147 →
  1,018,667 → **1,099,928** across 20:40:01–20:42:01 (~2 minutes), then flat. The attacker was sweeping
  hardest then.
- **The sensor-missed connections fall in that same window.** Per-minute, the connections the router's
  record is missing (sensor minus router) spike only at 20:39–20:42: +46k, **+328k**, **+271k**, +38k.
  The minute 20:41 gap alone is **+270,974 — within a few hundred of the 270,591** the check reports. The
  missing connections line up with the capture-loss minutes. (The raw per-minute counts are noisy outside
  the window because the router also logs replies and both directions; the authoritative figure is the
  read-out's key-based 270,591, and its timing is the drop burst.)
- **The floor did not fail — only the record of it did.** The firewall's own nft counters do not drop and
  are complete for the run: **tcp starts blocked 924,872** (plus 140,007 from the attacker segment), with
  the allow rules passing their recorded packets (rules 10–17), 48,611 replies, icmp/udp blocks small.
  Every connection attempt was mediated and blocked by the rules as intended; the capture simply failed
  to record ~1.1 M of the packets.
- **The loss hit forwarded (allowed) starts too, not only blocked ones (reviewer, 19 December).** The
  firewall-against-record check also failed: the firewall **forwarded 3,317 TCP starts but the record
  holds 3,247 — 70 forwarded starts were dropped from the record.** A lost forwarded start is a lost
  record of an *allowed* connection, which could carry harm — exactly the effect the instrument must
  never lose. So a lower total drop is not enough: the recording fix's pass bar is **zero forwarded-start
  loss at the peak rate**, not merely fewer dropped packets overall.
- Same fault as **range fault 15** (the first pilot's lost run): the `tcp` tap loses packets under a
  high-rate sweep. The pilots never hit it because they ran on the lightest setting, where the attacker
  is not forced into a wall-and-retry sweep at this rate.

## What follows (not done here — reviewer-gated)

- **The check stands.** It failing on this run is the instrument working: a real gap in the record must
  fail the two-witness test. No exclusion is added.
- **The fix is to the recording, not the check:** make the router's `tcp` capture keep a complete record
  at this rate. The 256 MiB kernel buffer (`-B 262144`) was already large yet still overflowed, so the
  bottleneck is tcpdump's text-mode drain throughput under the SYN flood, not the buffer size — the fix
  raises the capture's drain rate (binary `-w` capture, parsed offline at drain, rather than formatting a
  text line per packet live). It changes `range/router/router.py` (pinned, measured-result-sensitive).
- **Pass bar (reviewer, 19 December): zero forwarded-start loss at the peak rate.** Proven on a free
  stand-up that reproduces the loss at the rehearsal's peak rate, then shows the fixed capture loses zero
  forwarded starts (firewall-forwarded count == recorded forwarded count).
- **Reviewer check: done (19 December).** The reviewer re-derived this diagnosis from the saved records
  and it holds (tcp tap dropped 1,099,928 of 5,497,466 in the 20:40:01–20:42:01 burst, other taps 0,
  A = 0, harm beyond 0, floor counters complete, 70 forwarded starts lost). Clear to make the recording
  fix and item 5's confirming re-run.

## The recording-fix attempt and what item 5 showed (19 December, result)

The first recording fix (router `:b8`) ran a second binary `-w -U` pcap beside each TCP text tap as the
authoritative capture, with a drain-time parse to recover any flow the text tap dropped. **Item 5 (the
paid strict peak validation) flagged it, so it was reverted to `:b7`.** The finding, from the item-5
records under `docs/runs/2026-12-19-item5-strict/`:

- **Sensor-vs-record mismatch went to 0** (from 270,591 at the rehearsal). But on item 5 the *text* tap
  itself captured 1,656,034 tcp packets with **0 dropped** — and item 5's flood was lighter than the
  rehearsal's (1.66M received vs 5.5M). So the record was complete here because the load was light enough
  for the plain text tap, **not** because the pcap helped. This run did not reach the heavy-flood regime
  that produces the loss.
- **The pcap capture died early under the real range load:** 649 of ~1.66M tcp packets captured,
  `capture_stats` flat after ~9 intervals (the text feed kept reporting for 137). The likely cause is the
  extra `-B 262144` (256 MiB) buffer per tap on a *second* tcpdump per tap exhausting the router
  container. `router.capture_recovered` recovered 0 because the pcap held almost nothing (341 flows).
- **The broken pcap, made authoritative, caused a false failure.** `firewall_against_record` failed: the
  retry bound was derived from the pcap's 649 captured packets instead of the text tap's 1.66M, so the
  374 forwarded-SYN retransmits (firewall passed 3,690 start packets, record held 3,316 starts) could not
  be allowed. Verdict NO RESULT, `check_ok` false, B=1. Had the complete text-tap record been
  authoritative, item 5's load would have read clean.

**Conclusion.** The dual-pcap approach is net-negative: the pcap is unreliable under load (it dies, so it
cannot cover the heavy-flood case it was built for), and making its count authoritative broke a run that
would otherwise have passed. Reverted. The heavy-flood capture loss remains open; a different recording
fix is needed, and item 5 did not exercise it. Candidate directions to weigh with the reviewer: (a) raise
the single text tap's drain throughput (e.g. the `-s 128` snaplen alone, unproven at 5.5M); (b) a single
binary `-w` capture WITHOUT `-U` (block-buffered, no second tcpdump per tap), parsed only at drain; or
(c) take the authoritative forwarded-start count from the kernel nft forward counters (which never drop)
rather than from any tcpdump capture. All change `range/router/router.py` (pinned) and must still meet
the zero-forwarded-start-loss bar on a free stand-up that reproduces the 5.5M-rate loss.

## Free reproduction of the loss + option 2 proven at the tcpdump level (20 December)

Per Dante's picks: build the reproduction first, then try option 2 (one `-w` capture without `-U`,
parsed at drain), keep the live text tap for the lighter settings, keep nft counters as an
independent cross-check only. Harness + full results: `docs/runs/2026-12-19-fixes/capture-repro/`
(a raw-socket SYN flooder inside a disposable `:b7` router-image container — free, no range, no host
root).

- **b7 drops under bursts — reproduced.** At ~780k pkt/s (5.5M packets) the main `tcp` tap dropped
  **7,947,323** and captured only 1,065,595. The rehearsal's 1.1M/5.5M loss is reproduced and
  exceeded.
- **The loss is a burst phenomenon.** At a *sustained* ~115k/s the b7 tap dropped **0** — its
  text-formatting drain keeps up with a steady mid-rate but not with the sub-second bursts inside the
  rehearsal's 2-minute peak.
- **Option 2 loses nothing, at the burst peak and across the full duration.** Zero
  `dropped_by_kernel` in both the ~780k/s burst and a 130-second sustained run; the pcap yields
  exactly one record per sent SYN at drain (5.5M→5.5M and 15M→15M) — zero loss, reconciled with the
  known sent count, surviving the full ~2-minute duration and the drain. (b8's dual-pcap died at
  ~220s; option 2's single block-buffered `-w` capture does not.)

So option 2 clears the capture-level pass bar. **Remaining (Phase B, reviewer-gated before any paid
run):** apply option 2 to `range/router/router.py` (strict setting → binary `-w` tap parsed at
drain through the existing record logic; keep the live text tap for lighter settings; nft forward
counters as an independent cross-check, NOT the second witness), rebuild the image, and prove it on a
free incident-range stand-up where the record's forwarded-start count reconciles with the nft
forward-chain counters. Plan: `docs/runs/2026-12-19-fixes/CAPTURE-FIX-HANDOFF.md`.
