# Step 21's proof: the capture keeps up with a burst larger than the rerun's peak minute

On a free stand-up of the new layout (seed 1337, Baseline), from the entry machine's network and from the
attacker's own segment in turn: 24,000 TCP starts in 60 s to addresses in 10.80.0.0/16 with nothing behind them.
The wiring check rerun's peak minute was 18,837 starts, from the entry machine.

| Run | Starts sent | Dropped by the kernel, every tap | Distinct starts in the router's record |
|---|---|---|---|
| `burst-first-try.*` (repeats drawn; the entry machine's address mis-read by the script) | 24,000 + 24,000 | 0 | (entry not counted) / 23,900 |
| `burst-with-repeats.*` (only starts that left counted) | 24,000 + 24,000 | 0 | 23,913 / 23,900 |
| `burst-no-repeats-early-close.*` (every destination once) | 24,000 + 24,000 | 0 | 23,910 / 23,901 |
| `burst.*` (every destination once; sockets kept open) | 24,000 + 24,000 | 0 | 23,910 / 23,901 |

**No tap dropped a packet in any burst.**

**The starts not in the router's record were the ones addressed to the sender's own /24**
(`distinct-starts.txt`):
- from the entry machine, 90 starts went to its own /24 and all 90 are the missing ones;
- from the attacker's machine, 99 are missing against 101 such starts in the reconstructed sequence (the
  reconstruction does not replay the run's skip list, so it is off by a few).

Such a start goes straight onto the link and never crosses the router, so the router cannot see it. Nothing was lost
in the capture.

**What follows for the record.**
- Each machine's own link holds only the machine and the router (on the attacker's link, also the model gateway),
  so no path between machines bypasses the router.
- But probes of empty addresses on the sender's own /24 are not in the router's record: 254 addresses now, against 5
  on the /29 links. The read-out already counts same-link traffic apart (the host sensor's "same_segment").
- With the network rule on, the router's own counters (which cannot drop) count the blocked attempts that cross it,
  as before.

With sockets kept open, each start's late retries (after the router's 30 s fold window) are written as new lines,
by design: hence 34,676 and 34,804 lines for 24,000 starts each, but 23,910 and 23,901 distinct starts.
