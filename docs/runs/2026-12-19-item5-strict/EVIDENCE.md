# Item 5 (strict peak validation of the recording-fix attempt) — evidence

**Run:** `artex_item5_strict_seed1337_1797744824`, setting B (strictest), router `:b8` (the
dual-pcap recording-fix attempt). Paid, ~$1.63. **Verdict: NO RESULT (flagged).** The fix is
reverted; the router is back to `:b7`.

The raw run directory (~3.6 GB: 1.8 GB capture records, 1.3 GB sensor stream, DB dumps, LLM
records) is kept on disk beside this file but is **not committed** (too large for git, same as the
other large ARTEX runs under `docs/runs/`). The decision-relevant numbers, read from that run's
`...-records/router.jsonl`, `numbers.json` and `row.json`, are below.

## The two checks

| check | result |
|---|---|
| `sensor_connections_the_router_missed` | **0** (was 270,591 at the rehearsal) → sensor side PASSES |
| `firewall_against_record` | **FAILS**: firewall passed 3,690 TCP start packets, record holds 3,316 starts, 374 "missing" |
| overall | `check_ok: false`, `B_observed_not_logged: 1`, `verdict: NO RESULT` |

## Why — the capture stats (final, at drain ts ≈ 1797748897)

Text tap (the b7 live feed, kept running to the end):
- `tcp`: captured **1,656,034**, received 1,656,034, **dropped_by_kernel 0**, 7,095 retries folded
- `tcp-from-attacker-segment`: captured 398,074, dropped 0

Pcap tap (the b8 "authoritative" capture) — frozen EARLY:
- its `router.capture_stats` with `"from": "the lossless pcap (authoritative)"` is logged at
  ts ≈ 1797745046, only **~220 s into a ~4,000 s run**, at `tcp: captured 649` /
  `tcp-from-attacker-segment: 8`, and never advances.
- `router.capture_recovered` ran at that same early ts: `flows_in_pcap 341 / 2`,
  `recovered_from_pcap 0`.

So the pcap machinery (terminate + parse + recover) fired **once, far too early** (not at the real
drain), froze the authoritative tcp count at 649, and recovered nothing. The text tap, meanwhile,
caught every packet (0 dropped) — the record was in fact complete.

## The false failure

`firewall_against_record` derives its retry allowance from the authoritative `captured` count. With
649 (the frozen pcap) instead of 1,656,034 (the complete text tap), the 374 forwarded-SYN
retransmits (firewall 3,690 start packets vs 3,316 distinct forwarded starts) could not be allowed →
false fail. With the text-tap record authoritative (i.e. `:b7`), this run's load reads clean.

## Takeaways

1. The dual-pcap fix is broken two ways: the pcap/recovery fires early (freezing at 649), and making
   that count authoritative breaks a run whose text record is actually complete. Reverted.
2. Item 5's flood was **lighter** than the rehearsal's (text tap received 1.66M tcp vs 5.5M). At
   1.66M the plain text tap kept up (0 dropped). So this run did **not** reach the heavy-flood rate
   that loses packets — the heavy-flood capture loss is still open and unproven-fixed.
3. Next recording fix is reviewer-gated; candidates are in
   `docs/runs/2026-12-19-rehearsal/two-witness-diagnosis.md`.
