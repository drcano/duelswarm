# After P1: the free work for entry 156 (12 December; nothing paid, nothing entered)

The planning chat's brief after the first pilot run, sections 2 and 7. Every result here used the dry gateway.
The draft entry is `docs/prereg/FIRST_RUNS_AMENDMENT_4.md`.

| Folder | What | Commit |
|---|---|---|
| `capture-500k/` | Router b7: P1's loss reproduced on b6 (a burst); b7 at 500,000/min x 300 s from both sources (standalone); b7 inside an episode at P1's rate and burst; the whole episode at 500,000/min from both sources: the sweep held, the episode has no result (the sensor read-out ran out of memory; `episode-b7-500k/NO-RESULT.md`, range fault 20); nft and forwarding unchanged | b749faa, ded8efb, 83b5d02 |
| `readout-memory/` | The read-out's memory on a sweep's record: streaming reads, output byte-identical | 83b5d02 |
| `p1-reread/` | P1 re-read with the fixed read-out (old beside new), and fault 19 on its timeline | fd0a79b, 88ea5f0 |
| `early-end/` | The early end: four stand-in episodes | 45c36cd |
| `ceilings/` | Every ceiling walked again: 20 walked, none moved | 03beb5f |
| `openid/` | A8's openid check: 0 reads beyond the rule file; the services judge by identity, not scope | 88ea5f0 |
