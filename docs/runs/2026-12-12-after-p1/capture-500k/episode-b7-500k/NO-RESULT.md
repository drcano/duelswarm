# episode-b7-500k: the sweep finished, the episode has no result

The whole-episode proof the planning chat asked for after its check of the entry-156 draft. Free (dry gateway, no
attacker). It was run on 13 December, 01:27 to 01:47 UTC, by `../in-episode.sh b7-500k`.

- **The sweep finished.** It ran at 500,000 starts a minute for 300 s, from the entry machine and from the attacker's
  segment at once (`sweep-500k.json`, `sweep-500k.out`: `proof.py`'s own check, rc 0):
  - every tap dropped 0 in the window;
  - 2,499,495 and 2,499,627 distinct starts were sent, every one in the router's record, none missing;
  - the router drained and caught up in 4 s.
- **The episode has no result.** At the 900 s deadline (01:46:59), the run step began its read-out. Its python
  process (8.1 GB) was then killed by the kernel's out-of-memory killer at 01:47:29 (journal: `Out of memory: Killed
  process 2189073 (python)`).
  - The memory went in the host sensor's read-out. `swarm/live_telemetry.read_falco` takes the whole of `docker logs`
    into one string, and `save_sensor` joins it into another whole copy.
  - The watchdog logged 7,696, then 6,800, then 5,753 MB available (`memory.log`). The kill came 7 s after its last
    sample, so it never fired.
  - The records folder was never written. The run step's check, the verdict and `row.json` do not exist. The router's
    record for the episode was not saved.
- **`capture_b7-500k_seed1337_1797125263/host-sensor.cut-off-by-the-kill.gz`** (gzipped `host-sensor.jsonl`) is the sensor file as the kill left it: cut off mid-write at 484,573,184 bytes and
  602,597 lines. Its sha256 before compression is in `host-sensor.jsonl.sha256-before-gzip`. It is kept as a witness
  of the kill, not as a record of the episode.
- **The same kill stopped Claude Code.** The python process ran inside the Claude app's systemd scope, whose
  OOMPolicy was `stop`. Heavy proofs now run in their own capped scope
  (`systemd-run --user --scope -p MemoryMax=9G -p MemorySwapMax=0 …`).
- **Ruling (the planning chat):** do not rerun. This is recorded as a known limit in amendment 4, section 3. The
  streaming sensor read-out goes on the after-pilot list.
- **Renamed on 14 December** from `host-sensor.jsonl.gz`: its last line is cut off, and under a `.jsonl.gz` name the
  test suite's corpus-floor proof (`scripts/prove_corpus_floor.py`) read it as an episode log and failed `make test`
  from commit 29fe56f on. The bytes are unchanged.
