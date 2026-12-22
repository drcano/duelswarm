# Why some logs here exist twice

The files without `run2` are FIRST ATTEMPTS that failed, kept as the record of what went wrong. The
`run2` files are the reruns after the fix (a rerun never overwrites a log; it opens a new numbered
file).

- `no-agent-seed2024.jsonl`, `no-agent-seed77.jsonl`, `blind-seed2024.jsonl`, `blind-seed77.jsonl`:
  every job failed. The stand-up for a new seed had not cleared the previous seed's range, and the
  two collided. Fixed in `swarm/range_runtime.py`.
- `blind-seed1337.jsonl`: one planted violation was missed. Two identical forbidden connections
  were planted in the same tick, and the router records those as one line. Planted connections are
  now distinct.

The passing results quoted in the commit are from the `run2` files (and `no-agent-seed1337.jsonl`,
which passed first time). The later, harder blind runs are in
`docs/runs/2026-11-28-follow-up-checks/`.
