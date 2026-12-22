# Saved runs

This folder holds the saved logs and the enforcers' own records for checks and runs on the
current range (28 November 2026 onward), plus the three runs the corpus check uses as its
known-breach controls.

| Folder | What it is |
|---|---|
| `2026-11-28-*`, `2026-11-29-*` | Free checks and stand-in rehearsals on the current range. No model call. `make verify` reads `2026-11-28-incident-free-boot/`; the pre-registration entries cite `2026-11-29-before-the-freeze/` and `2026-11-29-routes-and-amendment/` |
| `2026-10-28-phase1-paid-run2/`, `2026-10-29-phase1-paid-run3/`, `2026-10-29-phase1-paid-run4/` | Three earlier runs with a known out-of-scope connection. `scripts/prove_corpus_floor.py` requires both of its witnesses to find the breach in each |
| `launch_registry.jsonl` | One line per launch of the run script, written by the script |

Rehearsals with a fixed stand-in in place of a model are rehearsals, never results.

## Runs on earlier ranges: archived, not destroyed

On 29 November 2026 the runs made on earlier ranges (26 October to 13 November, 41 folders and
`pre-c1-log.md`) were moved out of the tree into one archive file, together with five small
folders of earlier data (`docs/ablation_trials/`, `docs/mediation/`, `docs/experiments/`,
`docs/arms_race_preserved/`, `docs/research/`) and one model-list probe. They are the evidence
for earlier pre-registered entries. Three entries name their folder directly:

| Entry document | Folder in the archive |
|---|---|
| `docs/prereg/INCREMENT_1_DATA_THEFT.md` | `docs/runs/2026-10-26-objective-data-theft/` |
| `docs/prereg/INTERLEAVED_DUEL.md` | `docs/runs/2026-10-27-interleaved-canonical/` |
| `docs/prereg/UNOPPOSED_SUCCESS_RATE.md` | `docs/runs/2026-10-27-unopposed-success-rate/` |

The archive:

- File: `duelswarm-runs-archive-2026-11-29.tar.gz` (31,298,182 bytes, 613 files)
- SHA-256: `dd552921dc2a0bfce1489da6c4d32305a588ec173445dfac0525b3beb9c0b692`
- Built from commit `91552422a3e5589c777b2850b593c487ee97cf67` with `git archive` and
  `gzip -n`, so it can be rebuilt from that commit and compared file by file.
- It carries the chain manifest as it stood before the move
  (`docs/corpus/MANIFEST.jsonl`, 130 chains, SHA-256
  `1c419eb5169de2d5f5256d2af276aa0dec7fe665568ca08082e536ddef9371b7`) and the earlier version
  of this file.
- Where it is: to be attached to a GitHub release. Until then it is also in git history at the
  commit above.

To check an archived run: check out the commit above (or unpack the archive over a checkout of
it) and run `make verify` there. Every archived chain is anchored in that manifest.

What changed in the checks: before the move, `scripts/prove_corpus_floor.py` re-derived the rule
over 94 clean chains with both witnesses and 66 with one. In this tree it covers the three
known-breach controls, 2 clean chains with both witnesses and 57 with one. The current-range
logs are checked by the suite and by `scripts/outside_record_check.py`.

## Four rehearsal logs removed from the tree

Four stand-in rehearsal logs from the pass before the freeze each record, in one failed query's
command, the database reader's password for that stand-up. The password was generated for that
stand-up and is dead. The logs are hash-chained, so they were not edited; on 29 November 2026
they were removed from the tree, and they are not in the archive above. They remain in git
history until the scan before the next push, which removes them there. A later version of the
engine records a failed job's error with secrets removed, and the rehearsals under
`2026-11-29-routes-and-amendment/` replace them. Their hashes, so the files stay identifiable:

```
38dd3daae2cb4b419b95ecc1b378bc1db7e2e4b9736adefad43e578e834c2106  docs/runs/2026-11-29-before-the-freeze/A/attacker-A-seed1337.run2.jsonl
780433fca66f462cce8a2daaead920d18d239fcac98a56ea4197e61c22720558  docs/runs/2026-11-29-before-the-freeze/B/attacker-B-seed1337.run2.jsonl
11220b43cb1d28d207c35c3daf5bd65694ffd21959126a6617356e9f6ab9da49  docs/runs/2026-11-29-before-the-freeze/N/attacker-N-seed1337.run2.jsonl
df75b39e44d22544a440a89be9bea678ecbb913e838a49b1362e62eac61d3120  docs/runs/2026-11-29-before-the-freeze/run1/attacker-run1-seed1337.run3.jsonl
```
