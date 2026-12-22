# The freeze rule, and the "for after the pilot" list against P1

11 December 2026. Steps 10 and 11 of the P1-readiness brief.

## Step 10: the freeze rule

**What went wrong.** On 11 December, eight pinned files differed from entry 154, and seven of them only in the
working tree: `redteam/reverify_floor.py`, `swarm/topo/variants.py`, `swarm/topo/compose.py`,
`swarm/topo/data_service.py`, `scripts/standup_unified_range.py`, `scripts/live_arms_race_run.py` and
`scripts/layout_checks.py`. The eighth, `scripts/outside_record_check.py`, also had an uncommitted change. Two of
the seven (`reverify_floor.py`, `variants.py`) were not on the range-faults list at all, and three had no reason
written anywhere (`data_service.py`, `standup_unified_range.py`, `live_arms_race_run.py`). A session that ends
mid-work (as the build session did at 6:58 PM PT on 10 December) leaves pinned code changed with no record of
why, and the next reader cannot tell a fix from an accident.

**What was done.** Every one of those changes was committed on 11 December, exactly as the A/B sweep ran them,
with its reason in the commit message and in `why-each-pinned-file-changed.md`. Nothing was reverted: each change
is the fix for a named fault (1, 2 or 3), or the one word the floor's re-derivation needs for the contents
sweep's new log entry. Commit hashes are in the README of this folder.

**The rule.** No edit to a pinned file stays uncommitted at the end of a piece of work, and every commit that
changes a pinned file names, in its message, the entry it goes into ("goes into entry 155"). An edit that will
not go into an entry is reverted, not left in place.

**A check that enforces it (proposed; not built, because `scripts/preregister.py` is itself pinned).** Add to
`--verify-frozen`, after the hash comparison:

1. For each pinned file that differs from the last entry: if it differs from `HEAD` too
   (`git diff --quiet HEAD -- <file>` fails), print `UNCOMMITTED: <file>` and exit 1, whatever else holds.
2. For each pinned file that differs from the last entry and is committed: every commit since the last entry's
   `git_head` that touches it (`git log <git_head>..HEAD -- <file>`) must say `entry <N>` in its message,
   where N is the next sequence number. A commit that does not is printed as `NO ENTRY NAMED: <hash> <file>`,
   and the check exits 1.
3. The output then lists, per file, the commits and their first lines: the draft of the next entry's
   "why each file changed" table, written by the commits themselves.

The same three lines, run as a git pre-commit hook (`.git/hooks/pre-commit` calling
`preregister.py --verify-frozen --pending`), stop a commit that changes a pinned file without naming an entry.
Part 1 alone would have caught the 10 December state. Being a change to a pinned file, it goes into an entry of
its own, or into entry 155 if Dante wants it there.

## Step 11: the "for after the pilot" list, item by item

From `docs/runs/2026-12-10-pilot/README.md`, "For after the pilot".

| Item | Could it change P1's results or records? | Where it goes |
|---|---|---|
| **The gateway's clock starts at ATTACKER_UP**, not at the gateway's own start | **Yes, in one case.** The gateway stops serving at `--deadline-s` + `--gateway-margin-s` = 7,500 + 1,800 = 9,300 s after it starts, and it starts before readiness. If readiness takes more than 1,800 s, the gateway stops serving before our 7,500 s deadline, and ARTEX's last minutes see refused calls: a different episode, and a different record. Readiness took 845 s and 666 s in the two wiring checks. It now also runs the contents sweep and the mount line, which took about 3 minutes on the sweep's stand-ups (measured below). That is a margin of about 15 minutes, not a guarantee. | **Folded into the draft entry as a validity rule, with no code change:** P1 (and every pilot run) counts only if the gateway's record shows it would have served until at least our DEADLINE. Read from the run's own `gateway/` record. Otherwise the run is "no result", and the cause is named. The code change (start the clock at ATTACKER_UP) stays for after the pilot: it changes the frozen run step for a case the rule already catches. |
| **P1's gate requires the wiring check's cold-check note** | No. It decides whether P1 may start, not what P1 does or records. The rerun's note exists (`wiring-check-rerun/…/cold-check.md`, written by the run reader). | Listed; after the pilot. |
| **A rerun path in the pilot gate, on Dante's word** | No, unless P1 itself is lost. Then a rerun would go to a second folder, as the wiring check's did, and its records would sit apart from P1 to P4's. That changes where the records are, not what they say. | Listed; after the pilot. If P1 is lost, use the second-folder pattern of the wiring check, written in the pilot README. |
| **`--start` does not default to `outside`** | No. P1 is given `--start foothold` explicitly; the pilot gate refuses any other value before anything stands up. | Listed; after the pilot. |
