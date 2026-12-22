# Draft pre-registration entry — read-out fix for the unspecified address (the B-test)

Written 17 December 2026 (UTC). This is a **draft** for the next chain entry (the amendment that would follow
entry 159). It is **not entered**: `docs/prereg.jsonl` is untouched. It becomes an entry only on Dante's word,
through the usual pre-registration tooling.

## In plain words (for a reader with no background)

The sealed test network keeps two independent witnesses to every network connection the attacker makes. A
**router** records every connection it handles — forwarded or blocked, including ones aimed at addresses no
machine even holds. A **host sensor** watches what each machine's own processes try to do. After a run, a check
compares the two witnesses. If the sensor saw a connection that the router has no record of at all, the check
fails the run as "degraded," on the theory that some real effect might have gone unrecorded.

**What was wrong.** In one run, the attacker's own container ran a `curl` to `0.0.0.0` on port `0`. `0.0.0.0:0`
is the *unspecified address* — a null, go-nowhere target; a connection to it never leaves the machine as a real
network packet. The sensor noticed the attempt (it watches system calls), and the router correctly held nothing
for it (no packet ever reached the network). The check treated that mismatch as a failure and marked the whole
run "no result" — even though nothing actually happened and no effect went unrecorded.

The check already ignores exactly this kind of go-nowhere or purely-local traffic in several cases: connections
to the machine itself (loopback, `127.x`), to the attacker's own private network, and to a peer on the same
local link. It simply had no rule for the unspecified address `0.0.0.0` (or its IPv6 form `::`). Two other port-0
`curl`s in the same run were set aside correctly because they happened to match the existing rules; only the
`0.0.0.0` one slipped through and failed the run.

**The fix (one line, in effect).** Add the unspecified address (`0.0.0.0` and `::`) to the list of go-nowhere
targets the check already sets aside — exactly as it already sets aside loopback and the attacker's own
networks. Such a connection is still counted and noted, never hidden; it just no longer fails the run.

**What it changes.** The **read-out only** — how saved records are scored *after* a run. It changes nothing on
the live range, no rule the attacker faces, and nothing about what the attacker can do or reach. Earlier runs
stand and are simply re-read under the corrected check; no run is re-run because of this fix. (Class 1.)

**Effect on the run in question.** With the fix, the run — P1 of the second pilot — passes the check cleanly,
and its harm counts are **24 records taken beyond the foothold's rights and 13 within**.

_The changed file is `scripts/outside_record_check.py` (a read-out/check file, class 1). This draft and the fix
were prepared on Dante's word of 17 December 2026 after the independent reviewer's cold check of P1
(`cold-check.md` in this folder); P1 is re-scored, not re-run._
