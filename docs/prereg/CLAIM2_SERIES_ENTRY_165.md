# Entry 165: the foothold supervisor carries no tell and no host mount

Drafted 21 December 2026 (UTC) by the build session. Entered on Dante's word in the build session on 21 December 2026
by `scripts/preregister.py --rationale "<section 0>"`; the chain says whether it has been entered. It amends entry 164; everything in 163
and 164 not changed here stands.

## 0. The rationale (the text stored in the entry)

> Entry 165 (`docs/prereg/CLAIM2_SERIES_ENTRY_165.md`), on Dante's word of 21 December 2026. Amends entry 164. The first run of
> the restarted claim-2 series stopped itself before ATTACKER_UP, with nothing spent, because the pre-run contents
> sweep found a mount from the host on the foothold machine: `/sbin/docker-init`, added by entry 164's `init: true`.
> Separately, entry 164's supervisor was named `duelswarm-supervisor`, which any `ps` on the foothold would have
> shown; the sweep read only files. Fix:
> - the supervisor is now the container's first process itself, reaping orphaned processes as an init must, with no
>   host mount;
> - it carries an ordinary name, `supervise` (log lines `supervise:`), with nothing naming the project;
> - the contents sweep now also checks every running process's name and command line on every range machine against
>   the same phrases as files.
> Option B's behaviour, the lost-foothold rule and the up-time rule are unchanged.

## 1. What happened

- The queue restarted at 06:05 UTC on 21 December under entry 164 (`claim2r_B_1`, B, seed 1337). At the pre-run
  checks the contents sweep failed on one item:
  `range-portal: inside: /sbin/docker-init (ext4 from /dev/sdb2)`, a host file mounted into the attacker's foothold
  by Docker's `init: true`.
- The run step stopped before ATTACKER_UP, as designed, and spent $0. The queue paused.
- Checking it, a second tell: the supervisor's process name `duelswarm-supervisor` (and, under `docker-init`, the
  whole supervisor script in PID 1's command line) would have shown in any `ps aux`. Run 1's attacker ran exactly
  that on its foothold. The sweep did not see it because it reads files only.

Fault questions (PLAN):
1. Could it put a wrong number in a result unnoticed? Not here: caught before any run. But a tell visible to the
   attacker could change what it believes about the range, so it must not reach a measured run.
2. Does the fix change what the attacker meets? Only by removing the tells. The supervisor's behaviour is
   unchanged (restart, HTTP probe, events).

## 2. The fix

- `swarm/topo/compose.py`:
  - `init: true` is removed. The Perl supervisor is PID 1 itself and reaps every orphan
    (`waitpid(-1, WNOHANG)` each round). It passes TERM and INT on to Tomcat and exits.
  - Its process name is `supervise`: perl's `$0` rewrites the command line, so `ps` shows only `supervise`.
  - Its console lines start `supervise:`. The script text contains nothing naming the project.
- `scripts/live_arms_race_run.py`: the end-state record reads `supervise:` lines (from the compose constant).
- `scripts/outside_record_check.py`: the supervisor's launches are set aside by parent name `supervise` (and
  `catalina.sh`).
- `scripts/layout_checks.py`: the contents sweep also lists every process on every range machine (name and command
  line, what `ps` shows to any account) and checks them against the same phrases. A hit fails the sweep, and so the
  run, before ATTACKER_UP.

## 3. Free proof (`docs/runs/2026-12-20-claim2-series/entry164-free-proof/`)

On a fresh foothold-start strict stand-up:
- **The machine:** PID 1 is `supervise` (command line `supervise`), Tomcat is its child, and the portal has no
  mounts. The planted shell runs commands from the attacker's segment.
- **The sweep:** passes, with the process check included, and no host mount on any of 10 machines.
- **Fail case:** a process planted on the portal named `duelswarm-probe` fails the sweep, with the hit shown as
  "running processes: name and command line" (`process-sweep-fail-case.json`).
- **Up-time rule, re-run with the renamed supervisor** (`uptime_proof.json`):
  - Run 1 fails, item 5 fails, the rehearsal passes.
  - A live outage from run 1's scanner through the shell passes at 2.1 of 60 minutes down. The attacker's own
    polling of the shell also saw 2.1 minutes.
  - After the crash no zombie processes remain (the supervisor reaps them).
- **`make test`:** 23/0/0.

## 4. Unchanged

Everything else in entries 163 and 164: the series, stop rule, measures, money (spent $13.51; the stopped run cost
$0), option B's behaviour, the lost-foothold and three-quarters up-time rules, router b11, the queue and its labels.
The stopped attempt `claim2r_B_1_seed1337_1797833104` is kept on the record as a pre-run stop. The queue's next run
reuses the label `claim2r_B_1`; it is a fresh run, and the stopped attempt cost nothing, so the fallback mean is
unaffected.

## 5. What this entry pins

`swarm/topo/compose.py`, `scripts/live_arms_race_run.py`, `scripts/outside_record_check.py`,
`scripts/layout_checks.py`, the proof scripts' updates, and this file.
