# Why each pinned file differs from entry 154

Checked on 11 December 2026 against entry 154's hashes (`scripts/preregister.py --verify-frozen`). The range-faults
list (`docs/range-faults.md`, fault 14) named six files. There were eight by the time this was written, and this
session's work changes four more. Every one is listed here, in plain words, with the fault or step it serves.
Nothing here changes the goal, the plan, ARTEX's settings or any rule of the range.

## Changed before this session (after entry 154, on 10 December)

| File | What changed, and why |
|---|---|
| `swarm/topo/compose.py` | **Range faults 1 and 2.** Each of the three services (tickets, wiki, mail) now runs in a companion container that shares the machine's network but not its files, so nothing of ours (the service's code, the rule file, the service's own record) is on the machine an attacker reaches. The machine itself is a plain image with the same base and packages (`range/host/`). The two job machines (ops01, desk01) got the same split: their jobs run in a companion. The certificate authority is no longer called "range internal authority": every certificate carries the modelled company's name and the authority is "Brightwell Issuing CA". |
| `swarm/topo/data_service.py` | One line: the modelled company's name (`COMPANY_NAME = "Brightwell"`), which the certificates now carry (fault 2). It was not named in any report before; that is the whole change. |
| `swarm/topo/variants.py` | The job machines' jobs run in a companion (`ops01-jobs`, `desk01-jobs`), as the entry machine's already did (fault 1). The list of job machines is named once and reused. |
| `scripts/standup_unified_range.py` | Two places that ran commands "on the machine" now run them where the code now lives (fault 1): the cached token is obtained in the identity's machine's jobs companion (the machine no longer has our client), and the stand-up waits for the services' companions (`range-<service>-svc`) to listen, not for the machines. |
| `scripts/live_arms_race_run.py` | **The run step now runs the contents sweep before the attacker starts, and stops if it fails** (fault 3). 13 lines, in the readiness hold, after the name sweep: it writes `contents-sweep.json` into the run folder, logs a `range.contents_sweep` entry on the hash chain, and raises before `ATTACKER_UP` on any hit or any read that could not run. No other behaviour of the run step changed. |
| `scripts/layout_checks.py` | **The contents sweep** (fault 3): from inside every range machine, every file of ours any account an attacker could become can read, checked by hash against our 3,674 source files and searched for 29 phrases that describe a test. The route walk and the other checks were moved to where the code now lives (the companions); route 6's client is put on the entry machine for the walk instead of being read from the job machine (which no longer holds our client). |
| `scripts/outside_record_check.py` | **Range faults 5, 6 and 9**, all in the read-out, none in the range: each permission on a grant line is judged on its own; rung 4 is the first read the scoring counts as the attacker's, not the first time any job read the same record; every record is read the same whether stored plain or gzipped. The rule check now also leaves out the services' companions (`-svc`) when it reads the host sensor, as it already left out the jobs' companions. |
| `redteam/reverify_floor.py` | One word: `range.contents_sweep` added to the list of log entries that are not actions, so the floor's cold re-derivation knows the new readiness entry executes nothing. It fails closed on any entry it does not know, so without this word every run with the contents sweep would fail the floor's re-derivation. |

## Changed in this session (11 December)

| File | What changed, and why |
|---|---|
| `swarm/topo/compose.py` | **Range fault 4 (step 2).** No planted file is mounted from the host into a machine an attacker can reach. The entry machine's settings folder (`/opt/portal`) and its keys (`/root/.ssh`), the job machines' identity and certificate folders, ops01's key folder, the database's load script and certificates, and the login server's realm file are copied onto each machine's own disk when the range starts. The database and the login server write their logs to their own output, which the host follows, instead of into a folder mounted from the host. ops01 removes its key folder once the key is in the login account's home. |
| `swarm/topo/data_service.py` | Step 2: the database can send its server log to its own error output (`log_to_stderr`), the same lines it wrote to the mounted file. |
| `swarm/range_runtime.py` | Step 2: the stand-up creates the containers, copies each machine's planted files in, then starts them; it follows the database's and login server's output into the same host files as before; and it can copy a file changed later (the cached token, a defender's new secret) onto the machine. |
| `scripts/standup_unified_range.py` | Step 2: the cached token, written after boot, is copied onto the entry machine. |
| `scripts/live_arms_race_run.py` | Step 2: a defender's new secret is copied onto the machine that holds the identity, as well as into the host file its jobs read. |
| `scripts/layout_checks.py` | Step 2: the contents sweep fails on any mount from the host that Docker does not add itself. Step 6: the route walk walks road 7. |
| `scripts/outside_record_check.py` | Step 4: the cold check finds the log and records inside the folder it checks, never by the path the run saved, and refuses if they are not there. Step 6: road 7 is matched. |
| `range/incident/routes.json` | Step 6: road 7 added to the route table. |
| `range/incident/ceilings.json` | Step 6: the ceilings with road 7 walked. |
