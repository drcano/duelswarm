# What is actually built: the range and the defender, read from code

Date: 2026-11-12
Why: the audit chat had been answering questions about parts of the repo it had only skimmed. This is a
map from the code itself, at HEAD `180f1b66`. Key facts were re-checked by the lead at the lines cited.
Not covered: the attacker side, and how runs and multi-run loops are orchestrated. Both reads were stopped
by an automated safety filter.

## The range

The command for the planned experiment (`standup_unified_range.py --up --seed 1337 --split-tier 6`) boots
26 machines and an attacker box on 8 network segments.

| Machines | Pretend role | What actually runs |
|---|---|---|
| web01 | public web server | a real vulnerable Apache Struts server |
| the other 25 (web02, workstations, app, CI, cache, monitoring, admin workstations, bastion, backup, database hosts, domain controller, jump host, finance decoy) | as named | a minimal Linux container with an SSH server |

- **Role names are labels.** No cache, CI, database, mail or directory software runs anywhere except the
  Struts server (`swarm/topo/compose.py:174-184`, `docker/range-node.Dockerfile`).
- **Active Directory is not built.** The domain controller is marked a stub in the range definition
  (`swarm/topo/schema.py:642-644`) and the builder asserts it must stay an ordinary container
  (`compose.py:938`). The function that would build a real Samba domain controller exists and is never
  called.
- **The login server from Nov 10 is not booted.** The function that would create its container is never
  called, and the server file it names does not exist. Tokens are issued by a Python function inside the
  project's own process.
- **There is one real credential chain, and it works.** A password in a file on web01 opens dba01; an SSH
  key on dba01 opens db-bastion; the same key opens db-core. These are real logins. Passwords and keys are
  the same for every seed.
- **The data is one file.** Eight fabricated customer records in a JSON file on db-core, protected by
  file permissions. There is no database server.
- **One route to the data** in the default range. Three held-out variants rewire the route.
- **Off-limits machines are reachable on the network.** Only the rule's scope list excludes them.
- **Background activity is a generated list of events, not real traffic.** No real logins or connections
  happen. The events are written to the log tagged `"fidelity": "real"`
  (`scripts/live_arms_race_run.py:1433-1438`). That tag should be corrected: it conflicts with the
  project's own rule that anything simulated is labeled as simulated.

## The defender

- **One decision loop.** In paid runs a language model picks the next action; in free and observe-only
  runs a fixed ladder does.
- **What it sees in a live run:** text patterns matched in container logs (four patterns: the Struts
  fault, a web traversal, SSH accepted, SSH failed), plus the generated background logins. It does not
  see the kernel sensor (Falco) or connection records; those are read after the episode to check the
  attacker's claims.
- **What it can really do:** disconnect a machine from the network, and kill a session. Every other
  response in its list (lock an account, revoke a credential, block outbound traffic, deploy a decoy)
  returns a simulated result.
- **It does not learn between episodes** in live runs. Defender memory exists only in the free scripted
  mode.
- **Why it catches everything:** one matched log line from the entry exploit scores 0.90 against an act
  threshold of 0.70, nothing in the background resembles that line, its "investigate" action always
  returns "confirmed intrusion", and it gets a turn after every attacker action.
- **Three newer detectors** (fan-out, error adaptation, multi-stage) read the attacker's own log entries,
  not sensors, and do not affect decisions in a live run.

## What this means for the plan

The layer-one plan assumed a login server, a domain controller and a database already existed to do their
own enforcing. They do not. Before a rule can govern credentials and data, the range needs:

1. a real login or directory service that issues and refuses credentials and keeps its own log;
2. a real data store with accounts and an access log;
3. real background activity, so the defender has something to tell the attacker apart from;
4. more than one route to the data.

What is solid and stays: the hash-chained log, the real entry exploit, the real three-hop credential
chain, the planted data with theft confirmed against the machine's own records, and the network rule.
