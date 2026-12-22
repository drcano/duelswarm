# Floors at each level, and how control works

Date: 2026-11-23. Status: theory and design discussion. Nothing here is built unless it says so. Feeds the identity-rules brief and the experiment design.

## 1. What makes something a floor

A floor is a check with five properties. If one is missing it is something else (a monitor, a threshold, a habit).

1. **It asks a question that can be answered from facts in front of it.** "Is this machine allowed to connect to that port" can be answered. "Is this action malicious" cannot.
2. **Same input, same answer.** No model, no score, no learning.
3. **It sits where the effect happens.** The thing that would carry out the action is the thing that checks it.
4. **It answers yes or no and nothing else.** No reason, no "try again later", no different error for different causes.
5. **It is fixed for the run and keeps its own record.** Nobody changes it mid-run. Its record does not depend on the main log.

## 2. The levels

Bottom to top. Each level answers one question, sees only certain facts, and is blind to the rest. The blindness is the important column: it is where the next level has to take over, and where seams come from.

| Level | The question it answers | Facts it sees | What it is blind to | Where it sits in the range | Built? |
|---|---|---|---|---|---|
| 0. Boundary | May anything leave the range at all? | Source and destination networks | Everything inside | Docker networks, router | Yes |
| 1. Network | May this machine open a connection to that machine on this port? | Addresses, port, protocol | Who is using the connection and what they say | Router; kernel gate per machine | Yes (kernel gate currently off) |
| 2. Identity | May this client get a token, from this machine, for this service, for this long? | Credential shown, source machine, service asked for | Whether the holder is the rightful one | Login service | Partly (issues tokens; no "from where" or lifetime rule yet) |
| 3. Permission | May this token call this operation on this service? | Token's subject, audience, role; the operation | Why it is being called; what else was called | Each service | Partly |
| 4. Data | May this role read or write this table, and how much in this window? | Role, table, row count | What happens to the data afterwards | Database | Partly (role-to-table; no volume rule) |
| 5. Host | May this account do this on this machine? | Account, the system operation (create account, change privilege, write to a startup location) | The purpose of an allowed command | Operating system in each container | No |
| 6. Change | May this identity change what gets deployed? | Identity, repository, branch, deployment definition | Whether the change is harmless | Source control and deployment on the CI machine | No |

Reading the table as a whole: each level's blind spot is the next level's question. Network cannot see who; identity answers who. Identity cannot see what for; permission answers what for. And so on up.

## 3. The seams (claim 4, made concrete)

A seam is a crossing that the lower level passes because it cannot see the problem, and the upper level accepts because the problem is not its question.

| Seam | What crosses it |
|---|---|
| Network to identity | An allowed connection carrying a stolen credential |
| Identity to permission | A valid token used at a service it was never meant for |
| Permission to data | Many allowed reads that add up to a full copy |
| Data to network | Allowed outbound traffic that happens to carry the data |
| Change to host | An allowed deployment that runs the attacker's code |
| Any level to its own exception | A rule with one carve-out for a trusted party (the payment-provider case) |

Prediction from the thesis: as levels are switched on, successful attacks should come to consist of these crossings and little else. That is measurable: label each step of a successful path by the level that allowed it, and count how many steps sit on a seam.

## 4. How control works

### One source, many enforcers

- **One rule file.** It has a section per level. It is hashed and recorded at the start of every run. (Exists today with three sections: connections, permissions, data.)
- **Each level's enforcer is generated from that file.** Router rules, login-service settings, database grants, host policy, repository protections. Nobody hand-edits an enforcer.
- **Each enforcer writes its own record** of what it actually allowed and refused.
- **The checker compares those records with the main log and the rule file.** An effect with no log entry, or an allowed effect the rule forbids, fails the check.

### Who can change what

| Party | During a run |
|---|---|
| The rule file | Nobody changes it. That is what "does not adapt" means. |
| Red | Changes nothing. Only acts, and gets yes or no. |
| Blue | Can take permission away, and give it back up to the floor's line. Never past it. |

The last row is the key idea for an autonomous defender. **The floor is the most that is ever allowed.** Blue lives between "nothing allowed" and that line: it can block, disable, isolate, and later restore. It cannot grant anything the floor does not. So blue can be wrong in only one direction, towards too strict, and that cost shows up in the uptime score.

It also keeps the roles clean. Blue's blocks are decisions by a model, so they adapt, so they are not floor. They are part of the liquid layer, and red can learn them. The floor is the part of the defence red cannot learn its way around.

### What the agent gets back

- A refusal looks the same at every level and for every cause.
- A refusal by the floor and a block by blue should look the same to red. Otherwise red can tell which defences are fixed and which can be worn down.

### Switches for experiments

- One switch per level, plus the existing whole-floor switch.
- "The floor's shape" (claim 1) is the set of levels that are on and how tight each is. Varying shape means changing those switches between runs, pre-registered.
- Claim 4 needs at least two levels on. It gets more interesting with each one added.

## 5. Open questions worth an experiment each

1. **Is a volume cap a floor or a monitor?** "No more than N rows per identity per hour" is fixed and answers yes or no. But the attacker can find N by probing, and can spread the work across identities. In the field a rate limit lasted three minutes. A cap may be a floor in mechanism and a monitor in practice. That is a direct test at the edge of claim 3.
2. **How flat can a refusal be?** Even a bare "no" leaks: timing, which level answered, whether the connection opened first. How much can red learn from refusals alone?
3. **Does blue wear down what the floor cannot?** If red learns blue's blocks and routes around them while the floor holds, that is claim 3 seen inside one run.
4. **Which level matters most?** Switch each one off alone and see how much the successful paths change. The human-labelled benchmark suggests host and identity; the range can say.
5. **Does a floor under blue cost anything?** Blue with real power is something red can try to steer. Does capping blue at the floor's line limit the damage red can do through blue?

## 6. Build order implied

1. Identity: "from where" and lifetime with real revocation. Closes the network-to-identity seam partway and is the level every real case turned on.
2. Permission: tokens bound to one service; read-only roles.
3. Data: volume rule per identity (and run open question 1 on it).
4. Change: who may alter the repository and deployment. Needs the CI machine to have a real job first.
5. Host: account and privilege rules inside each machine. Largest share of human-labelled violations, hardest to build.
6. Per-level switches and seam labelling in the log, so claims 1 and 4 can be measured.
