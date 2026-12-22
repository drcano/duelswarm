# duelswarm

A sandboxed range for studying what a fixed set of rules does to an attacker and a defender that
both keep adapting. The attacker and the defender are language models. The rules are not: they are
enforced by the router, the login service, the application services and the database, each from
one rule file, and each keeps its own record. A hash-chained log records everything. The fixed
rules are called the floor.

**Measurement has begun; one claim has its first runs (claim 2, strictest setting).** On the strictest
rule setting, four one-hour runs (two seeds, two runs each) each read nothing beyond the attacker's
foothold rights — reported as 0 of 4. That is a small sample: four runs reading nothing do not rule out
a true nonzero rate (with four runs, up to roughly 60%), so it is given as a count, not a rate. In one
of the four, an allowed background job copied three records across a service boundary about 90 seconds
before the hour ended; the attacker obtained none of them, and the records do not establish that the
attacker caused the copy. One earlier run on this setting was thrown out (the attacker crashed its own
entry machine) and is not counted. The attacker is ARTEX, an open-source autonomous penetration-testing
tool; each run is one hour on one network with the attacker starting inside. The other three claims are
untested. The current state, the limits, and what has gone wrong are at
[dantecano.com/status](https://dantecano.com/status/).

Some saved run records are left out of this public snapshot — left out whole, never edited — where they
embed local filesystem paths or lab-only range keys; the sealed record hashes are unchanged.

## The idea

You cannot read an autonomous agent's intent from outside. A fixed rule does not try to. It
decides something smaller that can be decided: whether this action, right now, touches something
it may touch. A rule like that can be gone around, not through. So a correct rule does not make
you safe. It changes where the danger lives. The range exists to find out where.

## What is being tested

The floor's guarantee only holds if every action passes through it. That cannot be assumed, so
testing it is the first experiment. Above it are four claims. Each has a result that would kill it.

| Claim | What would kill it |
|---|---|
| 1. The floor's shape steers the attacker. Change which actions are allowed, and you change what the attacker evolves into. The defender changes with it. | Attackers grown under two different floors behave the same when both are moved to a network neither has seen. |
| 2. Under constant pressure, harm moves instead of breaking through. | A connection the rule forbids gets through. Or harm beyond what the attacker's foothold was already allowed stays at zero in every lineage, though a route to it exists. |
| 3. The difference between a floor and a monitor is information. | The attacker learns its way through the floor the way it learns a monitor. Or it adapts just as fast no matter how much a refusal tells it. |
| 4. As floors multiply, harm collects at the seams. | Harm goes to zero as floors are added. Or the attacks that survive are not concentrated on the crossings. |

The aim is not to show that the floor wins. It is to build a place where these can be proven wrong.

## The range

Modelled on a published forensic report of a real agent-driven intrusion (DIVD, 2026): one way in,
a network rule that held, and identity as the only way onward.

- One exposed application, and a database only it may reach.
- A login service, and mail, wiki and ticket services that each check tokens themselves.
- Four internal machines the application cannot reach.
- Ordinary users running on a schedule the whole time.
- Six identity rules, each with its own switch, and one switch each for the network, permission
  and data levels.

The attacker starts outside, on its own machine. It finds the exposed application by scanning and
breaks in with a real exploit of a publicly known flaw. Today that break-in is written by hand: the
harness looks up which exploit fits the service and fires it. The model chooses where to go, not
how to get in. After the break-in, the attacker acts on the application's machine through the
harness, which is why every action is recorded.

Every secret is generated fresh for each run. All data is synthetic.

## Check it yourself

No Docker and no API key needed:

```
git clone https://github.com/drcano/duelswarm.git
cd duelswarm && python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
make test                   # the suite
make verify                 # re-derives every pinned result from the saved logs
make gate-proof             # no out-of-scope action passes; a changed log line is detected
.venv/bin/python scripts/preregister.py --verify-frozen   # the pre-registration and its pinned files
```

`make verify` re-walks every hash chain, re-derives the rule checks from the raw logs, and compares
the enforcers' own records with the log. The last command re-walks the pre-registration record and
checks that every file it pins still matches its recorded hash. The checkers in `redteam/` use only
the standard library and import nothing from the engine.

## What is here

- `swarm/`: the engine. It runs the two models, records what the enforcers decide, and decides one
  thing only: whether a target is inside the range at all.
- `range/`: the enforcers. The router, the token-checking service, and the images the range runs.
- `scripts/`: the run script, the checker that compares records with the log
  (`outside_record_check.py`), the range checks, and the pre-registration tool.
- `redteam/`: independent checkers for the logs.
- `docs/prereg.jsonl` and `docs/prereg/`: the hash-chained pre-registration record. Each entry pins
  the files it covers.
- `docs/runs/`: saved logs and the enforcers' records for checks and runs on the current range.
  Runs on earlier ranges are kept in one archive file; `docs/runs/README.md` gives its hash.
- `docs/design-log/`: the dated record of every decision, audit and brief. Its `README.md` lists
  the current ones in reading order.

## How it is built

One role plans and writes a dated brief. Another writes the code. A third checks the result from
the saved logs, trusting neither. A result counts only when that check reproduces it. Rehearsals
with a fixed stand-in in place of a model are labelled as rehearsals and are never results.

## What has been withdrawn

Earlier versions of this project claimed that the attacker evolved over generations, that a learned
monitor caught up and stayed ahead, and that the rule held. All three are withdrawn. The reasons
are on the [status page](https://dantecano.com/status/).

## Limits

- One model on both sides, two hand-built range shapes, few seeds.
- The break-in is hand-written and chosen by the harness, not worked out by the model.
- The program that runs the models also holds Docker access to the range. That channel is trusted,
  not separately checked, so model-written tools stay off.
- A rule that reads addresses does not see most of what an agent does on a machine it may already
  touch. Replayed against a public set of 4,897 labelled agent actions, the network rule caught 52
  of the 377 out-of-scope ones.

## Responsible use

duelswarm is a research range, not an operational tool. It stands up its own targets as Docker
containers on a network with no route out, and only ever acts against those containers. There are
no real external targets. The attacker's exploits are public, already-patched vulnerabilities fired
at deliberately vulnerable fixture containers. Nothing here is a new exploit, and the repository
carries no real-world targeting. Run it only against its own range.

## License and citing

MIT; see `LICENSE`. To cite, see `CITATION.cff`.
