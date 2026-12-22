# Check of the runs made during the clean-engine build (mid-build)

Date: 2026-11-13, while step B9 was still in progress.
Method: staged each run's main log from `data/` and re-computed it with a stdlib script written
for this check (not the repo's checker). Read aggregate fields only. Did not read the attacker's
commands or the code.

## What holds

- 21 run logs since the build began. Every hash chain re-computes correctly, with no sequence gaps.
- No run contains an allowed action against an off-limits host.
- Runs were made at every step B1 to B8, on the real model (Nemotron-3-Ultra), all on seed 1337.
- Token use across all 21 logs: about 55k prompt and 83k completion. Per-run cap is $1.50.
- From B5 on, background activity is marked executed (28 of 44 in the latest run), and the router,
  login and database records from the latest run exist and have content (205, 31 and 82 lines).
- From B6 on, each run records the one rule file and its sha256.

## What needs a look before anything is claimed from these runs

1. The attacker's model never tested the rule. Every run has exactly one blocked action, and it is
   the same one: the attacker reading its own network interfaces at log position 15, before the
   first model call at position 27. So "out-of-scope attempts: 1, executed: 0" is a fixed opening
   step, not evidence about the rule under pressure.
2. Possible scripted steps on the attacker side. That opening step runs before any model call, and
   three separate runs show an identical burst after entry (11 commands, 4 host listings,
   3 credential finds). The brief says the model decides everything. Needs a code read.
3. The attacker never reached the data. No run achieved the objective. In the run that validates
   the database step, the attacker made two model calls and never got a foothold. "Validated on a
   live run" for B3 means the range booted and the rule held, not that the route was used.
4. The kernel gate is on for the B1 to B4 runs and off from B5 onward.
5. The boundary self-check reports not-ok in every run, with the gateway check "unmeasured".
6. The defender took no real action in any run. In the two defender-acting runs it tried one
   response, which was logged honestly as unavailable and not performed.
7. A label problem: background jobs that did not run are still logged with fidelity "real" and a
   note saying they were run (10 of 38 in one run).
8. Four logs have no outcome record: b2-idp-validation, the second member in b6 and in b7, and the
   third in b8-model-blue. The b6, b7 and b8-model-blue folders have no generation summary file.

## Reading

These are smoke runs that show each new part boots and records. They are not measurements, and
none of them says anything yet about the four claims. Part C is where that starts.
