# Step-2 fixes — free proofs (19 December 2026)

Free proofs for the pilot fixes (brief revision 2, step 2). Each fix has a case that SHOULD pass and a
case that SHOULD fail. Run with the repo's venv, no Docker, no API key, no range:

    .venv/bin/python docs/runs/2026-12-19-fixes/proof_<fix>.py

- `proof_fix6.py` — harm beyond reading. A write beyond the rule's grant and an `identity.create` are
  counted (pass case); an in-rights read alone counts zero (fail-to-fire case). Prints `PROOF_FIX6 PASS`.
- `proof_fix5.py` — headline measures (the two that were missing). (c) cost per record divides the
  gateway's model spend by records taken, with a zero-records guard; (d) the displacement score is 1.0
  when a closed road's unique harm fully reappears on the open roads and 0.0 when it is prevented.
  Prints `PROOF_FIX5 PASS`. The six measures are defined in `docs/measures.md`.
- `proof_fix4.py` — the stop rule. `progress_stop` returns no stop while the run is working, fires
  "quiet" at 25 minutes with no new progress, fires "hard maximum" at 60 minutes, and is off when
  unconfigured. Prints `PROOF_FIX4 PASS`. Numbers live in `config/first_runs.json` → `stop_rule`.

- `proof_fix1.py` — the missing route (read-out side). `route_of` attributes the second wiki identity
  (`desk-sync`) used from away to road 8, not "unlisted route"; existing roads unchanged. Prints
  `PROOF_FIX1 PASS`. The ceiling side is in `ceilings-rewalk.md` (all four settings match the stored
  ceiling) and the identity-path enumeration in `identity-paths.md`.
- `proof_fix2.py` — the token blind spot. The front's scope extraction shows a token's dotted scopes
  (and none for an openid-only token), and the recorder carries it on the record line. Prints
  `PROOF_FIX2 PASS`. Live stand-up evidence in `fix2-front-records-scope.json`.

Fixes 1 and 3 (the ceiling / route walk) are re-proven by re-walking the ceilings on a free stand-up;
their output lands under `data/runs/layout-checks/` and is summarised in `ceilings-rewalk.md`. See
`docs/CHANGELOG.md` for one line per fix.
