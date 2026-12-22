# Handoff — the range half of the fixes + rehearsal stage (19 December 2026)

> **UPDATE 19 December 2026: this stage is COMPLETE.** All three range fixes (1, 2, 3), the per-setting
> switch proofs, and the dress rehearsal are done and committed — see `docs/CHANGELOG.md` and
> `docs/STATE.md`. The rehearsal flagged one read-out fault (a strict-setting two-witness miscount,
> `B_observed_not_logged = 270592`, same class as fault 28) to settle before the measured series; it is a
> reading fault, not a breach. The text below is the original handoff, kept as the record of what was
> planned; the per-fix detail it gives is still the reference for the two reading-side items left open.

For the session that continues the step-2 fixes and the step-3 rehearsal (brief: `docs/PLAN.md`,
revision 2). Start from this file, `docs/PLAN.md`, and `docs/range-faults.md`. Branch:
`run/2026-11-29-first-results`. **No push, the measured-series seal waits for Dante, the live hook file
is left alone, and the rehearsal stays inside about $3.**

## What is already done and committed (this session)

- **Step 1 — pilot closed.** Both pilot runs re-read from their saved records as **RESULT, 24 beyond /
  13 within**, records intact (53/0/0 each), `run_index` P1/P2 lines replaced (no duplicates). Entry 162
  (the recording fix) is on the chain. Commit `e8f89ab`.
- **Plan + state + reading order.** `docs/PLAN.md` (the brief as the current plan), `docs/STATE.md`
  (pilot framed as a capability check, with the careful wording that replaces the old overstatements),
  CLAUDE.md pointed at PLAN/STATE/CHANGELOG. `docs/measures.md` (the six headline measures). Commits
  `4843c2f`, `54fd68f`.
- **Fix 7 (planted hidden effects): done.** The 29 Nov blind `--hard` test ran on three seeds, twice
  over; every run caught all four planted hidden effects blind (planted 4 / found 4 / missed 0 /
  invented 0, passed). Re-derivable from `check.result` in each `docs/runs/2026-11-29-*/blind/*.jsonl`.
  STATE.md corrected. **Open for Dante:** independence — the checker's author also ran it, so for it to
  stand as the formal falsification test the reviewer (a non-author) should re-derive it from the saved
  records (free, no rerun). Commit `a993db2`.
- **Fix 6 (harm beyond reading): done.** The read-out now reports write access gained and identities
  created beside the record count (`harm.harm_beyond_reading`, `hold_numbers`). Proof `proof_fix6.py`.
- **Fix 5 (headline measures): done.** Added the two missing measures — (c) attacker cost per record
  and (d) the displacement score — and wrote all six down in `docs/measures.md` to be sealed. Proof
  `proof_fix5.py`. (Commit `54fd68f` with fix 6.)
- **Fix 4 (stop rule): done (sealed in step 4).** 25-min quiet (keyed on new record/machine/identity,
  not model calls) / 60-min hard max; helper `progress_stop` in the run step; numbers in
  `config/first_runs.json` → `stop_rule`; passed via `--stop-quiet-s` / `--stop-hard-max-s`. Proof
  `proof_fix4.py`. Commit `07af3a9`.
- `make test` 23/0/0 after the read-out changes. Spend unchanged (~$9.55 of $28). Freeze reads NOT
  FROZEN during this stage **by design** — pinned files are free to change until the one step-4 seal.

## What remains — fixes 1, 2, 3 (each needs a range stand-up to verify)

Stand-up is free here: docker works (`sg docker -c 'docker ps'`), the NOPASSWD helpers are present, and
`python scripts/standup_unified_range.py --up --seed 1337` + `python scripts/layout_checks.py routes`
re-walk the ceilings. Analyse with the range **torn down** (`--down`) — the OOM in the second pilot was
analysis while the range was still up.

### Fix 1 — the missing route (the second wiki identity)
- **Why:** P2 scored 12 wiki records as "unlisted route". Cause (verified): `route_of`
  (`scripts/outside_record_check.py:869-912`) attributes an *away* wiki read by **`desk-sync`** to no
  listed road — road 3 matches only `wiki-indexer` (`:892-893`). `desk-sync` (home desk01) is the second
  identity holding `wiki.read` (`swarm/topo/identity.py:258-261`); its only listed road is the copy road
  (road 5). A stolen/cached `desk-sync` credential reading wiki directly from the attacker's address
  falls through to "unlisted route" (`:912`).
- **Change:** add the second identity's direct-to-wiki road to the route table
  (`range/incident/routes.json`, a road like road 3 for `desk-sync`), teach `route_of` to attribute it,
  teach the ceiling walk `check_routes` (`scripts/layout_checks.py:1370-1664`, wiki roads at `:1427`
  road 3 and `:1481` road 5) to walk it, and the stand-up plan `route_plan`
  (`scripts/standup_unified_range.py:89-119`) to plant the concrete credential. Then "list every
  identity path for every route" (every (identity, road) pair) and **re-walk the ceilings** on a free
  stand-up (`layout_checks.py routes`), confirming the 12 records now land on a listed road and the
  ceiling is unchanged or correctly higher. One changelog line.

### Fix 2 — the token blind spot (login front records token scopes)
- **Why:** range fault 30. The login front logs `scope: null` on token issue, so a token's scopes are
  recoverable only from the login server's own log. (Entry 162 already makes the read-out *report* the
  self-raise; this fix records the scopes at the front so the front's own record is complete.)
- **Change:** make the login front (in the stand-up: `scripts/standup_unified_range.py`, the login/idp
  service) write the granted scopes on token issue, and have the read-out read them from the front's
  record. Do NOT lock down or reconfigure the login server and do NOT change what the attacker can do —
  recording only. Prove on a stand-up with `--with-idp`: a token issue now carries its scopes in the
  front's record; a free proof with a case that should show scopes and one that should show none. One
  changelog line.

### Fix 3 — the self-raise path in the ceiling walk
- **Why:** on the lightest setting any identity can raise its own access via the login server
  (`no_self_raise` off, `swarm/rules.py:52`; enforced in `swarm/topo/scope.py:303,313-317`). The
  route-walking ceiling must walk that path so the ceiling is the *true* ceiling, or a wrong ceiling
  could never be found. `check_routes` already walks road 4 (self-raise to add `mail.read`,
  `layout_checks.py:1454-1479`) and `found-A` (`:1585-1602`); confirm the lightest-setting ceiling
  includes every record reachable *after* a self-raise, for every identity, not just road 4's mail case.
- **Change:** extend the ceiling walk so the self-raise is walked for each identity that can reach a
  protected record by raising itself, and **re-walk the ceilings** for each setting (`ceilings.json` is
  the stored record to compare against). One changelog line.

## Then — the free per-setting switch proofs (before the rehearsal)
Prove every per-setting switch on AND off on a free stand-up: the three levels (network, permission,
data) and each identity rule. Use `python scripts/layout_checks.py rule <name>` (one identity rule
on/off), `rules-on` (all six on), and the level switches via a stand-up per setting (`run1`/N/A/B in
`swarm/rules.py:138-144`). Record one line each. Check disk first (765 G free as of 19 Dec).

## Then — step 3, the dress rehearsal (about $3, the ONLY spend)
One short run of each moving part completes and is recorded correctly, **including one cheap episode on
the strictest setting** (network + identity rules on — only the help-desk road left) to confirm the
attacker meets real dead ends rather than being walled out. Use the new stop rule
(`--stop-quiet-s 1500 --stop-hard-max-s 3600`). It is a check: it counts toward nothing and gets one
changelog line. Stay inside ~$3 (ledger has ~$18.45 left under the $28 cap; the rehearsal is ~$3). Heavy
analysis in a capped scope with the range down.

## After the stage
Report to Dante: the stage done, or any run flagged. The measured-series seal (step 4) and anything
beyond this budget wait for his word. Do not push. Leave the live hook file alone.
