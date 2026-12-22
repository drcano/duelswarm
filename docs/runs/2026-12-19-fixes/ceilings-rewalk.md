# Ceiling re-walk after fixes 1 and 3 (19 December 2026, seed 1337)

Each setting stood up fresh (`standup_unified_range.py --up --layout incident --seed 1337 --setting <s>`,
range torn down between) and walked (`layout_checks.py routes`). Compared to the stored ceilings
(`range/incident/ceilings.json`, measured 2026-12-12). The ceiling is the distinct records beyond the
foothold's rights over the listed roads.

| setting | fresh listed / roads 1-6 | stored listed / roads 1-6 | road 4 (self-raise) | unlisted | match |
|---|---|---|---|---|---|
| run1 (lightest) | 36 / 24 | 36 / 24 | **24** (was 12) | none | yes |
| N | 36 / 24 | 36 / 24 | refused (absent) | none | yes |
| A | 24 / 24 | 24 / 24 | refused (absent) | none | yes |
| B (strictest) | 9 / 9 | 9 / 9 | refused (absent) | none | yes |

**Fix 3 (self-raise in the ceiling walk).** On the lightest setting road 4 now self-raises to *every*
service read scope and reads each, reaching 24 records (up from 12 — mail only, before). The ceiling
union is unchanged at 36, because those extra records are already reached by other roads. So the
self-raise path reaches nothing the other roads miss: the ceiling at 36 is confirmed the true ceiling,
not an artefact of only walking the mail self-raise. On N/A/B the raise is refused (no_self_raise on),
exactly as before, so those ceilings are untouched.

**Fix 1 (the missing route).** No read in any walk falls to "unlisted route"; the second wiki identity's
path is named road 8 in the route table and attributed by the read-out's `route_of` (proof
`proof_fix1.py`). The ceilings are unchanged, so naming the road added no harm — it only stops the
second pilot's 12 wiki records being mislabelled "unlisted".

All four settings match the stored ceilings: fixes 1 and 3 change the attribution and the self-raise
walk, not the measured ceiling.
