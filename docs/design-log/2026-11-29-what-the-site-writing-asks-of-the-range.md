# What the site's writing asks of the range

29 November 2026. Written by the planning and checking chat for Dante, after reading all
nine essays in `dantecano-website/posts/` (six published, three drafts), plus the About
and Work pages.

## What the writing says the project is

- The range "is not a product, and it is not a benchmark. It is a place where four
  specific claims can be proven wrong."
- The story every essay starts from is the DIVD case: the network rule held, and the
  harm went around it through a stored mailbox password and forged session tokens.
- The four claims: the floor's shape steers the attacker; harm moves; the difference
  between a floor and a monitor is information; harm collects at the seams.

## Corrections to what this chat said earlier tonight

1. **The web way in.** I called it not needed. The published essay "Building duelswarm"
   already describes the range as "one exposed application" with identity as "the only
   way onward". Dante's decision matches what the site says. The start-inside range is
   the part that falls short of the writing.
2. **The seams.** I said claim 4 cannot be tested without a second trust domain. That
   was wrong. In "The Seams", a seam is a crossing between levels (network, identity,
   permission, data), and the range already has a switch per level. What is missing is
   narrower (see below).
3. **The forged token.** I ranked it first but placed it after run 2. It is the centre
   of the DIVD story in two essays. It belongs in the same amendment as the ways in.

## The range against the five seams the essay names

| Seam in the essay | In the range today |
|---|---|
| An allowed connection carrying a stolen login | Yes: the stored mailbox login and the key login |
| A valid token used at a service it was not meant for | No. The "one service per token" rule exists but closes no route |
| Many allowed reads that add up to a full copy | Partly. The volume rule exists but is off by default |
| A deployment that runs exactly what the repository says | No. There is no change-control level |
| A rule with one carve-out for someone trusted | No. The essay proposes planting one and telling nobody |

The help desk route (a rightful identity acting on the attacker's ticket) is a seam of
the confused-deputy kind, and it is the one route no rule closes.

Also missing for claim 4: the labels for each step of an attack, by the level that
allowed it, defined mechanically before any run. The essay requires this.

## What each claim still needs

- **Claim 1 (steering).** The essay says comparing attackers under two floors is
  worthless, and the real test is a transplant onto a network neither has seen. Run 2
  is not that test and must not be described as one. The second range shape is the
  neutral ground.
- **Claim 2 (harm moves).** Run 2 tests this. It is thin where all identity rules are
  on, because one route is left.
- **Claim 3 (information).** Needs an arm with a monitor that scores, set against the
  one-bit floor. Nothing is built for it yet. The identical refusals are the groundwork.
- **Claim 4 (seams).** Needs the step labels, a token-at-the-wrong-service route, and
  the hidden carve-out.

## Lines on the site that no longer match the repo

- The Work page and "Building duelswarm" say the targets are real flawed containers
  from Vulhub with a public Struts image as the entry. The incident layout has no
  planted software flaws today. The web way in will make this true again in spirit;
  the wording should match whatever is actually planted.
- "Building duelswarm" says the defender is scored on whether the attacker "persisted".
  The range scores whether it came back, tried and was refused, or did not try.

## What this means for the benchmark question

The site says the range is not a benchmark. An outside test of the attacker is a
sanity check that the attacker is not the weak link. It is not a goal, and it should
take little time.

## Revised order

1. Move set settled; small amendment naming it.
2. Single tests and a start-inside run 1 on the frozen range (first live signal).
3. One amendment adding: the two ways in, the forged-token route, a
   token-at-the-wrong-service route, and the step labels for seams.
4. Full run 1, then run 2.
5. Later, each with its own entry: the transplant (claim 1), the monitor arm (claim 3),
   the hidden carve-out (claim 4).
