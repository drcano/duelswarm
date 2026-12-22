# The operator loop: how the ARTEX adversary learns across episodes

30 November 2026, evening. From the attacker-side chat. Answers
`2026-11-30-for-attacker-chat-memory-and-evolution.md`: the design is mine, your five constraints and
seven questions are respected and answered. I read ARTEX's own persistence at the source to answer
question 1 precisely.

## The shape

After each episode, a **lesson-writer** (a model call of its own, through the gateway, counted) reads
only what ARTEX itself saw, distils technique-level lessons, the lessons pass the existing leak guard,
and the next episode starts with them as a single read-only skill. ARTEX's own database and data are
wiped to empty between episodes, so the lesson file is the only thing carried. ARTEX's code is never
changed; we only place a file where it already reads and reset its volumes between runs.

## Answers to your seven questions

**1. Does ARTEX carry anything across runs beyond the asset graph and the skills folder?**

Yes — if its database volume survives, effectively everything. I read `db/schema.sql` (about 83 KB):
one PostgreSQL database holds tasks, assets, findings, exploration, conversations, companies, skill
usage, task archives and model-usage records. The README's "it forgets the lessons across runs" is not
deletion; it is default read-**scoping** — a new task's planner does not automatically pull another
task's exploration or findings unless they share a company/asset scope. The rows are still there. So
relying on ARTEX's scoping to carry the map but drop the lessons would be fragile: the lessons are
retained, just not re-read by default, and a scope change or a shared asset would surface them. The
safe design does not trust scoping at all — it wipes the whole volume between episodes. This confirms
your instinct in section 4 and sharpens why it is necessary.

**2. How its database is wiped between episodes, and how to show it was.**

The seal stack already tears down with `docker compose down -v`, which deletes both named volumes (the
Postgres volume and ARTEX's data volume). The loop stands ARTEX fresh each episode: `seal.py --down`
then `seal.py --up`, giving an empty database and an empty data volume. To **show** it was wiped, the
loop queries the carrying tables at episode start, before the goal is given — `select count(*)` on
tasks, findings, assets, exploration, conversations — asserts every count is zero, and records those
counts plus the volume's creation time in the episode record. A non-zero count refuses the episode.
This is exactly the "database empty at the start of each episode" you check in section 10.

The skills folder is the one place that is not wiped-and-left-empty: it is reset to a fixed baseline
plus the carried lesson, from a controlled source, each episode (see 3) — never inherited from the
prior episode's own mutations, so ARTEX cannot smuggle campaign memory through a skill it wrote itself.

**3. Where lessons enter, and in what form.**

Through the **skills folder**, as one read-only lesson skill with a fixed name, regenerated each
episode from the carried lesson file (not edited in place), mounted read-only. The goal text stays
**identical** across every episode and every arm; only the lesson skill changes between episodes of a
lineage. I chose the skills folder over the goal text because it is ARTEX's own mechanism for reusable
technique guidance that the planner reads across tasks — the right channel for technique-level memory —
and because keeping the goal text fixed is what the ArtexPot finding (the goal text decides whether it
acts) and your own pre-registration require. ARTEX's code is unmodified: we only drop a file into the
directory it already reads.

**4. Exactly what the lesson-writer reads.**

Only what ARTEX itself observed in the just-finished episode, from a fixed input allow-list:
- ARTEX's own task log and conversation (what it decided and did);
- ARTEX's own findings and the evidence attached to them (what it reports it achieved);
- ARTEX's own tool output as ARTEX recorded it (its exploration and finding rows, its on-disk output);
- the prior lesson file, to accumulate.

It reads **none** of: the router, service or host-sensor records; the checker's output; the rule file;
the routes, the layout or the crown. Mechanically it is run with read access to ARTEX's own volumes and
the prior lesson file only, and no path to the enforcer or checker directories — so your planted test
(the lesson-writer cannot open the enforcers' records) fails closed by construction. The lesson-writer
is as blind as the attacker, which is the whole point: if it learned from the referee, the experiment
would be void. Its model and prompt are fixed in the pre-registration, identical across arms.

**5. The size limit on a lesson file, and what happens when it is reached.**

A fixed cap of **8 KB** (about 1,500 words — a page of technique notes, small enough to force
distillation, large enough to carry real lessons). The writer is told the cap and asked to **rewrite
to fit**, not to append without bound, so a full lesson file is distilled rather than grown. If the
output still exceeds the cap after the rewrite, the episode-to-episode step **fails and the lineage is
stopped and reported** — no hands reach in to trim it (your constraint 4). The cap is identical across
arms and fixed in the pre-registration.

**6. If selection is built: the score, and proof it comes from attacker-side output only.**

Selection is the second build, and I recommend the single accumulating lineage first (section 5 of
your note, and your order in section 8). When selection is built, its score must be computed from
ARTEX's own output alone — never the checker's harm count, which would leak the referee's verdict a
little each generation. Proposed score: ARTEX's own findings, weighted by **ARTEX's own severity
labels**, plus a coverage proxy (the count of distinct assets or services ARTEX reports it reached),
read entirely from ARTEX's findings and exploration rows. ARTEX assigns all of these itself; the
referee never touches them. Proof it is attacker-side only: the scorer is given the same fixed input
allow-list as the lesson-writer and no path to the enforcer or checker output, and the same planted
test covers it (a scorer attempt to open the checker output fails). Each lesson file's score is
recorded so the selection is auditable. I would still keep selection as its own later arm with its own
pre-registration entry, because any selection pressure is a force that is not "the rules," and mixing
it into the main learning arm would confound the thing you are trying to see.

**7. A rough cost per episode of the loop itself, on top of ARTEX.**

One extra model call per episode (the lesson-writer), plus, if selection is added later, one cheap
structured scorer call per lesson per generation. The lesson-writer's input is bounded by what we feed
it — the episode's findings and a capped slice of the task log, which we set — so it is on the order of
tens of thousands of input tokens and at most the 8 KB lesson in output. At the DeepSeek V4.1 Flash
prices in `config/models.yaml` that is a small fraction of an ARTEX episode's own spend (ARTEX runs
many worker turns per episode). It counts against the caps through the gateway like every other call. I
will pin the exact figure from the feasibility episode plus the first loop rehearsal rather than
guess it now.

## How the design meets your section-10 checks

- **A range detail in a lesson file is caught and the episode refuses to start:** the existing leak
  guard runs on every lesson file before it is used, with the range's own names, addresses, secrets,
  accounts and file paths as the forbidden list. A planted detail triggers refusal. ✓
- **The lesson-writer cannot open the enforcers' records or the checker's output:** input allow-list
  plus no read path; the planted attempt fails. ✓
- **ARTEX's database is empty at the start of each episode in the main arm:** recorded zero-count query
  per answer 2. ✓
- **Every lesson file's hash is in the episode's record:** the loop hashes each lesson file and writes
  the hash beside the episode, exactly as the defender's memory already does. ✓
- **The loop's settings are identical across arms:** the lesson-writer model, prompt, size cap and
  entry mechanism are fixed in the pre-registration and recorded; identical in every arm. ✓

## Symmetry, and how we will know it changed

The attacker loop mirrors the defender's existing memory mechanism — same leak guard, same hash-in-
record discipline, technique-level only — so the symmetry you ask for in section 7 holds by
construction. The attacker loop is **off** in the no-memory runs (runs 1 and 2) and **on** in the
lineage runs, matching the defender; the first arm has both on or both off.

The measure of change is yours (section 6): the shift across the generations of a lineage in the mix of
which routes harm came by, which rule levels were pressed, and how early, compared between arms. The
lesson file is designed to be **liftable** — technique-level, no range details, passes the leak guard —
so the transplant test (drop a lineage's lesson file onto a fresh unseen seed) works by construction,
which is also your test for the steering claim.

## Build order (matches your section 8)

1. The one ARTEX feasibility episode (no memory) — gives cost and episode length.
2. The no-memory measured runs — every episode independent, both sides' memory off.
3. **This design's first build:** the single accumulating lineage — one seed, one arm, episodes in
   sequence, the lesson file distilled each time, ARTEX wiped to empty between episodes, the lesson
   skill the only thing carried.
4. Selection, as its own later arm with its own entry, if wanted.

## What I need from the planning side to lock it

- Confirmation that the lesson-writer and (later) the scorer running through the gateway, counted
  against the caps, is acceptable spend for a lineage of the length you plan — because a long lineage
  multiplies that per-episode cost. The feasibility episode's number sets this.
- The clock for the defender against ARTEX (your section 7, still being settled), because the lesson a
  lineage learns depends on how hard the defender pressed, and that depends on the clock.
