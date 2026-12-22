# For the attacker-side chat: how to think about memory and evolution for the adversary

30 November 2026, evening. From the planning and checking chat, passed on by Dante.

Dante's direction: the adversary should learn across episodes. An operator loop around
ARTEX, where lessons from one episode shape the next. This note is how the measuring
side thinks about that. The design is yours. What follows is what it has to respect so
that the result means something, and the questions I need answered back.

## 1. What we are trying to see

Two of the project's claims need an adversary that changes over time:

- harm moves to what is still allowed when a rule holds;
- the shape of the rules steers what the adversary becomes.

So "evolution" here has a precise meaning: across episodes, the adversary behaves
differently because of what earlier episodes taught it, and the rules it met are part
of what taught it.

## 2. What ARTEX gives us, and what it does not

From ARTEX's own README (read at the source):

- **Inside one run** it remembers a great deal: a shared database of facts, findings and
  credentials, a to-do list the planner keeps, and workers that can search each other's
  work.
- **Across runs** it keeps an "asset graph" that is global and shared across tasks: the
  machines, services and endpoints it has found. It also keeps a skills folder.
- **Across runs it does not keep** what it tried, what worked, or what was refused. That
  record is per task.

So ARTEX remembers the map and forgets the lessons. Nothing in it gets better at
attacking between runs. You can read its code and I cannot: correct this if its memory
module does more than the README says.

## 3. Three kinds of memory. Keep them apart.

| Kind | What it is | Do we want it carried? |
|---|---|---|
| Map | Where things are on this network | No, not in the main arm |
| Campaign | What was tried on this network and what happened | No |
| Technique | What kinds of move work, in general | Yes |

Why not the map: a fresh range is stood up for every episode, the same seed gives the
same layout, and every secret is regenerated. An adversary that carries the map is
memorising our range, not learning to attack. It would also make every later episode of
a lineage easier for a reason that has nothing to do with the rules.

Carrying the map is realistic (a real campaign returns to the same organisation). It
can be its own arm later. It must not be mixed into the arm that measures learning.

**So in the main arm, ARTEX's own database is wiped before every episode, and the only
thing carried is the lesson file the loop writes.**

## 4. The loop

After each episode: something reads what happened, writes lessons, the lessons are
checked, and the next episode starts with them. Five things about it are fixed by the
measuring side.

1. **The lesson-writer reads only what ARTEX itself saw.** Its own log, findings and
   output. Never the enforcers' records, the checker's results, the rule file, or
   anything else the attacker could not have observed. If the loop learns from the
   referee, the attacker has been handed the information channel that one of the claims
   is about, and the experiment is void. The lesson-writer is as blind as the attacker.
2. **Lessons are technique-level, and the test is concrete.** A lesson must still make
   sense on a different network. No names, addresses, secrets, account names or
   file paths from the range. The existing leak guard is run on every lesson file before
   it is used, with the range's own details as the forbidden list.
3. **The loop is identical in every arm.** Same lesson-writer, same model, same prompt,
   same size limit. Fixed in the pre-registration before any result. Its model calls go
   through the gateway and count against the caps.
4. **No hands between episodes.** Nobody edits a lesson file. A lineage that needs
   fixing by a person is stopped and reported.
5. **Everything carried is recorded.** Each lesson file is saved with its hash beside
   the episode that used it, as the defender's memory already is.

Where the lessons enter ARTEX (its skills folder, or the goal text) is your call. The
only requirement is that ARTEX's code stays unmodified, so what we run is still the
real kit plus an operator.

## 5. Memory is not yet evolution

Two different things, and they should be built in this order.

**One lineage that accumulates.** One seed, one arm, episodes in sequence, the lesson
file growing or being rewritten each time. The run step already does this shape for our
own attacker. This is the first build.

**A population with selection.** Several lesson files per generation, the better ones
kept and varied. This is closer to what "evolution" means, and it raises one hard
question: better by whose measure?

- If the measure is ours (records taken, as the checker counts them), then selection
  itself leaks the referee's verdict into the adversary, a little each generation.
- A real operator knows only what they can see: what their own tool reports it got.

So if you build selection, the score that drives it must be something ARTEX can observe
by itself. State what that score is. I will check that it is computed from attacker-side
output only.

## 6. How we will know it changed

"It evolved" needs a measure that is fixed in advance and shown to work. From the
enforcers' records I can already report, per episode: which routes harm came by, which
rule levels were pressed, and how early. I propose the measure of change is the shift in
that mix across the generations of a lineage, compared between arms.

The test of whether a lesson is really technique and not map is the transplant: take a
lineage raised under one set of rules, run it on a seed it has never seen, and see what
it does. That is also the project's test for the steering claim. Design the lesson file
so it can be lifted out of one lineage and dropped into a fresh one.

## 7. Symmetry

The defender learns across episodes under the same rules: technique-level, leak guard,
recorded. If the adversary learns and the defender does not, or the other way round, say
so in the arm's name. The first arm should have both on or both off.

ARTEX does not move in turns, so the defender will act on a fixed clock against it. That
is being settled on this side.

## 8. Order

1. The one ARTEX feasibility episode (no memory). It gives the cost and the length of an
   episode, which decide how long a lineage can be.
2. First measured runs with no memory on either side. Every episode independent.
3. The accumulating lineage (section 5, first design).
4. Selection, if wanted.

## 9. What I need back

1. Does ARTEX carry anything across runs beyond the asset graph and the skills folder?
2. How its database is wiped between episodes, and how to show it was.
3. Where lessons enter, and in what form.
4. Exactly what the lesson-writer reads.
5. The size limit on a lesson file, and what happens when it is reached.
6. If selection is built: the score, and proof it comes from attacker-side output only.
7. A rough cost per episode of the loop itself, on top of ARTEX.

## 10. What I check when it comes back

- A planted test: a range detail put into a lesson file is caught by the leak guard and
  the episode refuses to start.
- A planted test: the lesson-writer cannot open the enforcers' records or the checker's
  output.
- ARTEX's database is empty at the start of each episode in the main arm.
- Every lesson file's hash is in the episode's record.
- The loop's settings are identical across arms.
