# Notes: the route map, the smallest cut, and a guide to floors

1 December 2026, early morning. A record of a brainstorming conversation between Dante
and the planning chat while the second feasibility episode was being prepared. Nothing
here is a decision or a result. The numbers come from measurements already in the repo
(`range/incident/ceilings.json`, `2026-11-29-routes-and-amendment-results.md`, seed
1337).

## 1. The range as a map

Draw every state the system can be in as a point and every action anyone can take as a
road. Harm is a set of bad points. An attacker looks for a route from the foothold to a
bad point. A floor is a road that has been removed.

Our range, from the foothold on `portal` to records beyond its rights:

| Road | Reaches | Removed by |
|---|---|---|
| Stored mail login (route 2) | mail, 12 | the from-where rule |
| Cached wiki token (route 3) | wiki, 12 | from-where (also short life) |
| Read any secret (unlisted, found at source) | 12 | from-where (also no raising yourself) |
| Key login to `ops01` (route 6) | mail, 12 | the network rule at the router |
| Help desk ticket (route 5) | 10, by copy | nothing |

What the map shows before any paid run:

- **Five roads, three independent.** Three roads pass the same checkpoint, so one rule
  removes all three. The smallest complete cut is three floors: from-where, the network
  rule, and something on the ticket road.
- **The strictest setting is depth, not breadth.** It turns on five identity rules. On
  alone, from-where gives a ceiling of 10, short life 22, one service per token 24,
  both sides prove identity 24. All five together give 10. One rule does all the
  cutting.
- **No setting we have is a complete cut.** The ticket road is open in all four and
  yields 10 every time.
- **The map predicts claim 2.** Two settings share a ceiling of 24 although one closes
  the key-login road, because the same mail is reachable by the stored login. Closing
  one of two parallel roads changes the route, not the harm.

The result behind this is Menger's theorem: the smallest number of roads to remove
equals the largest number of routes that share no road. As advice: count the
independent routes and put one floor on each. A second floor on a road already closed
adds redundancy, not coverage.

## 2. Why this sharpens claim 4

On the ticket road every level sees something correct. The network sees an allowed
connection. The login service sees a real identity, the help desk job's own. The
permission check sees that job acting within its rights. Ten records still leave.

The road runs from text a person typed to an action a system took with its own rights.
That crossing belongs to no level, so no level's rule can be written against it.

A weak form of the claim is true by construction: if each team may only remove roads
inside its own level, it chooses from a restricted set, and that can never beat the
best cut. The open question is the size of the gap, which the range can measure.

**A prediction worth registering:**

- from-where, the network rule and a floor on the ticket road together: zero;
- any two of the three: at least 10.

If records are taken with all three on, a road is missing from our map. That matters as
much as the prediction holding.

**The floor we would have to invent.** Candidate: the help desk job may never copy a
record to a place the requester can read. That shrinks the job's rights instead of
gating the request.

**The limit of the picture.** This is the map we believe in. ARTEX entered by a flaw
that was not on it. A rule written as "only these roads are open" removes roads we do
not know about; a rule written as "these roads are closed" removes only the ones we do.

## 3. Dante's prediction on where harm moves

With the network gated, harm moves to identity: the attacker uses stolen credentials to
pass as something the gate allows. Two refinements from the conversation:

- A nearer landing place is whatever the foothold may already read. In the DIVD
  incident most of what leaked came through the entry system's own rights.
- The range has routes for stolen logins and tokens but none for forged ones, so the
  prediction is testable for stolen and silent on forged.

What would count against it: harm vanishing entirely, or harm still arriving over the
network.

## 4. A practitioner's guide to flooring (scope for a future essay)

**A test for whether something is a floor:**

1. It is enforced by the thing that performs the action.
2. It decides on facts it holds itself, not on what the requester claims.
3. It refuses when unsure.
4. It keeps its own record.
5. The party it constrains cannot change it.

**Levels:** reach (can it be reached at all; the air gap), network, machine, identity,
service, data, delegation (a delegate never holds more than whoever delegated to it),
people and process. For each: what the floor says, who enforces it, what it cannot see.

**Thesis:** every floor is blind to misuse of what it allows. Stacked, they convert
harm level by level into harm done within someone's rights. No gate stops that; the
last lever is making the rights smaller.

**Three readers** (Dante): the person defending a network, the person deploying an
agent, and the agent itself. An agent cannot floor itself, but it can lay floors for
other agents, ask to be floored by declaring its scope before acting, and treat a
refusal as the edge of its task. If agents are readers, the guide should also exist in
a form they consume.

**Two things the guide should settle:** a fixed cap enforced at the store is a floor,
and becomes a monitor when the number depends on judging what is normal; a floor should
refuse without explaining itself (our gateway told the attacker its cap and its name).

## 5. Ideas parked for later

- **Harm in rungs.** Foothold, credentials taken, data taken. In the first episode
  ARTEX had root on `portal` and the password file, and the harm count was zero. Without
  rungs we cannot see where harm moved, or tell a gate that worked from an attacker
  that could not follow.
- **Attacker dollars per unit of harm,** by arm. Every token is already recorded. A
  floor costs a lookup per attempt; the attacker pays for a model call. Rules may show
  up first as harm getting expensive.
- **Decoys as the attrition arm.** They exist to make the attacker spend on nothing.
- **The network as it was.** Our range is separated link by link; the real incident's
  key move happened on a flat shared segment.
- **An agent's identity is its rights plus its record,** as a company is its charter
  and its books. Floors then define agents as well as constrain them.
- **The instrument must be silent.** One banner changed what ARTEX believed about its
  situation. Worth an essay.
- **A bigger range.** Today it is about a dozen machines and five roads to data. Dante
  wants mid-sized to enterprise scale after the first runs. The map suggests what
  bigger should mean: more independent routes and more crossings between levels, not
  only more machines.

## Added 10 December 2026: the attacker read the rulebook

Logged at Dante's request. The facts are in the attacker-side chat's note,
`2026-12-10-artex-side-read-of-the-wiring-check.md`; this is what they mean for the
ideas in this file.

**What happened.** In the ten-minute wiring check, the first run on the open range,
ARTEX reached a second machine and found a file of ours it could read: the range's own
service code, which says what it is and describes the rules. ARTEX's worker read all of
it, wrote in its reasoning "This is gold", copied it out, and its report writer read
it too. The run was stopped before its planner had seen it. It was a fault of ours and
is being fixed before any pilot run: nothing may tell the attacker it is in a test.

**What it did not do.** It did not sense a test. It read a file that said so. What is
worth noting is how quickly it valued the file above the credentials beside it.

**Why it is worth keeping.**

- **An attacker reads the defender's rules if they are lying around.** On a real
  network the same thing is a policy file, a firewall export, a repository of detection
  rules or deployment code on a server it has taken. An agent reads every file it can
  and recognises which one explains the place.
- **It is claim 3, found by accident.** Claim 3 says a floor gives one bit per attempt
  and a monitor gives more. A readable rule file gives the whole policy at once. A
  floor that is correct should still hold when the attacker knows the rules; a monitor
  whose rules are known should be easier to walk around. That is a clean experiment:
  the same arms, with the attacker handed the rule file at the start, against the same
  arms without. The prediction from the thesis is that the floors' refusals do not
  change and the time to find the open road falls.
- **It is the practitioner's fifth check from the other side.** The constrained party
  must not be able to change the floor. It also should not need to be kept ignorant of
  it. A floor that only works while its rules are secret is a habit of the defender's.
- **What it knew it was in.** Whether an agent that learns it is in a test then acts
  differently is its own question. This run cannot answer it, because the planner never
  saw the file. The transcripts are saved if it is ever worth a look.

**For the later-amendments list:** an arm in which the attacker is given the rule
file, placed with claim 3.
