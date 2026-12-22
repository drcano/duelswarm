# How the real attackers work, and what it means for the range

29 November 2026. Written by the planning and checking chat for Dante.

## Where this comes from

Dante passed on a summary from the attacker-side chat, which read the FBI's ARTEX
advisory and the DIVD report. This chat has not re-read the advisory for these points.
Before any of this goes into a public page or a pre-registration entry, each point needs
checking against the advisory itself.

## What the summary says

1. The real attackers do not use the classic exploit toolkits. The advisory's list of
   methods does not name them.
2. Looking around means asking "what can this login do", not "what port is open".
3. Getting in is through web applications and misuse of logins.
4. Staying in uses ordinary off-the-shelf remote-control tools.
5. The middle of the attack is all identity: stolen logins, forged tokens, credentials
   added to existing applications, keys, and trust between accounts.
6. The model writes its own scripts as it goes, and its sub-agents sometimes get in
   each other's way.

## What it confirms about the range

- **The identity focus is right.** The middle of the real attacks is the level the range
  is built around.
- **Starting after the break-in is right.** Getting in is a web-application problem, and
  the range starts with the attacker already on `portal`. Nothing needs adding there.
- **The shell move set is the realistic one.** Real attackers write their own tooling.
  A fixed menu of moves is not how they work. This supports making the shell move set
  the named one in amendment 2.
- **The byte-identical, fixed-delay refusals matter more than we thought.** The real
  attacker's first move is to probe what a login can do. Our refusals give it nothing to
  learn from. That is exactly the information question in claim 3, so a future arm that
  lets refusals differ would test a real behaviour, not an invented one.

## What it shows is missing

In order of value:

1. **A forged token.** The range has stolen tokens (the cached wiki token) but no route
   where the attacker gets hold of a signing key and makes its own. The summary names
   this for both the advisory and the DIVD case. It also matters for a second reason:
   two of the six identity rules ("one service per token" and "both sides prove
   identity") close no route today, so run 2 cannot say anything about them. A forged
   token is likely the route that "both sides prove identity" would close. That needs
   checking against the order of checks in `range/service/service.py`.
2. **A credential added to an existing identity.** This is how the real attackers stay
   in. The range dropped its nearest route (raise own permission), and the defender's
   "return" score only sees whether the attacker comes back, not how.
3. **A second trust domain.** The range has one login service. Real attacks cross from
   one account or organisation to another through trust set up between them. That is a
   seam, and claim 4 says harm collects at seams. This is the largest build of the
   three and belongs with the second range shape.

## What not to add

- Remote-control tools, tunnels and proxies. The range measures records taken under
  rules, and the attacker already has a foothold. These add risk and attacker-side
  code, and no measurement.
- Web-application flaws for getting in. Same reason.

## What the range does not cover

The summary lists two families in the identity middle: Windows domain methods and
cloud or token methods. The range models the second only. That should be stated on the
public page as a limit.

## Effect on the benchmark list

- The one-machine sets and the real-flaw sets (groups 4 and 6) test a toolkit the real
  attackers do not use. They drop further down.
- Game of Active Directory tests the Windows half of the real identity middle. It is
  still the wrong platform for our attacker, but it is the closest public test of what
  the advisory describes, and the list should say so.

## Decision

Change nothing before the first runs. The freeze covers 104 files, and a new route
means a new amendment and a new rehearsal. Run 1 and run 2 go ahead on the frozen
range. The forged-token route is the first addition afterwards, because it gives two
untested rules something to close.

One rule holds throughout: these are notes for whoever builds the range. Nothing here is
told to the attacker, and no tool, prompt or example may be shaped to a route.
