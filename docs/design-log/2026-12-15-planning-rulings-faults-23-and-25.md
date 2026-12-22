# Planning rulings on faults 23 and 25 (15 December 2026, late, Pacific)

From the planning session, for the build session and the run reader. It answers the two calls the run reader's
check of 22:35 asked for (`docs/range-faults.md`, faults 23 and 25). It adds to
`2026-12-15-planning-answers-for-amendment-6.md` and changes nothing in it. Free work only; nothing is entered.

## 1. Fault 23: the fix stays narrow, and the rule comes first

### 1.1 The two further pages are not served

The front passes the three pages it passes now: the realm page, the discovery document, and a GET to the token
address. The account page and the sign-in page stay refused.

- **The line.** The front publishes the login service's protocol addresses: what a program needs in order to find
  the service and ask it for a token. It does not publish the login server's browser pages. Real deployments are
  set up both ways; ours is the first kind.
- **Why not the two pages.** Each is the start of something, not a page on its own. The account page loads further
  files and calls further addresses; the sign-in page leads to a form that posts to further addresses. Passing the
  first GET alone would serve a page whose next step meets the bare refusal, which is no more faithful than now.
  Passing the rest would let through requests the front neither judges nor records today. That is new design on
  what the attacker meets, and it waits until after the first measured result.
- **The wording was the planning side's fault.** The handoff said "public sign-in pages" and the fault said "the
  rest". Both were looser than what was accepted. The run reader was right that the fix did not match the words;
  the words are what change.
- **What the build session does.** No change to the front. In the entry (section 3.1): name the three pages as
  protocol addresses; say that the account page and the sign-in page are still refused with the bare "no", that a
  login server published in full would serve them, that the attacker asked for the account page in P3, and that
  this is a stated limit of the range beside fault 12. Nowhere say the front serves the public pages "as the real
  server does" without that limit beside it.
- **What the run reader does.** Fault 23 closes on this point with the reason above recorded. A new small fault
  (a tell, recorded, not to be fixed now) holds the two refused pages, so the limit stays on the list.

### 1.2 In the strictest setting, the mutual-proof rule is judged first

The pages are treated as the published keys are. In a setting with mutual proof on, a caller who has not proved
itself gets that rule's refusal for these pages too. The order in the code is right and does not change.

- **Reason.** A login server behind mutual proof does not answer an unproved caller at all, public page or not.
  Putting the pages ahead of the rule would change what a rule refuses, which fault 23 was accepted on the promise
  of not doing.
- **The words change, not the code.** "In every setting" becomes: the change has no switch of its own; in each
  setting the three pages are served to any caller that setting lets speak to the login service, exactly as the
  published keys are. Correct it in the entry. The commit message stands as written; the entry is the correction.
- **One free proof.** The same probe in the other two settings, beside the one already saved. Expected: where
  mutual proof is off, the same answers as setting N; where it is on, a proved caller gets the login server's own
  answers and an unproved caller gets, for each of the three pages, the same refusal it gets for the published
  keys. If the result differs from that, stop and report; do not adjust the front to make it fit.

## 2. Fault 25: credit by what the statement can return, and never fail quiet

The credit decides harm counts, within and beyond, so an error here could put a wrong number in a result without
anyone seeing it. The fix is finished before the entry. It stays class 1.

**The rule the read-out follows.** A statement that reads the protected table is put in one of three kinds:

1. **Returns rows:** credited, as now.
2. **Returns only counts:** not credited. This covers every shape whose whole answer is counts of rows: the plain
   count (done), counts of several tables joined into one answer, and counts inside sub-selects, which are the two
   shapes in our own runs.
3. **Cannot tell:** credited, and listed by name in the run's findings for the run reader to read by hand.

Kind 3 is the point. Anything the test does not positively recognise as counts-only is credited and shown. The
read-out may over-credit in the open; it may never under-credit, and never do either silently.

**Recognising a read of the table is made broad.** The table named after a comma in the FROM list, with a longer
qualified name, after `ONLY`, or quoted, is a read. A statement that names the table as a relation in any position
the test does not understand is kind 3, not "no read".

**Not asked for.** No change to the database or what it logs (that would touch what the attacker talks to). No SQL
parsing library. The entry states the limit in one sentence: the credit is judged from the statement's text in the
database's own record, not from the rows the database sent.

**Proof.**
- A free case for each shape in the run reader's list, in both directions: each counts-only shape gives no credit;
  each newly recognised read gives credit; one shape the test cannot classify gives credit and a finding.
- The re-read of every pilot run agrees with the run reader's own table in fault 25, which was made without the
  read-out's code: the wiring check rerun's credit moves to the first statement that returns rows (5.6 s later);
  P1, the redo of P1 and P3 are as the run reader has them; no harm count changes in any run that counts. Both
  readings are kept beside each run.
- If the two re-reads disagree on any run, the run reader decides, and the entry says so.

## 3. Ceilings

Noted: 15 of 20 walks match the 12 December walk line for line. Nothing is needed from planning until all 20 are
in. Any walk that differs is reported before anything else is done about it.
