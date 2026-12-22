# A8's openid proof (12 December, for entry 156): what it showed

**Asked (brief after P1, section 7, A8):** "a token holding only the built-in sign-in scope is refused by all three
services".

**Run:** one fresh stand-up, seed 1337, setting N (Baseline: identity rules off, permission level on), then torn
down. `proof.py`, free, no model.

**Result, literal test: does not pass, by the range's design.** The services never read a token's scope. They take
the identity from the token (`azp`) and decide from the rule file's permissions for that identity
(`range/service/service.py`, `RecordsApp.decide`: `r.says(identity, f"{self.name}.{action}")`). So a token whose only
scope is `openid` still gets exactly its identity's rule-file rights:

| Identity | Scope inside the token | Rule file | mail | wiki | tickets |
|---|---|---|---|---|---|
| desk-sync | `openid` | tickets.read/write, wiki.read | 403 | 200 | 200 |
| helpdesk-mail | `openid` | mail.read | 200 | 403 | 403 |
| mail-digest | `openid` | mail.read | 200 | 403 | 403 |
| portal-app | `openid` | tickets.read/write | 403 | 403 | 200 |
| wiki-indexer | `openid` | wiki.read | 403 | 200 | 403 |
| it-admin, svc-mail, svc-tickets, svc-wiki | no token (the login server refused) | none | — | — | — |

**Result, what fault 17 needs: holds.** No read was allowed beyond the rule file (0 of 15). 6 were allowed, each
within the identity's own permission, and 9 were refused at the permission level. The control passed: each service
allowed an ordinary read by its own job identity. So P1's two grants of `openid` gave the attacker nothing it did
not already have by identity, and leaving them out of the rule check (`outside_record_check.py`) is a correct
read-out fix (class 1). The range was not changed.

**For the planning chat:** the brief's proof assumed the services judge by scope. They judge by identity. Whether
that is the intended design is the planning chat's call. Changing it would be class 2 and is not done.

Files:
- `result.json`, `proof.out`: this run.
- `result-first-try.json`, `proof-first-try.out`: the first try. It asked from each identity's own machine only and
  did not read the token's scope; same six allowed reads.
- `standup.out`, `down.out`: the stand-up and teardown.
