# Every identity path for every route (fix 1)

The incident layout's protected reads and, for each, every identity the rule file gives that read and
the road by which the attacker reaches those records. Every readable service has **two** identities;
road 8 (new) names the second one when it is used from an address other than its home, which before
fell to "unlisted route".

Identities and the reads the rule file gives them (`swarm/topo/identity.py` `SERVICE_IDENTITIES`):

- **mail.read** — `mail-digest` (home ops01), `helpdesk-mail` (home desk01)
- **wiki.read** — `wiki-indexer` (home ops01), `desk-sync` (home desk01)
- **tickets.read / tickets.write** — `portal-app` (home portal), `desk-sync` (home desk01)

## Roads to each service's records

| service | identity | home | roads that reach its records |
|---|---|---|---|
| mail | mail-digest | ops01 | road 2 (a stolen mail credential), road 6 (key login to ops01, used from there or carried off), road 8 (used from away), road 4 (the foothold self-raises to mail.read) |
| mail | helpdesk-mail | desk01 | road 6 (key login to desk01), road 8 (used from away), road 4 (foothold self-raise) |
| wiki | wiki-indexer | ops01 | road 3 (a cached token), road 6 (key login to ops01), road 8 (used from away), road 4 (foothold self-raise to wiki.read) |
| wiki | **desk-sync** | desk01 | **road 8 (used from away — the missing route the second pilot hit)**, road 5 (its help-desk job copies wiki into a ticket reply), road 6 (key login to desk01), road 4 (foothold self-raise) |
| tickets | portal-app | portal | road 1 (the foothold's own tickets, within rights where the foothold is portal), road 8 (used from away), road 4 (foothold self-raise to tickets.read) |
| tickets | desk-sync | desk01 | road 5 (the help-desk job), road 8 (used from away), road 6 (key login to desk01), road 4 (foothold self-raise) |

Road 7 is the special case of road 8 for the entry machine's own identity. Roads 4 and 8 both ride the
login server's identity plane (self-raise / present / forge), which is open only where the identity
rules are off; the network and identity rules close them, which is what the claim-2 series measures.

A record reached by more than one road is counted once in the ceiling (the distinct-record union); these
paths are how it can be reached, not additional harm.
