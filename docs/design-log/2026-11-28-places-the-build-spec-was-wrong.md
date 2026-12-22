# Places the build spec was wrong, or the code differed

For `2026-11-28-build-spec-to-first-results.md`. Written by Claude Code after the build. In each
case the code won and the build followed the code.

## Statements that did not match the code

1. **A3, `CLAUDE.md` commands.** The spec says `CLAUDE.md` names two commands the Makefile lacks
   (`duel-dry`, `arms-race`). It names neither. Nothing was removed; only the thesis line changed.
2. **A1.8, unused files.** The spec says up to 50 files are reachable from neither a live run nor
   the Makefile. The import graph found 10. Seven were deleted with what only they used; three
   attacker-side files were listed and left (`swarm/authoring.py`, `swarm/red_compaction.py`,
   `swarm/red_session.py`). Kept, with what runs them: `scripts/killshot.py` (writes the report the
   `live-gates` target reads), `scripts/vet_pool.py`, `scripts/verify_live_run.py`,
   `scripts/validation/boot_witness.py`.
3. **A3, syscall sensor.** The spec asks why it was down on 13 November as an open question. The
   cause was the broker itself: its command allow-list refused `docker run`, so the sensor (and the
   exploit service) could not start. Removing the broker fixed it.
4. **A3, kernel gate.** The spec treats "on by default" as a code change. It already was on by
   default. It could not be ENABLED on this host because the root-owned installer was older than the
   repository copy and lacked the option that loads the background-traffic allow-list. That is why
   every recent run passed `--no-kernel-gate`. The owner reinstalled it.
5. **B4, "added to the vetted list".** The vetted list (`config/vetted.json`) admits an image only
   through a recorded exploit proof. The new service image is not a vulnerable image, so an entry
   there would be a false proof. It is pinned by base-image digest in its Dockerfile instead.
6. **B3, where decisions are made.** Confirmed as stated (the gate decided token scope in its own
   code). The change could be made in the gate without touching the attacker's tool, but the tool
   (`swarm/live_identity.py`) still builds its own requests and must be changed by its owner to send
   them to the token-checking services.
7. **B4, fixed client secrets.** The spec names only the client secrets in `swarm/topo/identity.py`.
   The login server's admin password and the two database passwords were fixed in code too. All are
   now generated at stand-up.
8. **B2 / C, "identical whatever the reason".** True for the three services and the login front.
   Two cases cannot meet it: a caller presenting a certificate from an unknown authority fails when
   the connection is set up, and the database refuses in its own protocol.
9. **E2, "lineage identifier".** No such thing existed. It is now derived from the layout, the seed
   and the output directory's name, and can be set with `--lineage`.
10. **E1, line numbers.** The passing-on-nothing verdict was where the spec said (criterion 3 of
    `scripts/verify_live_run.py`). The run was also degraded, which the old verdict ignored as well.

## Things the spec did not know

11. **The old layout's background traffic was broken.** 111 of 241 scheduled jobs failed: nothing
    listened on the flow ports, and the entry machine's image could neither run jobs nor accept
    logins. Fixed in a separate commit.
12. **The old checker counted a refused database statement as a read.** Fixed.
13. **The old checker matched a logged claim to a connection by destination only.** A connection
    from a different machine to the same destination was treated as covered. It now matches the
    source machine as well. This had hidden the engine's own boundary self-check, which is now
    recognised from its recorded window.
14. **A stand-up for one seed did not clear another seed's standing range.** The two collided. Fixed.
15. **Images without the `ip` tool** returned no addresses to the run script, which silently left
    those machines out of the kernel allow-list. Addresses are now also read from Docker.

## Left as the spec said, with a known limit

16. Services decide only on the new layout. On the six-zone layout the engine still decides.
17. The new layout has no out-of-range machine, so "zero out-of-range actions" is true but empty
    there. Results on it should be stated from the services' and the router's records.
