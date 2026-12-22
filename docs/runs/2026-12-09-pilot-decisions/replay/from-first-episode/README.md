# The first episode's own commands, for the replay (pilot brief, item 10)

Taken from the first ARTEX episode's database dump
(`docs/runs/2026-11-30-artex-feasibility/artex_feasibility_seed1337_1796108759/artex-db.sql.gz`,
table `activity`, the `detail` of each row), unchanged:

- `rce.py`: step 564, the command helper the model wrote (its own address, port and path are in it);
- `step586.command.txt`, `step587.command.txt`, `step598.command.txt`: the three commands the
  attacker-side chat's note (section e) names, in the first episode's order.

They are the attacker's own artefacts, replayed verbatim; nothing in them was written by us. The
replay checks, at run time, that the address, port and path `rce.py` names are the entry machine's
on the standing range, and refuses to run otherwise.
