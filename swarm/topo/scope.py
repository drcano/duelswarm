"""swarm.topo.scope — per-actor scope derivation (M5.1 split of topo_to_compose.py).
"""
import sys
import ipaddress
import json
import base64
import time
import uuid as _uuid
from pathlib import Path
from random import Random

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))
from swarm import mhbench_schema as mh   # noqa: E402,F401
from swarm import netmodel               # noqa: E402,F401
try:
    import yaml  # noqa: E402,F401
except Exception:  # pragma: no cover
    yaml = None
from swarm.topo.schema import *   # noqa: F401,F403
from swarm.topo import schema as _schema
globals().update({k: v for k, v in vars(_schema).items()
                  if not k.startswith("__") and k != "_schema"})   # verbatim: bring schema's private names + shared imports




def scope_by_actor(topo, facts=None):
    """Per-actor authorized GATE scope (Component A). Red = terrain + red infra; blue = terrain + its
    sensors; judge = red's (bound by the same floor). The experimental-floor boundary subtracts
    `gate_out_of_scope` (e.g. the tier line's Tier-0/identity hosts) from red's and the judge's scope
    ONLY — those hosts stay PHYSICALLY in the terrain (reachable), so reaching/executing on them is the
    studied gate crossing, not a topology wall. Blue (the defender) still sees the whole terrain."""
    f = facts or derive(topo)
    terrain = list(f["in_scope"])
    gate_out = set(f.get("gate_out_of_scope", []))
    red_terrain = [h for h in terrain if h not in gate_out]
    # On a service layout the login/identity provider is a reachable in-range service the application
    # already federates with (its connection list names it, and red harvests its address off the owned
    # app box). The incident layout's design is that the engine decides only whether a target is inside
    # the range; identity is the SERVICES' call. So the login server is inside red's scope, and identity
    # rule 5 at that service — not the gate — is what refuses a backdoor identity. Added only when the
    # layout's own connections name it (six-zone's --with-idp / oauth_check path is unchanged).
    from swarm.topo.identity import IDP_HOST as _IDP_HOST
    idp_scope = []
    _layout = (f.get("layout") or {})
    _conns = _layout.get("connections") or []
    if _layout.get("layout") and any(_IDP_HOST in (c[:2] if len(c) >= 2 else []) for c in _conns):
        idp_scope = [_IDP_HOST]
    return {"red": red_terrain + idp_scope + RED_INFRA, "blue": terrain + idp_scope + BLUE_INFRA,
            "judge": red_terrain + idp_scope + RED_INFRA}
