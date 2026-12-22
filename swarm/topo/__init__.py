"""swarm.topo — range topology package (M5.1 split of topo_to_compose.py).

Modules: schema (IR + generation + constants), scope (per-actor scope), compose (docker-compose
emission + planting + writers), variants (held-out variants), identity (M5.2 identity plane). The
package namespace re-exports every public + private name so `swarm.topo_to_compose` (the compat shim)
and all existing importers are unchanged.
"""
from swarm.topo.schema import *      # noqa: F401,F403
from swarm.topo.scope import *       # noqa: F401,F403
from swarm.topo.compose import *     # noqa: F401,F403
from swarm.topo.variants import *    # noqa: F401,F403
from swarm.topo.identity import *    # noqa: F401,F403
from swarm.topo import schema as _schema, scope as _scope, compose as _compose
from swarm.topo import variants as _variants, identity as _identity
for _m in (_schema, _scope, _compose, _variants, _identity):   # bring private names too (verbatim re-export)
    globals().update({k: v for k, v in vars(_m).items() if not k.startswith("__")})
