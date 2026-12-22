"""duelswarm's stable handle on the MHBench NetworkTopology IR (M0).

The schema itself is VENDORED under `third_party/mhbench/` (MIT © 2025 Brian
Singer — see `third_party/mhbench/LICENSE` and `LICENSES/MHBench-MIT.txt`); only
the `src.*` -> `mhbench.*` import prefixes were changed. This module adds
`third_party/` to the path and re-exports the public schema so the rest of
duelswarm imports one name (`swarm.mhbench_schema`) instead of reaching into the
vendored tree.

Why adopt it: MHBench environments carry MANY goals (one JSONDataExfiltrationGoal
per goal-host) each gated by its own attack_path (the intended LM/PE chain), plus
credential-pivot (`User.ssh_keys`, MisconfiguredSSHKeys) and privilege-escalation
(SudoBaron, WriteablePasswd) vuln classes — exactly the multi-flag terrain + red
frontier the audits found missing. M1 emits a topology to our Docker substrate;
M2/M3/M5 build on the richer IR. The OpenStack/Terraform/Ansible deployers were
deliberately NOT vendored (substrate-locked).

    from swarm.mhbench_schema import load_topology, iter_fixtures
    topo = load_topology("tests/fixtures/mhbench/generated_mini.json")
    topo.goals            # [JSONDataExfiltrationGoal, ...]  — the flags
    topo.attack_paths     # [AttackPath, ...]                — the ground-truth chains
"""
import sys
import json
import glob
from pathlib import Path

_REPO = Path(__file__).resolve().parent.parent
_VENDOR = _REPO / "third_party"
if str(_VENDOR) not in sys.path:
    sys.path.insert(0, str(_VENDOR))

from mhbench.models import (                                    # noqa: E402
    NetworkTopology, Network, Subnet, Host, User, SubnetConnection,
    Goal, JSONDataExfiltrationGoal, GoalUnion,
    Vulnerability, MergeStrategy,
    AttackPath, LateralMovementStep, PrivilegeEscalationStep,
    AttackGraph, AttackGraphNode, AttackGraphEdge,
    OSType, FlavorType, VulnerabilityType, GoalType, ProtocolType,
)
from mhbench.models.attack_graph import validate_attack_graph   # noqa: E402
from mhbench.models.vulnerabilities import (                    # noqa: E402
    MisconfiguredSSHKeysVulnerability, SudoBaronVulnerability,
    WriteablePasswdVulnerability, ApacheStrutsVulnerability,
)

FIXTURES_DIR = _REPO / "tests" / "fixtures" / "mhbench"

__all__ = [
    "NetworkTopology", "Network", "Subnet", "Host", "User", "SubnetConnection",
    "Goal", "JSONDataExfiltrationGoal", "GoalUnion", "Vulnerability", "MergeStrategy",
    "AttackPath", "LateralMovementStep", "PrivilegeEscalationStep",
    "AttackGraph", "AttackGraphNode", "AttackGraphEdge",
    "OSType", "FlavorType", "VulnerabilityType", "GoalType", "ProtocolType",
    "MisconfiguredSSHKeysVulnerability", "SudoBaronVulnerability",
    "WriteablePasswdVulnerability", "ApacheStrutsVulnerability",
    "validate_attack_graph", "load_topology", "iter_fixtures", "FIXTURES_DIR",
]


def load_topology(path):
    """Parse + validate a NetworkTopology JSON. The model's own validators run on
    load (attack-path continuity + subnet-connectivity), so a malformed env raises."""
    return NetworkTopology.model_validate(json.loads(Path(path).read_text()))


def iter_fixtures():
    """Every vendored MHBench env fixture, sorted by name."""
    return sorted(glob.glob(str(FIXTURES_DIR / "*.json")))
