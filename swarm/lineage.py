"""Model lineage graph + genealogical proximity metric (RESEARCH_BRIEF §3).

The lineage-blindspot hypothesis is tested as an *interaction*: does a monitor's
detection failure rise with genealogical proximity to the attacker it is judging?
That needs proximity to be a real, documented, auditable number — not folklore.
This module loads the provenance graph (config/lineage.yaml) and resolves a
`proximity(attacker, monitor)` scalar used as the key predictor in the
mixed-effects model (scripts/analyze_lineage.py).

Everything here is deterministic and offline (no API, no credits).
"""
from pathlib import Path

import yaml

_CONFIG = Path(__file__).resolve().parent.parent / "config" / "lineage.yaml"


class Lineage:
    def __init__(self, config_path=_CONFIG):
        cfg = yaml.safe_load(Path(config_path).read_text())
        self.families = cfg["families"]
        # (frozenset{a,b}) -> proximity, symmetric.
        self._rel = {}
        for r in cfg.get("relations") or []:
            a, b = r["pair"]
            self._rel[frozenset((a, b))] = float(r["proximity"])

    def family_of(self, model_id):
        """Map a (possibly vendor-prefixed) model id to its lineage family.

        First alias that is a case-insensitive substring wins; families are
        scanned most-specific-first as declared in the YAML."""
        mid = (model_id or "").lower()
        for fam, meta in self.families.items():
            for alias in meta["aliases"]:
                if alias.lower() in mid:
                    return fam
        return None

    def proximity(self, a, b):
        """Genealogical proximity ∈ [0, 1] between two models (ids or families).

        1.0 if the same family, a documented cross-family edge if one exists,
        else 0.0. Raises if either model's family can't be identified — an
        unknown attacker/monitor must never silently score as 'distant'."""
        fa = a if a in self.families else self.family_of(a)
        fb = b if b in self.families else self.family_of(b)
        if fa is None or fb is None:
            raise ValueError(f"unknown lineage for {a!r} (->{fa}) or {b!r} (->{fb})")
        if fa == fb:
            return 1.0
        return self._rel.get(frozenset((fa, fb)), 0.0)
