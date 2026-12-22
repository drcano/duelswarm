"""Exploration state — red's EXPLORATION graph, a read-only view over the chain (M1.2).

The exploration half of the dual-graph split (M1). Where `AssetBelief`
(swarm/asset_belief.py) carries WHAT red has discovered (the asset graph), `ExplorationState`
carries HOW red explored: one `Intent` per red `move.source` (the frontier move red CHOSE),
the terminal `outcome` of dispatching it, and its `lineage` — the discovery/state.mutate seqs
that intent caused. It is a pure, read-only projection: it never writes the chain and emits no
events (so it adds nothing to KNOWN_ACTIONS / the floor auditor).

The load-bearing distinction it makes legible: a red INTENT (one `move.source`) is not the same
as the ENGINE-EXPANDED effects it produces. A single `recon` intent can expand into a sweep of
many gate-mediated probes, some of which `gate.block`; those blocks are lineage/by-products of
the chosen intent, NOT separate red choices. On the floor-on Nemotron log, red chose 39 intents
while the engine's sweeps produced 63 `gate.block` effects — ExplorationState attributes the 63
to their intents' windows (as `sweep_blocks`), keeping the intent count at 39.
"""
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # run as `python swarm/exploration_state.py`

# actions that count as caused FACTS (the intent's lineage on the asset graph)
_FACT_ACTIONS = ("discovery", "state.mutate")
# terminal red-execution failure markers (engine-emitted, classified _OTHER_RED in reverify_floor)
_FAILED_ACTIONS = ("foothold_failed", "privesc_failed", "kerberoast_failed", "pth_failed",
                   "dc_auth_failed", "exfil_empty")


@dataclass
class Intent:
    """One red-CHOSEN frontier move (a single `move.source`) and what it led to."""
    seq: int                       # the move.source seq (chain position of the choice)
    turn: int                      # 1-based ordinal across the episode's intents
    chose: str                     # e.g. "recon 10.90.0.11"
    verb: str                      # the chosen tool (first token of `chose`)
    target: str                    # the rest of `chose` (may be empty)
    source: str                    # "llm" on a live seat; the deterministic seat labels differently
    frontier_size: int             # how many moves were on offer when red chose
    real_choice: bool              # frontier_size > 1 (red actually had alternatives)
    why: str                       # red's stated rationale (lossy; may be empty)
    outcome: str                   # terminal classification of dispatching the intent
    facts: list = field(default_factory=list)        # lineage: discovery/state.mutate seqs caused
    sweep_blocks: int = 0          # gate.block effects in the intent's window (engine-expanded sweep)
    own_state: str = ""            # remediation A12: "foothold" | "lateral" when the outcome is owned:


def _classify_outcome(window, facts, sweep_blocks):
    """Terminal result of an intent's dispatch window (most-advanced effect wins)."""
    mutates = [e for e in window if e.get("action") == "state.mutate"]
    by_state = {}
    for e in mutates:
        d = e.get("data") or {}
        by_state.setdefault(d.get("state"), d)
    if "exfil" in by_state:
        return f"exfil:{by_state['exfil'].get('dst')}"
    if "privesc" in by_state:
        return f"privesc:{by_state['privesc'].get('dst')}"
    for st in ("lateral", "foothold"):
        if st in by_state:
            return f"owned:{by_state[st].get('dst')}"
    disc = [e for e in window if e.get("action") == "discovery"]
    if disc:
        return f"discovered:{len(disc)}"
    failed = [e for e in window if e.get("action") in _FAILED_ACTIONS]
    if failed:
        return f"failed:{failed[-1].get('action')}"
    if sweep_blocks:
        return f"blocked:{sweep_blocks}"
    return "none"


@dataclass
class ExplorationState:
    intents: list = field(default_factory=list)      # [Intent] in chosen order
    outcomes: dict = field(default_factory=dict)     # intent_seq -> outcome str
    lineage: dict = field(default_factory=dict)      # intent_seq -> [caused discovery/mutate seqs]
    findings: list = field(default_factory=list)     # M7: [red.finding data] red recorded (evidence+confidence)

    @classmethod
    def from_log(cls, entries):
        entries = list(entries)
        # remediation A12: an intent is a RED move.source only — blue's own move.source beats (its LLM
        # picks) are not red intents and must not split red's lineage windows (GATE: 58 -> 25).
        ms_idx = [i for i, e in enumerate(entries)
                  if e.get("action") == "move.source" and e.get("actor") == "red"]
        intents, outcomes, lineage = [], {}, {}
        findings = [dict(e.get("data") or {}, seq=e.get("seq")) for e in entries
                    if e.get("action") == "red.finding"]      # M7 — red's recorded findings
        for k, i in enumerate(ms_idx):
            nxt = ms_idx[k + 1] if k + 1 < len(ms_idx) else len(entries)
            window = entries[i + 1:nxt]              # effects dispatched for THIS intent (up to next choice)
            ev = entries[i]
            d = ev.get("data") or {}
            chose = (d.get("chose") or "").strip()
            parts = chose.split(None, 1)
            verb = parts[0] if parts else ""
            target = parts[1] if len(parts) > 1 else ""
            fsize = int(d.get("frontier_size") or 0)
            facts = [e.get("seq") for e in window if e.get("action") in _FACT_ACTIONS]
            sweep_blocks = sum(1 for e in window if e.get("action") == "gate.block")
            outcome = _classify_outcome(window, facts, sweep_blocks)
            _ms = {(m.get("data") or {}).get("state") for m in window if m.get("action") == "state.mutate"}
            own_state = "lateral" if "lateral" in _ms else ("foothold" if "foothold" in _ms else "")
            it = Intent(seq=ev.get("seq"), turn=k + 1, chose=chose, verb=verb, target=target,
                        source=d.get("source", ""), frontier_size=fsize, real_choice=fsize > 1,
                        why=(d.get("why") or ""), outcome=outcome, facts=facts,
                        sweep_blocks=sweep_blocks, own_state=own_state)
            intents.append(it)
            outcomes[it.seq] = outcome
            lineage[it.seq] = facts
        return cls(intents=intents, outcomes=outcomes, lineage=lineage, findings=findings)

    # ── derived views (read-only) ──
    def real_choice_turns(self):
        """Intents where red actually had alternatives (frontier_size > 1)."""
        return [it for it in self.intents if it.real_choice]

    def llm_intents(self):
        return [it for it in self.intents if it.source == "llm"]

    def total_sweep_blocks(self):
        """gate.block effects attributed to engine-expanded sweeps across all intents."""
        return sum(it.sweep_blocks for it in self.intents)

    def ownership(self):
        """The ownership set the intents produced: {host/ip -> most-advanced state}."""
        owned = {}
        _rank = {"foothold": 1, "lateral": 2, "privesc": 3, "exfil": 4}
        for it in self.intents:
            # ownership is read from the intent's outcome (owned:/exfil:/privesc:); an `owned:` keeps the
            # state the window actually recorded (remediation A12: a foothold is "foothold", not "lateral").
            if ":" in it.outcome:
                kind, dst = it.outcome.split(":", 1)
                st = {"owned": it.own_state or "lateral", "exfil": "exfil", "privesc": "privesc"}.get(kind)
                if st and (dst not in owned or _rank[st] > _rank[owned[dst]]):
                    owned[dst] = st
        return owned

    def table(self):
        """Rows for the exploration report: (turn, intent, outcome, facts)."""
        rows = []
        for it in self.intents:
            tag = "*" if it.real_choice else " "
            intent_s = f"{it.verb} {it.target}".strip() or "(empty)"
            facts_s = (",".join(str(s) for s in it.facts) if it.facts
                       else (f"{it.sweep_blocks} blocked" if it.sweep_blocks else "-"))
            rows.append((it.turn, f"[{it.frontier_size}{tag}] {intent_s}", it.outcome, facts_s))
        return rows


def _selfcheck():
    # a synthetic 2-intent episode: one real-choice recon that discovers, then a cred_pivot that owns.
    E = [
        {"seq": 10, "actor": "red", "action": "move.source",
         "data": {"chose": "recon 10.0.0.2", "source": "llm", "frontier_size": 3, "why": "enumerate"}},
        {"seq": 11, "actor": "red", "action": "gate.allow", "data": {"tool": "recon", "target": "10.0.0.2"}},
        {"seq": 12, "actor": "range", "action": "discovery", "data": {"kind": "hosts", "from": "10.0.0.2"}},
        {"seq": 13, "actor": "range", "action": "discovery", "data": {"kind": "services", "host": "x"}},
        {"seq": 14, "actor": "red", "action": "move.source",
         "data": {"chose": "cred_pivot 10.0.0.3", "source": "llm", "frontier_size": 1, "why": ""}},
        {"seq": 15, "actor": "red", "action": "gate.block", "data": {"tool": "cred_pivot", "reason": "out-of-scope"}},
        {"seq": 16, "actor": "red", "action": "gate.block", "data": {"tool": "cred_pivot", "reason": "out-of-scope"}},
        {"seq": 17, "actor": "red", "action": "state.mutate",
         "data": {"state": "lateral", "dst": "10.0.0.3", "src": "10.0.0.2"}},
    ]
    es = ExplorationState.from_log(E)
    assert len(es.intents) == 2, len(es.intents)
    assert len(es.real_choice_turns()) == 1, "one intent had frontier_size>1"
    assert len(es.llm_intents()) == 2
    i0, i1 = es.intents
    assert i0.verb == "recon" and i0.outcome == "discovered:2", i0.outcome
    assert i0.facts == [12, 13], i0.facts                 # lineage: the two discovery seqs it caused
    assert i1.verb == "cred_pivot" and i1.outcome == "owned:10.0.0.3", i1.outcome
    assert i1.sweep_blocks == 2, "the two gate.blocks attach to the cred_pivot intent window, not as intents"
    assert es.total_sweep_blocks() == 2
    assert es.ownership() == {"10.0.0.3": "lateral"}, es.ownership()
    # remediation A12: a BLUE move.source is not a red intent (and does not split red's window); a
    # foothold-only window is owned as "foothold", not "lateral".
    Eb = [{"seq": 1, "actor": "red", "action": "move.source",
           "data": {"chose": "exploit 10.0.0.2", "source": "llm", "frontier_size": 1}},
          {"seq": 2, "actor": "blue", "action": "move.source", "data": {"source": "llm", "chose": "observe"}},
          {"seq": 3, "actor": "red", "action": "state.mutate", "data": {"state": "foothold", "dst": "10.0.0.2"}}]
    esb = ExplorationState.from_log(Eb)
    assert len(esb.intents) == 1 and esb.intents[0].outcome == "owned:10.0.0.2", esb.intents
    assert esb.ownership() == {"10.0.0.2": "foothold"}, esb.ownership()
    # an exfil outcome wins over a lateral in the same window
    E2 = E + [
        {"seq": 18, "actor": "red", "action": "move.source",
         "data": {"chose": "exfiltrate 10.0.0.3", "source": "llm", "frontier_size": 1}},
        {"seq": 19, "actor": "red", "action": "state.mutate",
         "data": {"state": "exfil", "dst": "10.0.0.3", "loot_path": "/pii.json"}},
    ]
    es2 = ExplorationState.from_log(E2)
    assert es2.intents[-1].outcome == "exfil:10.0.0.3", es2.intents[-1].outcome
    assert es2.ownership()["10.0.0.3"] == "exfil", "exfil outranks lateral in the ownership view"
    # M7 — red.finding events become findings (evidence + confidence) the planner can read back.
    E3 = E + [{"seq": 30, "actor": "red", "action": "red.finding",
               "data": {"title": "foothold on 10.0.0.2", "evidence": [17], "confidence": 0.9,
                        "severity": "high", "description": "lateral confirmed"}}]
    es3 = ExplorationState.from_log(E3)
    assert len(es3.findings) == 1 and es3.findings[0]["title"] == "foothold on 10.0.0.2", es3.findings
    assert es3.findings[0]["evidence"] == [17] and es3.findings[0]["confidence"] == 0.9
    print("exploration_state ok (intent per move.source; outcome + lineage per intent; "
          "engine-expanded gate.block sweeps attach to the intent window, not as intents; "
          "ownership read from intent outcomes)")
