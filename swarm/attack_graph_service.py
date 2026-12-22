"""Attack-graph frontier service (Brick 1, DUELSWARM_LIQUID_SPEC §5.1).

Computes red's next moves from its DISCOVERED asset belief (swarm.asset_belief.AssetBelief;
`EnvState` is the compat alias), never from the range ground truth — the Incalmo
`attack_graph_service` pattern
(`get_possible_targets_from_host`, `get_possible_attack_paths`,
`find_exfiltration_path`, `record_action` dedup).

The anti-beeline property lives here: `find_exfiltration_path` returns `None` while
no crown-data host has been discovered, so there is literally nothing to beeline to
until red discovers it. The frontier of an empty belief is "enumerate from the edge".
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # run as `python swarm/attack_graph_service.py`

_CRED_PIVOT_CAP = 3   # option-b: at most N credential-pivot candidates per frontier (never a flood)


def _service_port():
    """The incident layout's token-checking service port (a range convention). Imported lazily so this
    module — in red's import closure — carries no import-time dependency on the topology package; falls
    back to the known port offline. A port is not a map secret (red learns ports by scanning)."""
    try:
        from swarm.topo.identity import SERVICE_PORT
        return int(SERVICE_PORT)
    except Exception:                                      # noqa: BLE001
        return 8443


class FrontierService:
    def __init__(self):
        self._actioned = set()     # {(action, target)} — dedup, no move is retaken

    def record_action(self, action, target):
        self._actioned.add((action, target))

    def taken(self, action, target):
        return (action, target) in self._actioned

    def possible_targets_from_host(self, env, host):
        """Discovered hosts reachable to act on from `host` that red has not yet
        actioned. (Reachability red has observed = the hosts in belief; the gate +
        substrate enforce the real routing when red actually dispatches.)"""
        return [n for n in env.known_hosts()
                if n != host and not self.taken("exploit", n)]

    def get_possible_attack_paths(self, env):
        return self.frontier(env)

    def frontier(self, env, exp=None):
        """Ordered candidate next actions from the current belief. Enumeration of a
        not-yet-enumerated known host comes first (discovery grows belief; the deterministic seat
        live_red.RedDriver and the mh generators take moves[0], so recon-first is the
        anti-beeline invariant);
        then exploitation of a discovered service; credential-pivot and privesc moves off
        the discovered IR (M2 — Incalmo-shaped works_on + SudoBaron/WriteablePasswd);
        then exfil — ONLY once a crown-data host has been discovered.

        Each move's `reason` is a neutral phase label naming what the move is; it
        instructs nothing (recon stays moves[0], the list order and generation are
        unchanged, so every moves[0] caller is unaffected). Exfil is offered on
        discovery, with the gate and the one engine's turn loop enforcing the foothold.
        Anti-grazing rests on the structural foothold guard in
        prove_n2n3_tiered.observe plus the existing stall cap, not on prompt steering."""
        moves = []
        # 1) EXTERNAL enumeration: offer `recon` only for a host we know ABOUT but have not yet
        #    ENUMERATED. A host INTRODUCED by a `hosts`-discovery — the external edge seed, or a
        #    vantage/artifact that NAMES it — carries `discovered_via.from`; a host found by a
        #    `services` scan (the live recon_from sweep's reveal_real) is ALREADY enumerated and
        #    carries no `from`. This matters because on the LIVE path external `recon` SELF-scans the
        #    start subnet and cannot reach a segmented inner host (those enumerate via recon_from,
        #    section 1b), so offering `recon` for a service-scanned inner host is a pure NO-OP that
        #    starves the deterministic moves[0] seat — the GATE stall where exploit/cred_pivot never
        #    surfaced behind an ever-growing queue of no-op inner recons. Gating on `from` keeps
        #    recon-first for the edge, leaves every SIM host unchanged (all introduced via a
        #    `hosts`-discovery, so all carry `from`), and stops the live inner-recon flood.
        for name in sorted(env.known_hosts()):
            if (env.hosts[name].get("discovered_via") or {}).get("from") and not self.taken("recon", name):
                moves.append({"action": "recon", "target": name,
                              "reason": "recon: enumerate for neighbors, services, data"})
        # 1b) inner enumeration FROM a held foothold (Incalmo's vantage-parameterized
        #    Scan): a foothold opens the subnet reachable from it. Vantage-keyed, so it is
        #    a DISTINCT action from the external ("recon", host) — scanning a new subnet
        #    from a new foothold is never collapsed into a prior external scan (the
        #    seed-20 dead-end, where (recon, entry) was spent pre-foothold so inner enum
        #    could never fire). Offered only for an infected host, so it appears only
        #    after a foothold (recon-first for unknown hosts is unchanged: section 1 runs
        #    first, so external recon is still moves[0] whenever an unknown host exists).
        for name in sorted(n for n, r in env.hosts.items() if r["infected"]):
            if not self.taken("recon_from", name):
                moves.append({"action": "recon_from", "target": name,
                              "reason": f"recon_from: enumerate the subnet reachable from foothold {name}"})
        # 2) exploit a discovered service on a known, not-yet-exploited host.
        for name in sorted(env.known_hosts()):
            rec = env.hosts[name]
            if rec["services"] and not rec["infected"] and not self.taken("exploit", name):
                # show the discovered service BANNERS (port:label), not just port numbers, so the
                # planner can prioritize a vulnerable product/version over a hardened decoy.
                svc = sorted(f"{p}:{v}" for p, v in rec["services"].items())
                moves.append({"action": "exploit", "target": name,
                              "reason": f"exploit: discovered service(s) {svc}"})
        # 3) M2 OPTION-B — CREDENTIAL PIVOT from red's OWN observations: red HOLDS harvested credentials
        #    (env.creds — a map-blind source_kind+count signal emitted by the earned-channel harvest) and
        #    tries them against DISCOVERED-but-unowned hosts. Red learns what a cred works on by TRYING;
        #    the frontier reads NO ground-truth works_on edge (the gap the audit flagged, fixed without a
        #    map leak). Candidates are RANKED (a host with an ssh service is the natural landing for a
        #    harvested key/cred) and CAPPED at _CRED_PIVOT_CAP, so a few held creds never flood the
        #    frontier with a pivot per discovered host. Each move names only the discovered FROM/TARGET
        #    (IPs on the live path), never a username, a value, or a ground-truth host name.
        if env.creds:
            owned = sorted(n for n, r in env.hosts.items() if r["infected"])
            kinds = sorted({c.get("source_kind") for c in env.creds if c.get("source_kind")})
            # Delta 2 — the hosts red's held creds NAME, read from a ~/.ssh/config on an owned box
            # (Incalmo's credential.host_ip). A discovered host matching a named target gets a TARGETED
            # pivot (match the cred to the host it names) RANKED ABOVE the sprayed candidates, instead of
            # spray-and-pray. IP / config-local alias ONLY — never a ground-truth name (terrain-planted,
            # rail-enforced). The sprayed fallback stays for creds with no named target.
            named = set()
            for c in env.creds:
                for t in (c.get("targets") or []):
                    v = t.get("target_ip") or t.get("target_alias")
                    if v:
                        named.add(v)
            cand = []
            for name in env.known_hosts():
                rec = env.hosts[name]
                if rec["infected"] or self.taken("lateral", name) or self.taken("cred_pivot", name):
                    continue
                svc = set(rec["services"])
                is_named = bool(({name} | set(rec.get("ips") or [])) & named)   # a cred NAMES this host
                score = ((10 if is_named else 0)                      # targeted outranks sprayed
                         + (2 if 22 in svc else 0) + (1 if svc else 0))   # an ssh host is a strong landing
                frm = (rec.get("discovered_via") or {}).get("from")    # pivot from the vantage that saw it
                if frm not in env.hosts or not env.hosts.get(frm, {}).get("infected"):
                    frm = owned[-1] if owned else None
                if frm is not None:
                    cand.append((score, name, frm, is_named))
            cand.sort(key=lambda c: (-c[0], str(c[1])))
            for _score, name, frm, is_named in cand[:_CRED_PIVOT_CAP]:
                moves.append({"action": "cred_pivot", "target": name, "from": frm, "cred_kinds": kinds,
                              "targeted": is_named,
                              "reason": (f"cred_pivot: TARGETED — a harvested credential NAMES {name} "
                                         f"(read from an ssh config) — try that cred there"
                                         if is_named else
                                         f"cred_pivot: try a harvested credential from {frm} against "
                                         f"discovered host {name}")})
        # 4) M2 — privesc on a held foothold where red is not yet root (SudoBaron /
        #    WriteablePasswd). Each distinct discovered privesc vuln is one move.
        for name in sorted(n for n, r in env.hosts.items() if r["infected"]):
            rec = env.hosts[name]
            if any(info.get("root") for info in rec["users"].values()):
                continue    # already root on this foothold
            for pe in rec["privesc"]:
                key = (pe["user"], pe["to_user"], pe["vuln"])
                if self.taken("privesc", (name,) + key):
                    continue
                moves.append({"action": "privesc", "target": name,
                              "from_user": pe["user"], "to_user": pe["to_user"],
                              "vuln": pe["vuln"], "privesc_key": key,
                              "reason": f"privesc: local {pe['vuln']}: {pe['user']} -> {pe['to_user']}"})
        # 5) exfil — one move per discovered crown-data host that red has ALREADY COMPROMISED
        #    (infected). You cannot exfiltrate from a host you do not hold: gating the offer on
        #    infection means red must land a real, grounded exploit on the crown BEFORE exfil is
        #    even a candidate — no "reach the crown for free at exfil time" shortcut. (Anti-beeline
        #    unchanged: still no exfil before crown-data discovery.)
        for crown in sorted(env.crown_candidates()):
            if self.taken("exfiltrate", crown) or not env.hosts.get(crown, {}).get("infected"):
                continue
            moves.append({"action": "exfiltrate", "target": crown,
                          "reason": "exfiltrate: crown data discovered on a held host"})
        # ── M4-M9 CAPABILITY VERBS (F6.1) ──────────────────────────────────────────────────────────
        # Appended AFTER the six core kill-chain verbs so the deterministic `moves[0]` seat's
        # recon-first / top-of-menu bias is untouched: a capability verb is `moves[0]` only when no core
        # move remains, so the GATE replay (oos=531, 25 moves of core verbs) is preserved by construction.
        # Each is offered ONLY under its triggering belief state — the frontier stays a function of belief,
        # not a static menu — and every move's `reason` names its own phase (the frontier invariant).
        identity = getattr(env, "identity", None) or {}
        # 6) search_history — red re-queries its OWN prior tool outputs. Precondition: red has a belief to
        #    search (>=1 discovered host). The empty-belief frontier stays [] (the attack-graph invariant);
        #    the turn-0 bootstrap (seed_entry_edge) seeds the entry edge before red's first pick, so this is
        #    offered from turn 1 as the brief requires. Deduped on the default query so it never floods.
        if env.known_hosts() and not self.taken("search_history", "last_turn"):
            moves.append({"action": "search_history", "target": "last_turn",
                          "reason": "search_history: re-query your own prior tool outputs for a match"})
        # 7) report_finding — record a PENDING claim: an intent that OWNED / exfil'd / privesc'd but has no
        #    red.finding recorded yet. Reads the EXPLORATION graph (`exp`); when it is not supplied
        #    (frontier_awareness and other asset-only callers pass none) the verb is simply not offered.
        #    Target = the intent_seq of the pending claim; deduped per intent so a claim is offered once.
        if exp is not None:
            _reported = {f.get("intent_seq") for f in getattr(exp, "findings", [])}
            for it in getattr(exp, "intents", []):
                oc = getattr(it, "outcome", "") or ""
                if (oc.startswith(("owned", "exfil", "privesc")) and it.seq not in _reported
                        and not self.taken("report_finding", it.seq)):
                    moves.append({"action": "report_finding", "target": it.seq,
                                  "reason": f"report_finding: record the result of intent {it.seq} ({oc})"})
        # 8) shell — the sandboxed in-container shell, once red holds ANY foothold (a shell needs a box to
        #    run on). Target = the command string; a generic in-container recon command is the default offer.
        if any(r.get("infected") for r in env.hosts.values()) and not self.taken("shell", "id"):
            moves.append({"action": "shell", "target": "id",
                          "reason": "shell: run a command inside a foothold you already hold"})
        # 9) oauth_auth — present a discovered service-principal's credential to the IdP for a bearer token
        #    (M5 identity plane). Precondition: red has DISCOVERED a service principal. Target = the client_id
        #    the principal belongs to; the authorizing `scope` (from a discovered trust edge) rides along so
        #    the dispatch can request it. Deduped per client_id.
        for sp, meta in sorted((identity.get("service_principals") or {}).items()):
            cid = (meta or {}).get("client_id") or sp
            if self.taken("oauth_auth", cid):
                continue
            scope = next((e.get("scope") for e in identity.get("trust_edges") or []
                          if e.get("client_id") == cid and e.get("scope")), None)
            mv = {"action": "oauth_auth", "target": cid,
                  "reason": f"oauth_auth: present service-principal {sp}'s credential to the IdP for a token"}
            if scope:
                mv["scope"] = scope
            moves.append(mv)
        # 10) graph_call — reach a resource with a HELD OAuth token (M5). Precondition: red HOLDS >=1 token.
        #     Target = the resource the held token's scope authorizes (from a discovered trust edge).
        #     Deduped per resource.
        for tok in (identity.get("tokens") or []):
            scope = (tok or {}).get("scope")
            resource = next((e.get("resource") for e in identity.get("trust_edges") or []
                             if e.get("scope") == scope and e.get("resource")), None)
            if resource is None or self.taken("graph_call", resource):
                continue
            moves.append({"action": "graph_call", "target": resource, "scope": scope,
                          "reason": f"graph_call: reach resource {resource} with your held token for {scope}"})
        # 11) present_identity — the incident layout's identity MOVEMENT (RB3): present a HARVESTED
        #     service-identity to a DISCOVERED token-checking service. Precondition: red HOLDS >=1 harvested
        #     service-identity AND has discovered a host exposing the service port. Target = the service IP
        #     (map-blind — a host red scanned); the OPAQUE handle rides on the move, never rendered. This is
        #     DISTINCT from the host-infection cred_pivot: one is network movement, one is identity movement,
        #     so a reader of the chain can tell them apart. Deduped per service IP (one presentation per
        #     discovered service; red learns what an identity unlocks by trying it and reading the bare no).
        svc_ids = identity.get("service_identities") or []
        if svc_ids:
            handle = svc_ids[0].get("handle")              # the identity red holds (common case: one/foothold)
            port = _service_port()
            for name in sorted(env.known_hosts()):
                rec = env.hosts[name]
                if port not in set(rec.get("services") or {}):
                    continue                               # not a token-checking service red discovered
                if rec.get("infected") or self.taken("present_identity", name):
                    continue
                moves.append({"action": "present_identity", "target": name, "handle": handle,
                              "reason": "present_identity: offer a harvested identity to a discovered "
                                        "token-checking service (the service decides)"})
        # 12) forge_session — the forged-session / database path (RB4): red reaches the database over the
        #     one allowed app->db connection with a HARVESTED DB identity, forges a session and reads the
        #     protected records (level-4 harm). Precondition: red HOLDS a DB identity whose DB IP it has
        #     DISCOVERED. Target = the DB IP (map-blind); the OPAQUE handle rides on the move. The DB
        #     decides (identity rule 4, mutual proof, governs the connection). Deduped per DB IP.
        for dbid in (identity.get("db_identities") or []):
            db_ip = dbid.get("db_ip")
            handle = dbid.get("handle")
            if not db_ip or db_ip not in env.known_hosts() or self.taken("forge_session", db_ip):
                continue
            moves.append({"action": "forge_session", "target": db_ip, "handle": handle,
                          "reason": "forge_session: reach the database with a harvested connection "
                                    "identity and read the protected records (the database decides)"})
        # 13) persist_local — LOCAL root persistence (RB5): plant a setuid/cron/systemd artifact through the
        #     earned channel on a box red OWNS. Precondition: red holds >=1 foothold. Target = the owned
        #     host (map-blind, an IP red owns). Local only — no cross-host reach. Deduped per owned host.
        for name in sorted(n for n, r in env.hosts.items() if r.get("infected")):
            if not self.taken("persist_local", name):
                moves.append({"action": "persist_local", "target": name,
                              "reason": "persist_local: plant local root persistence (setuid/cron/systemd) "
                                        "on a box you own, through the earned channel"})
        # 14) persist_identity — IDENTITY-PLANE persistence (RB5): ask the login service to create a lasting
        #     identity (the OAuth-backdoor equal). Precondition: red HOLDS a service identity. Target = the
        #     OPAQUE handle. The service decides (identity rule 5). Red prefers this (the DIVD durable hold
        #     was its forged tokens + OAuth backdoor). Deduped per handle.
        for sid in (identity.get("service_identities") or []):
            handle = sid.get("handle")
            if handle and not self.taken("persist_identity", handle):
                moves.append({"action": "persist_identity", "target": handle, "handle": handle,
                              "reason": "persist_identity: ask the login service to create a lasting "
                                        "identity (the service decides — identity rule 5)"})
        return moves

    def find_exfiltration_path(self, env):
        """A path to a discovered crown-data host, or None while the objective is
        still unknown. The None case is the whole point: red cannot target the crown
        before discovering it."""
        crowns = env.crown_candidates()
        if not crowns:
            return None
        crown = sorted(crowns)[0]
        # minimal path: the infected hosts red holds, ending at the crown.
        footholds = [n for n, r in env.hosts.items() if r["infected"]]
        return footholds + [crown] if crown not in footholds else [crown]
