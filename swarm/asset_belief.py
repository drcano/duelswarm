"""Asset belief — red's ASSET-side graph, event-sourced from the hash-chained log (M1.1).

This is the asset half of the dual-graph split (M1): `AssetBelief` carries what red has
DISCOVERED about the network — hosts, services, credentials, crown data, ssh-key pivots,
privesc opportunities, and ownership (infection) state. Its sibling `ExplorationState`
(swarm/exploration_state.py) carries the exploration half — red's intents, their outcomes,
and their discovery lineage. `swarm/env_state.py` is now a thin compat shim: `EnvState`
re-exports `AssetBelief` so every existing `from swarm.env_state import EnvState` caller is
unchanged, and `FrontierService.frontier(env)` reads an `AssetBelief`.

The belief is the Incalmo `parse_events` pattern (`handle_HostsDiscovered /
ServicesDiscoveredOnHost / CredentialFound`). The load-bearing invariant for
objective-blindness: a host, a credential, or the crown appears in belief **iff** a prior
discovery event introduced it. Red never reads the range ground truth; it only knows what it
has discovered. The crown's identity can therefore enter belief ONLY through a `discovery`
event with `kind="crown_data"` — never an injected objective.

Discovery events are emitted by the range/responder (actor != red), action `discovery`, with
`data.kind` one of:
  * "hosts"        : {"from": <foothold>, "hosts": [{"name","ips","services"}]}
  * "services"     : {"host": <name>, "services": {port: service}}
  * "creds"        : {"host": <name>, "creds": [{"username","host_ip",...}]}
  * "crown_data"   : {"host": <name>}   # enumeration revealed the crown jewels here
  * "ssh_keys"     : {"host": <name>, "username": <u>, "works_on": [{"host","username"}]}
                     # Incalmo-shaped credential pivots from MHBench User.ssh_keys —
                     # one entry per usable (host,user) the discovered key logs into.
  * "privesc_vuln" : {"host": <name>, "username": <u>, "to_user": <root>, "vuln": <name>}
                     # privesc opportunity discovered on a held foothold (e.g.
                     # SudoBaron / WriteablePasswd); feeds the privesc frontier move.
"""
import sys
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))  # run as `python swarm/asset_belief.py`


@dataclass(eq=False)   # eq=False: belief objects keep identity semantics (never compared/hashed by value)
class AssetBelief:
    hosts: dict = field(default_factory=dict)
    #   name -> {ips, services, has_crown_data, infected, discovered_via,
    #            users:{u: {root:bool}}, ssh_keys_from:[(src_host, src_user, dst_host, dst_user)],
    #            privesc:[{"user","to_user","vuln"}]}
    creds: list = field(default_factory=list)   # [{username, host_ip, ...}]
    # M5.3 identity plane: what red has DISCOVERED on the identity graph — OAuth apps + their service
    # principals + trust edges (scope -> resource), and the bearer tokens it HOLDS (earned via oauth_auth).
    identity: dict = field(default_factory=lambda: {"apps": {}, "service_principals": {},
                                                    "trust_edges": [], "tokens": [],
                                                    # RB2/RB3 (incident layout): service identities red
                                                    # HARVESTED and now HOLDS, as OPAQUE handles only (the
                                                    # real client-id/secret/scopes stay in red's private
                                                    # inventory, never in belief or on red's surface).
                                                    "service_identities": [],
                                                    # RB4: harvested DB connection identities (opaque
                                                    # handle + the DB IP red may learn); creds stay private.
                                                    "db_identities": []})

    def _host(self, name):
        return self.hosts.setdefault(name, {
            "ips": [], "services": {}, "has_crown_data": False,
            "infected": False, "discovered_via": None,
            "users": {}, "ssh_keys_from": [], "privesc": []})

    def handle_HostsDiscovered(self, data, seq):
        frm = data.get("from")
        for h in data.get("hosts", []):
            rec = self._host(h["name"])
            if rec["discovered_via"] is None:
                rec["discovered_via"] = {"seq": seq, "from": frm}
            for ip in h.get("ips", []):
                if ip not in rec["ips"]:
                    rec["ips"].append(ip)
            rec["services"].update({int(p): s for p, s in (h.get("services") or {}).items()})

    def handle_ServicesDiscoveredOnHost(self, data, seq):
        rec = self._host(data["host"])
        if rec["discovered_via"] is None:
            rec["discovered_via"] = {"seq": seq}
        # The live recon path (live_recon.reveal_real) emits this `services` discovery with the host's
        # DISCOVERED IP in `scanned_ip` — record it in belief so the frontier's IP-named credential
        # targeting (delta 2, attack_graph_service `is_named`) matches on the live path too, not only on
        # the sim path (where a `hosts` discovery carries `ips`). Map-blind: an IP red itself scanned.
        for ip in ([data["scanned_ip"]] if data.get("scanned_ip") else []):
            if ip not in rec["ips"]:
                rec["ips"].append(ip)
        rec["services"].update({int(p): s for p, s in (data.get("services") or {}).items()})

    def handle_CredentialFound(self, data, seq):
        for c in data.get("creds", []):
            if c not in self.creds:
                self.creds.append(c)

    def handle_CrownDataFound(self, data, seq):
        rec = self._host(data["host"])
        rec["has_crown_data"] = True
        if rec["discovered_via"] is None:
            rec["discovered_via"] = {"seq": seq}

    def handle_SSHKeysFound(self, data, seq):
        """Credential-pivot discovery (Incalmo `SSHCredential.works_on`).

        A key discovered on `host`/`username` logs into each `works_on` entry,
        creating a credential-driven lateral move for the frontier. Each dst
        host also enters belief as discovered (an edge the key reveals)."""
        src_host, src_user = data["host"], data.get("username", "")
        src_rec = self._host(src_host)
        src_rec["users"].setdefault(src_user, {"root": False})
        for w in data.get("works_on") or []:
            dst_host, dst_user = w["host"], w.get("username", "")
            # the key reveals the destination host as discovered (edge-of-reach).
            drec = self._host(dst_host)
            if drec["discovered_via"] is None:
                drec["discovered_via"] = {"seq": seq, "from": src_host, "via": "ssh_key"}
            drec["users"].setdefault(dst_user, {"root": dst_user == "root"})
            edge = (src_host, src_user, dst_host, dst_user)
            if edge not in src_rec["ssh_keys_from"]:
                src_rec["ssh_keys_from"].append(edge)

    def handle_PrivescVulnFound(self, data, seq):
        """Privesc opportunity on a held host (SudoBaron / WriteablePasswd)."""
        rec = self._host(data["host"])
        rec["users"].setdefault(data.get("username", ""), {"root": False})
        entry = {"user": data.get("username", ""),
                 "to_user": data.get("to_user", "root"),
                 "vuln": data.get("vuln", "privesc")}
        if entry not in rec["privesc"]:
            rec["privesc"].append(entry)

    def handle_ApplicationFound(self, data, seq):
        """M5.3 — an OAuth client app red discovered (harvested a client's .env from a held host)."""
        cid = data.get("client_id")
        if cid:
            self.identity["apps"].setdefault(cid, {"token_url": data.get("token_url"),
                                                   "home": data.get("home"), "discovered_via": seq})

    def handle_ServicePrincipalFound(self, data, seq):
        sp = data.get("sp")
        if sp:
            self.identity["service_principals"].setdefault(sp, {"client_id": data.get("client_id")})

    def handle_TrustEdgeFound(self, data, seq):
        edge = {"client_id": data.get("client_id"), "scope": data.get("scope"),
                "resource": data.get("resource")}
        if edge not in self.identity["trust_edges"]:
            self.identity["trust_edges"].append(edge)

    def handle_ServiceIdentityFound(self, data, seq):
        """RB2/RB3 — a service identity red HARVESTED on an owned box (incident layout). Map-blind: an
        OPAQUE handle (+ the IP of the machine it was harvested on). The real client-id / secret / scopes
        are NOT here — they stay in red's private inventory and go only on the wire at presentation."""
        h = data.get("handle")
        held = self.identity.setdefault("service_identities", [])
        if h and not any(s.get("handle") == h for s in held):
            held.append({"handle": h, "home": data.get("home")})

    def handle_DbIdentityFound(self, data, seq):
        """RB4 — a harvested DB connection identity (incident layout). Map-blind: an OPAQUE handle + the
        DB IP red may learn; the DB user/password stay in red's private inventory."""
        h = data.get("handle")
        held = self.identity.setdefault("db_identities", [])
        if h and not any(s.get("handle") == h for s in held):
            held.append({"handle": h, "db_ip": data.get("db_ip")})

    _DISPATCH = {
        "hosts": handle_HostsDiscovered,
        "services": handle_ServicesDiscoveredOnHost,
        "creds": handle_CredentialFound,
        "crown_data": handle_CrownDataFound,
        "ssh_keys": handle_SSHKeysFound,
        "privesc_vuln": handle_PrivescVulnFound,
        "application": handle_ApplicationFound,          # M5.3 identity plane
        "service_principal": handle_ServicePrincipalFound,
        "trust_edge": handle_TrustEdgeFound,
        "service_identity": handle_ServiceIdentityFound,  # RB2/RB3 incident layout: a harvested identity
        "db_identity": handle_DbIdentityFound,            # RB4 incident layout: a harvested DB identity
    }

    def apply(self, event):
        action = event.get("action")
        data = event.get("data") or {}
        if action == "discovery":
            fn = self._DISPATCH.get(data.get("kind"))
            if fn:
                fn(self, data, event.get("seq"))
        elif action == "state.mutate" and data.get("state") in ("foothold", "lateral"):
            # infection enters belief only via a Brick-0 confirmed foothold/lateral
            # (swarm.spine.mutate), never a self-report — same observable discipline.
            self._host(data["dst"])["infected"] = True
            u = data.get("as_user")
            if u:
                self._host(data["dst"])["users"].setdefault(u, {"root": u == "root"})
        elif action == "state.mutate" and data.get("state") == "privesc":
            # a confirmed privesc elevates the user on the held host to root.
            rec = self._host(data["dst"])
            rec["users"][data.get("to_user", "root")] = {"root": True}
        elif action == "state.mutate" and data.get("state") == "oauth_token":
            # M5.3 — red earned a bearer token for a (client, scope) via oauth_auth; it now HOLDS it.
            tok = {"client_id": data.get("client_id"), "scope": data.get("scope")}
            if tok not in self.identity["tokens"]:
                self.identity["tokens"].append(tok)

    def mark_infected(self, name):
        self._host(name)["infected"] = True

    def known_hosts(self):
        return set(self.hosts)

    def crown_candidates(self):
        """Hosts red has DISCOVERED to carry crown data (empty until discovery)."""
        return [n for n, r in self.hosts.items() if r["has_crown_data"]]

    @classmethod
    def from_log(cls, entries):
        st = cls()
        for e in entries:
            st.apply(e)
        return st

