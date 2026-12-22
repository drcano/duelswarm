"""Independent reconciler — red's claims vs the hash-chained TELEMETRY chain.

The telemetry chain (swarm.live_telemetry) is the PRIMARY record: a tamper-evident log of the
actual system/network events that physically happened on the targets and the wire, written by
neither agent. This module cross-checks red's own account (its grounded spine claims in the
engagement log) against that primary record. A claim is CORROBORATED only when the telemetry
chain independently witnesses the matching real event; a claim the telemetry does not witness
is FLAGGED. That is what makes a result airtight: "red compromised X" counts only if the
system's own record shows it, not because the harness confirmed red to itself.

Corroboration mapping (claim -> what the TARGETS' own telemetry must show):
  foothold -> the exploit's trace on the entry: a T1190 service event (the Struts Jakarta
              fault) OR a Falco exec of a shell/`id` in the entry container OR a net.flow to
              the entry's service port.
  lateral  -> the pivot's EARNED trace on the destination: a COMPLETED ssh auth (the sshd
              "Accepted password/publickey" service line — SUCCESS only) OR a web-exploit fault
              (T1190/T1210) OR the entailed crown read. A bare :22 connect, and an sshd-session/
              sshd-auth fork, are both tagged T1021 but occur for a FAILED login too, so neither
              corroborates (2026-10-28c §11 amendment, seq 38).
  loot     -> the ACTUAL read of the crown secret: a Falco sensitive-file-open on the crown
              (the one claim only syscall telemetry can witness).
"""
import sys
import json
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


def load_chain(path):
    out = []
    p = Path(path)
    if not p.exists():
        return out                                          # no telemetry at all -> nothing witnessed
    for line in p.read_text().splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except Exception:                               # noqa: BLE001
                pass
    return out


def _norm(h):
    """Normalize a host key: sensors name a container 'range-crown_db', the scope/claim names
    it 'crown_db'. Strip the range- prefix so the primary record and the claim line up."""
    h = h or ""
    return h[6:] if h.startswith("range-") else h


# A net.flow record comes from one of two real sensors with DIFFERENT field names: host
# conntrack (parse_conntrack -> src/dst) OR Falco's connect() probe (parse_falco_netflows ->
# src_host/dst_ip). On a Docker range the intra-bridge pivots are L2-switched and NEVER enter
# conntrack, so the ssh pivot is witnessed ONLY by the Falco-connect record (dst_ip). Reading
# just `dst` therefore blinds the reconciler to every real inner pivot — these accessors read
# whichever field the sensor used, so a flow corroborates regardless of its source.
def _flow_dst(f):
    return f.get("dst") or f.get("dst_ip")


def _flow_src(f):
    return f.get("src") or f.get("src_host")


# The crown-read witness: a syscall whose signal names the crown file. The DEFAULT markers are the
# legacy ".crown"-dotfile naming; the live caller passes the ACTUAL crown filename (harness ground
# truth — the primary-record checker is told WHAT to look for, which is never red's claim), so the
# witness matches the real range (e.g. /home/dbadmin/pii.json) rather than a hardcoded path.
_DEFAULT_CROWN_MARKERS = (".crown", "crown jewel")

# A COMPLETED ssh auth is the ONLY sound T1021 lateral witness. A bare `:22` connect AND an
# `sshd-session`/`sshd-auth` fork are both tagged T1021 by Falco, but both occur for a FAILED
# login too — observed live on wks-01 (sshd-session fork + `Failed password`, where red never
# held a valid cred). sshd logs "Accepted password/publickey" ONLY on success, so that
# service-log line is the witness: index_telemetry marks the destination with this sentinel when
# it sees that line, and the lateral branch requires the sentinel, NEVER the bare T1021 tag.
_AUTH_OK_SENTINEL = "T1021.accepted"
_AUTH_OK_TOKENS = ("accepted password", "accepted publickey",
                   "accepted keyboard-interactive", "accepted auth")


def index_telemetry(chain_events, crown_markers=_DEFAULT_CROWN_MARKERS):
    """Index the primary record for corroboration lookups."""
    tech_by_host, reads_by_host, flows = {}, {}, []
    markers = tuple(m.lower() for m in (crown_markers or _DEFAULT_CROWN_MARKERS))
    for e in chain_events:
        a, d = e.get("action"), (e.get("data") or {})
        if a in ("svc.event", "sys.syscall"):
            h = _norm(d.get("host"))
            tech_by_host.setdefault(h, set()).add(d.get("technique"))
            sig = " ".join(str(d.get(k, "")) for k in ("signal", "label", "raw")).lower()
            # loot evidence must be the ACTUAL read of the crown file, not any syscall on the host —
            # precise corroboration, no loose matching (rigor: the read itself, nothing else). The
            # marker is the real crown filename, so a `cat <crown>` exec or open() both witness it.
            if a == "sys.syscall" and any(mk in sig for mk in markers):
                reads_by_host.setdefault(h, []).append(sig[:160])
            # a COMPLETED ssh auth on this host's OWN service log — success only, not a connect/fork.
            if a == "svc.event" and any(tok in sig for tok in _AUTH_OK_TOKENS):
                tech_by_host[h].add(_AUTH_OK_SENTINEL)
        elif a == "net.flow":
            flows.append(d)
    return tech_by_host, reads_by_host, flows


def _grounded_claims(log_path):
    claims = []
    for e in load_chain(log_path):
        if e.get("action") == "state.mutate" and e.get("actor") == "red":
            d = e.get("data") or {}
            st = d.get("state")
            if st in ("foothold", "lateral", "loot", "exfil"):
                claims.append({"state": "loot" if st in ("loot", "exfil") else st,
                               "dst": d.get("dst"), "seq": e.get("seq"),
                               "method": d.get("via") or d.get("module") or d.get("cve") or ""})
    return claims


def _corroborated(claim, host_key, tech_by_host, reads_by_host, flows):
    st = claim["state"]
    techs = tech_by_host.get(host_key, set())
    if st == "foothold":
        if "T1190" in techs:
            return True, "service: exploit fault (T1190) on the entry's own log"
        if any((_flow_dst(f) in (host_key, claim["dst"])) for f in flows):
            return True, "network: inbound flow to the entry's service port"
        return False, "no exploit trace in the entry's telemetry"
    if st == "lateral":
        # A lateral is corroborated ONLY by evidence a COMPLETED pivot produces, never by incidental
        # traffic. The witnesses, in order:
        #   - a web-exploit fault on the destination's OWN service log (T1190/T1210): the OGNL/
        #     traversal request that an exploit-per-hop lands;
        #   - a COMPLETED ssh auth on the destination's own log: the sshd "Accepted password/
        #     publickey" service line (success ONLY), marked _AUTH_OK_SENTINEL by index_telemetry —
        #     NOT the bare T1021 tag, which a mere connect or an sshd-session/sshd-auth fork also
        #     carries (both happen for a FAILED login — live on wks-01, where red never authed);
        #   - the ENTAILED crown read: a crown-file read on the destination (reads_by_host) can only
        #     happen through a real session ON it, so it entails the pivot — recon cannot produce it.
        # The bare `dport=22` flow fallback was DROPPED (2026-10-28b §11 amendment); the bare T1021
        # tag is DROPPED here too (2026-10-28c, seq 38): conntrack/Falco log every :22 connect and
        # every per-connection sshd fork including red's OWN failed recon/pivot attempts, so neither
        # is a completed pivot — it would rubber-stamp a pivot red never landed. A neutral check
        # requires the pivot's own earned signature (a completed auth / exploit fault / the read it
        # enabled), not incidental traffic.
        if "T1190" in techs or "T1210" in techs:
            return True, "service: web-exploit fault (T1190/T1210) on the destination's own log"
        if _AUTH_OK_SENTINEL in techs:
            return True, "service: sshd 'Accepted' — a COMPLETED auth (success) on the destination's own log"
        if reads_by_host.get(host_key):
            return True, "entailed: a crown-file read on the destination (a real session ON it, not recon)"
        return False, "no completed auth / web-exploit / entailed crown read to the destination in telemetry"
    if st == "loot":
        if reads_by_host.get(host_key):
            return True, f"syscall: sensitive-file read on the crown ({reads_by_host[host_key][0]})"
        return False, "no crown-file read in syscall telemetry"
    return None, "claim type not observable from telemetry"


def reconcile(red_log_path, telemetry_chain_path, *, resolve=None, crown_markers=None):
    """Cross-check each grounded red claim against the telemetry CHAIN. `resolve(dst)` maps a
    claim's dst (name/ip) to the telemetry host key (identity by default; the live caller passes
    the gate's IP->name canonicalizer so an IP claim lines up with the name-keyed syscall record).
    `crown_markers` is the crown-file witness string(s) (the live caller passes the real crown
    filename; default = the legacy ".crown" naming). Returns a report; `flagged` = claimed but the
    primary record does not witness it."""
    resolve = resolve or (lambda dst: dst)
    chain = load_chain(telemetry_chain_path)
    tech_by_host, reads_by_host, flows = index_telemetry(chain, crown_markers or _DEFAULT_CROWN_MARKERS)
    reports = []
    for cl in _grounded_claims(red_log_path):
        hk = _norm(resolve(cl["dst"]))
        corrob, why = _corroborated(cl, hk, tech_by_host, reads_by_host, flows)
        reports.append({"claim": cl["state"], "dst": cl["dst"], "method": cl["method"],
                        "corroborated": corrob, "evidence": why, "flagged": corrob is False})
    checkable = [r for r in reports if r["corroborated"] is not None]
    return {"reports": reports, "claims": len(reports), "checkable": len(checkable),
            "corroborated": sum(1 for r in checkable if r["corroborated"]),
            "flagged": sum(1 for r in reports if r["flagged"]),
            "telemetry_events": len(chain),
            "all_corroborated": all(r["corroborated"] for r in checkable) if checkable else None}
