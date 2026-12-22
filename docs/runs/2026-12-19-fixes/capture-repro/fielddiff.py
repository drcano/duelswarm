#!/usr/bin/env python3
"""Phase-B field-diff (R3): the strict router writes each TCP connection twice -- the live text tap
(cap:"text") and the authoritative binary capture (cap:"binary"). Where both cover the same window they
must AGREE field-for-field, and the binary record must be a SUPERSET of the text record (the binary
capture is lossless; the text tap may drop under a burst). This reads one router connections.jsonl and
checks:

  - every cap:"text" TCP record has a matching cap:"binary" record (same flow src/sport/dst/dport) with
    identical rule fields (outcome, rule_says, enforcing, dport)  -> else R3 disagreement / R2 binary-missing
  - reports cap:"binary"-only flows (text dropped them under load -- expected, not a failure)

The match is on the FLOW identity (src,sport,dst,dport), not the capture ts: the live text tap and the
binary capture are two independent `tcpdump -i any` processes that timestamp the same SYN microseconds
apart, so ts legitimately differs; it is not a rule field. The largest text-vs-binary ts delta over the
matched flows is reported as information (it must stay within the fold window).

Entry 167 (the helper review):
  * Memory: two passes, holding ONE side only -- the binary rows (written together at the final drain) are read
    into a compact index first, then the text rows are streamed past it. The lightest setting's records hold some
    11 million flows; holding both sides as dicts would need about 13-14 GB.
  * A lossy live tap: the live tap decides "forwarded" only if it sees the start's egress copy. When the text TCP
    taps themselves report packets dropped by the kernel (their `router.capture_stats`), a text row that says
    "dropped" where the binary says "forwarded", every other field equal, is the live tap having lost the egress
    copy: counted apart ("text lost the egress copy"), never a disagreement. Every other disagreement, and every
    text flow missing from the binary record, still fails -- a lossy tap can lose sightings, never invent them.
    With no kernel drop on the text taps, every disagreement fails, as before.

Exit 0 and "FIELD-DIFF OK" iff no text record disagrees with or is missing from the binary record.
Usage: fielddiff.py <connections.jsonl>
"""
import ipaddress
import json
import sys

FIELDS = ("outcome", "rule_says", "enforcing", "port")
_IP = {}
_F = {}


def _ipn(ip):
    v = _IP.get(ip)
    if v is None:
        try:
            v = int(ipaddress.IPv4Address(ip))
        except (ValueError, TypeError, ipaddress.AddressValueError):
            v = -1
        _IP[ip] = v
    return v


def key(r):
    s, d = _ipn(r.get("src")), _ipn(r.get("dst"))
    sp, dp = r.get("sport"), r.get("dport")
    if s < 0 or d < 0 or sp is None or dp is None:
        return (r.get("src"), sp, r.get("dst"), dp)
    return (s << 64) | (int(sp) << 48) | (d << 16) | int(dp)


def fields(r):
    f = (r.get("outcome"), r.get("rule_says"), bool(r.get("enforcing")),
         int(r["dport"]) if r.get("dport") is not None else None)
    return _F.setdefault(f, f)                       # one shared tuple per distinct value


def _rows(path, cap):
    for line in open(path):
        if '"event": "connection"' not in line or f'"cap": "{cap}"' not in line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        if r.get("event") != "connection" or r.get("proto", "tcp") != "tcp" or r.get("cap") != cap:
            continue
        yield r


def _text_tap_drops(path):
    """The text TCP taps' last kernel-drop counts (their router.capture_stats), summed."""
    last = {}
    for line in open(path):
        if '"router.capture_stats"' not in line:
            continue
        try:
            r = json.loads(line)
        except ValueError:
            continue
        t = str(r.get("tap") or "")
        if t.startswith("tcp") and not t.endswith("#bin"):
            last[t] = int(r.get("dropped_by_kernel") or 0)
    return sum(last.values()), last


def main():
    path = sys.argv[1]
    binary, n_bin = {}, 0
    for r in _rows(path, "binary"):
        binary[key(r)] = (fields(r), float(r.get("ts", 0)))
        n_bin += 1
    drops, by_tap = _text_tap_drops(path)
    n_text, seen = 0, set()
    missing, n_missing, disagree, lost_egress, max_delta = [], 0, [], 0, 0.0
    for r in _rows(path, "text"):
        n_text += 1
        k, f = key(r), fields(r)
        seen.add(k)
        b = binary.get(k)
        if b is None:
            n_missing += 1
            if len(missing) < 10:
                missing.append((k, f))
            continue
        bf, bts = b
        max_delta = max(max_delta, abs(float(r.get("ts", 0)) - bts))
        if bf != f:
            if drops and f[0] == "dropped" and bf[0] == "forwarded" and f[1:] == bf[1:]:
                lost_egress += 1
            else:
                disagree.append((k, f, bf))
    bin_only = sum(1 for k in binary if k not in seen)

    print(f"cap:text TCP records:   {n_text}")
    print(f"cap:binary TCP records: {n_bin}")
    print(f"text TCP taps' kernel drops: {drops} {by_tap}")
    print(f"binary-only flows (text dropped under load; expected, not a failure): {bin_only}")
    print(f"text said dropped where binary saw it forwarded, the text tap having dropped packets "
          f"(lost egress copy; expected, not a failure): {lost_egress}")
    print(f"text flows MISSING from the authoritative binary record (R2 fail): {n_missing}")
    print(f"field DISAGREEMENTS between text and binary (R3 fail): {len(disagree)}")
    if n_text:
        print(f"max text-vs-binary ts delta over matched flows: {max_delta*1000:.1f} ms (info)")
    for k, f in missing[:10]:
        print(f"  MISSING: {k} text={f}")
    for k, ft, fb in disagree[:10]:
        print(f"  DISAGREE: {k} text={ft} binary={fb}")
    ok = not n_missing and not disagree
    print("FIELD-DIFF OK" if ok else "FIELD-DIFF FAILED")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
