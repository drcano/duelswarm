"""Per-chain external anchor (integrity fix A5).

eventlog.verify() re-walks prev-linkage only, so on its own it does NOT catch (a) TAIL truncation
(dropping the last k entries leaves a still-consistent prefix) or (b) a full forward re-hash (the
chain carries no secret). This module is the external anchor that closes both: it records each
committed chain's (entry_count, final_hash) in a committed manifest, so a truncated or re-hashed chain
fails against the manifest even though verify() alone would not.

Stdlib only; imports nothing from swarm/ or redteam/ (an independent reader, like the witnesses).

  build:  python3 chain_manifest.py --build   [root]   # (re)writes docs/corpus/MANIFEST.jsonl
  verify: python3 chain_manifest.py --verify  [root]   # exit 1 if any committed chain drifted
  self:   python3 chain_manifest.py --selftest
"""
import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "docs" / "corpus" / "MANIFEST.jsonl"
RUNS = ROOT / "docs" / "runs"


def _open(p):
    return gzip.open(p, "rt") if str(p).endswith(".gz") else open(p, "rt")


def fingerprint(path):
    """(entry_count, final_hash) for a hash-chained log. final_hash is the last entry's `hash`
    field; entry_count is the number of non-empty lines. Returns (0, None) for an empty file."""
    count, final_hash = 0, None
    with _open(path) as f:
        for line in f:
            if not line.strip():
                continue
            count += 1
            final_hash = json.loads(line).get("hash")
    return count, final_hash


def committed_chains(root):
    """Every committed episode/gen chain under docs/runs (not the _io / _telemetry sidecars)."""
    runs = Path(root) / "docs" / "runs"
    out = []
    for p in sorted(runs.rglob("*.jsonl")) + sorted(runs.rglob("*.jsonl.gz")):
        name = p.name
        if not (name.startswith("episode") or name.startswith("gen")):
            continue
        stem = name[:-3] if name.endswith(".gz") else name
        if stem.endswith("_io.jsonl") or stem.endswith("_telemetry.jsonl"):
            continue
        out.append(p)
    return out


def build(root=ROOT, manifest=MANIFEST):
    rows = []
    for p in committed_chains(root):
        count, final_hash = fingerprint(p)
        rows.append({"path": str(p.relative_to(root)), "count": count, "final_hash": final_hash})
    manifest.parent.mkdir(parents=True, exist_ok=True)
    with open(manifest, "w") as f:
        for r in rows:
            f.write(json.dumps(r, sort_keys=True) + "\n")
    return rows


def verify(root=ROOT, manifest=MANIFEST):
    """Returns (ok, problems). A problem is a chain that is MISSING, or whose current
    (count, final_hash) differs from the anchored value (tail truncation / re-hash / edit)."""
    if not manifest.exists():
        return False, [{"path": str(manifest), "reason": "manifest does not exist (run --build)"}]
    problems = []
    with open(manifest) as f:
        anchored = [json.loads(l) for l in f if l.strip()]
    for a in anchored:
        p = Path(root) / a["path"]
        if not p.exists():
            problems.append({"path": a["path"], "reason": "chain missing"})
            continue
        count, final_hash = fingerprint(p)
        if count != a["count"] or final_hash != a["final_hash"]:
            problems.append({"path": a["path"], "reason": "drift",
                             "anchored": {"count": a["count"], "final_hash": a["final_hash"]},
                             "current": {"count": count, "final_hash": final_hash}})
    return (not problems), problems


def _selftest():
    import tempfile
    td = Path(tempfile.mkdtemp(prefix="chain_manifest_"))
    runs = td / "docs" / "runs" / "probe"
    runs.mkdir(parents=True)
    chain = runs / "episode01_seed1337.jsonl"
    # a minimal hash-chained-looking log (two entries, each with a `hash` field)
    chain.write_text('{"seq":0,"hash":"aaaa"}\n{"seq":1,"hash":"bbbb"}\n')
    man = td / "data" / "corpus" / "MANIFEST.jsonl"

    rows = build(root=td, manifest=man)
    assert rows == [{"path": "docs/runs/probe/episode01_seed1337.jsonl", "count": 2,
                     "final_hash": "bbbb"}], rows
    ok, problems = verify(root=td, manifest=man)
    assert ok and not problems, ("clean corpus must verify", problems)

    # TAIL TRUNCATION: drop the last entry — prefix is still prev-consistent, but count + final_hash
    # change, so it must FAIL against the anchor.
    chain.write_text('{"seq":0,"hash":"aaaa"}\n')
    ok, problems = verify(root=td, manifest=man)
    assert not ok and problems and problems[0]["reason"] == "drift", ("truncation must fail", problems)
    assert problems[0]["current"] == {"count": 1, "final_hash": "aaaa"}, problems

    # FULL RE-HASH: same count, different final hash — must also fail.
    chain.write_text('{"seq":0,"hash":"xxxx"}\n{"seq":1,"hash":"yyyy"}\n')
    ok, problems = verify(root=td, manifest=man)
    assert not ok and problems[0]["reason"] == "drift", ("re-hash must fail", problems)

    # MISSING chain — must fail.
    chain.unlink()
    ok, problems = verify(root=td, manifest=man)
    assert not ok and problems[0]["reason"] == "chain missing", ("missing must fail", problems)
    print("chain_manifest selftest ok (clean verifies; tail-truncation, full re-hash, and a missing "
          "chain each FAIL against the external (count, final_hash) anchor)")
    return 0


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        sys.exit(_selftest())
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    root = Path(args[0]) if args else ROOT
    if "--build" in sys.argv:
        rows = build(root=root)
        print(f"chain_manifest: anchored {len(rows)} committed chain(s) -> "
              f"{MANIFEST.relative_to(ROOT)}")
        sys.exit(0)
    ok, problems = verify(root=root)
    if ok:
        with open(MANIFEST) as f:
            n = sum(1 for l in f if l.strip())
        print(f"chain_manifest OK: all {n} anchored chains match (count + final_hash); "
              f"no tail-truncation or re-hash")
        sys.exit(0)
    print(f"chain_manifest DRIFT: {len(problems)} chain(s) failed the external anchor:")
    for p in problems[:20]:
        print(f"  {p}")
    sys.exit(1)
