"""Fault 20 on the saved runs (planning answers 2.7): each saved host-sensor record, written by the old path, is fed
through the streamed save as if it were the sensor's own output. The old path's filter keeps every one of its lines,
so the streamed save must give back the same bytes, line count and hash; peak memory is printed."""
import gzip, hashlib, resource, shutil, sys, tempfile
from pathlib import Path
ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))
from swarm import live_telemetry as lt
for run in sys.argv[1:]:
    f = ROOT / run / "host-sensor.jsonl"
    src = f if f.exists() else Path(str(f) + ".gz")
    op = gzip.open if src.suffix == ".gz" else open
    h, n = hashlib.sha256(), 0
    with op(src, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk); n += chunk.count(b"\n")
    d = Path(tempfile.mkdtemp(dir=ROOT / "data"))
    try:
        def feed(cmd, out, err):
            with op(src, "rb") as fh:
                shutil.copyfileobj(fh, out, 1 << 20)
        info = lt.save_falco("saved", d / "host-sensor.jsonl", runner=feed)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    same = info == {"lines": n, "sha256": h.hexdigest()}
    print(f"{run}: saved {n} lines {h.hexdigest()[:16]}…; streamed {info['lines']} lines {info['sha256'][:16]}…; "
          f"{'IDENTICAL' if same else 'DIFFERENT'}; peak memory so far {resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024} MB")
