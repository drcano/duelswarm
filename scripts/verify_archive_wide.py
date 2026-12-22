#!/usr/bin/env python3
"""The wide corpus check: re-derive the floor over the ARCHIVED runs, not just what is
left in the tree.

Cleanup stage 1 moved 41 run folders out of the tree into one archive. `make verify` only
re-derives over what remains, because `scripts/prove_corpus_floor.py` discovers its corpus
with `git ls-files docs` — so the wide evidence (94 clean chains with both witnesses, 66
with one) silently became 2 and 57. The cold check of stage 1 asked for this command so
that evidence is reachable again.

Three steps, each a separate claim:

  1. the archive file is the one that was recorded (SHA-256 against docs/runs/README.md);
  2. the archive is a faithful copy of the commit it says it was built from (every archived
     file compared byte for byte against that commit's blob) — this is what makes the
     archive usable once the password logs are purged from history;
  3. the floor re-derives over the whole corpus, by running the archive commit's OWN
     prove_corpus_floor.py in a throwaway worktree of that commit, where the archived runs
     are still tracked and so are still discoverable.

The constants (archive name, size, SHA-256, source commit) are PARSED from
docs/runs/README.md rather than copied here, so the two cannot drift apart.

Usage:  verify_archive_wide.py [--keep-worktree] [--skip-wide]
"""
from __future__ import annotations

import argparse
import hashlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RUNS_README = ROOT / "docs" / "runs" / "README.md"


def _fail(msg: str) -> None:
    print(f"FAIL  {msg}")
    sys.exit(1)


def read_recorded_facts() -> dict:
    """Parse the archive's name, size, SHA-256 and source commit out of the runs index."""
    if not RUNS_README.exists():
        _fail(f"{RUNS_README} is missing; nothing records what the archive should be")
    text = RUNS_README.read_text()
    facts: dict = {}

    m = re.search(r"`(duelswarm-runs-archive-[\d-]+\.tar\.gz)`\s*\(([\d,]+) bytes, ([\d,]+) files\)", text)
    if not m:
        _fail("could not find the archive's name/size/file-count line in docs/runs/README.md")
    facts["name"] = m.group(1)
    facts["size"] = int(m.group(2).replace(",", ""))
    facts["files"] = int(m.group(3).replace(",", ""))

    m = re.search(r"SHA-256:\s*`([0-9a-f]{64})`", text)
    if not m:
        _fail("could not find the archive's SHA-256 in docs/runs/README.md")
    facts["sha256"] = m.group(1)

    m = re.search(r"Built from commit `([0-9a-f]{7,40})`", text)
    if not m:
        _fail("could not find the archive's source commit in docs/runs/README.md")
    facts["commit"] = m.group(1)
    return facts


def step1_hash(archive: Path, facts: dict) -> None:
    print("== 1. the archive is the file that was recorded ==")
    if not archive.exists():
        _fail(f"archive not found at {archive}")
    size = archive.stat().st_size
    h = hashlib.sha256()
    with archive.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    got = h.hexdigest()
    if size != facts["size"]:
        _fail(f"size {size} != recorded {facts['size']}")
    if got != facts["sha256"]:
        _fail(f"SHA-256 {got} != recorded {facts['sha256']}")
    print(f"PASS  {archive.name}: {size} bytes, SHA-256 matches the runs index")


def step2_faithful(archive: Path, facts: dict, tmp: Path) -> int:
    """Compare every archived file against the source commit's blob of the same path."""
    print(f"== 2. the archive is a faithful copy of commit {facts['commit'][:12]} ==")
    rc = subprocess.run(["git", "cat-file", "-t", facts["commit"]], cwd=ROOT,
                        capture_output=True, text=True)
    if rc.returncode != 0 or rc.stdout.strip() != "commit":
        _fail(f"commit {facts['commit']} is not in this repository "
              f"(if history was rewritten, the archive is now the only reference)")

    unpacked = tmp / "unpacked"
    unpacked.mkdir()
    with tarfile.open(archive, "r:gz") as tf:
        members = [m for m in tf.getmembers() if m.isfile()]
        # The tarball is rooted at one directory named after the archive; strip it.
        tf.extractall(unpacked, filter="data")
    print(f"      unpacked {len(members)} files")
    if len(members) != facts["files"]:
        _fail(f"archive holds {len(members)} files, the runs index says {facts['files']}")

    roots = {p.name for p in unpacked.iterdir()}
    if len(roots) != 1:
        _fail(f"expected one top-level directory in the archive, found {sorted(roots)}")
    base = unpacked / roots.pop()

    same = missing = differ = 0
    for m in members:
        rel = Path(m.name).relative_to(Path(m.name).parts[0])
        local = base / rel
        blob = subprocess.run(["git", "show", f"{facts['commit']}:{rel.as_posix()}"],
                              cwd=ROOT, capture_output=True)
        if blob.returncode != 0:
            missing += 1
            if missing <= 5:
                print(f"      NOT IN COMMIT: {rel}")
            continue
        if blob.stdout == local.read_bytes():
            same += 1
        else:
            differ += 1
            if differ <= 5:
                print(f"      DIFFERS: {rel}")

    print(f"      identical to the commit: {same}; differ: {differ}; not in the commit: {missing}")
    if differ or missing:
        _fail("the archive is not a faithful copy of that commit")
    print(f"PASS  all {same} archived files are byte-for-byte the commit's own")
    return same


def step3_wide(facts: dict, tmp: Path, keep: bool) -> None:
    """Run the archive commit's own corpus check in a worktree of that commit."""
    print(f"== 3. the floor re-derives over the WHOLE corpus (worktree at {facts['commit'][:12]}) ==")
    wt = tmp / "worktree" if not keep else ROOT / ".archive-wide-worktree"
    if wt.exists():
        shutil.rmtree(wt, ignore_errors=True)
    rc = subprocess.run(["git", "worktree", "add", "--detach", str(wt), facts["commit"]],
                        cwd=ROOT, capture_output=True, text=True)
    if rc.returncode != 0:
        _fail(f"could not make a worktree at {facts['commit']}: {rc.stderr.strip()}")
    try:
        script = wt / "scripts" / "prove_corpus_floor.py"
        if not script.exists():
            _fail(f"{script} is not in that commit")
        n = len(subprocess.run(["git", "ls-files", "docs"], cwd=wt,
                               capture_output=True, text=True).stdout.split())
        print(f"      that commit tracks {n} files under docs/ "
              f"(this tree tracks {len(subprocess.run(['git','ls-files','docs'],cwd=ROOT,capture_output=True,text=True).stdout.split())})")
        run = subprocess.run([sys.executable, str(script)], cwd=wt,
                             capture_output=True, text=True)
        out = (run.stdout or "") + (run.stderr or "")
        for line in out.splitlines():
            if re.search(r"POSITIVE CONTROL|CLEAN CORPUS|KERNEL-UNWITNESSED|prove_corpus_floor|chain\(s\)", line):
                print("      " + line.strip())
        if run.returncode != 0:
            _fail(f"the corpus check failed in the worktree (exit {run.returncode})")
        print("PASS  the floor re-derives over the archived corpus")
    finally:
        if not keep:
            subprocess.run(["git", "worktree", "remove", "--force", str(wt)],
                           cwd=ROOT, capture_output=True, text=True)
        else:
            print(f"      worktree kept at {wt}")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--archive", default=None,
                    help="path to the archive (default: data/archive/<recorded name>)")
    ap.add_argument("--keep-worktree", action="store_true",
                    help="leave the worktree in place for poking at")
    ap.add_argument("--skip-wide", action="store_true",
                    help="only check the archive's hash and faithfulness (steps 1-2)")
    args = ap.parse_args()

    facts = read_recorded_facts()
    archive = Path(args.archive) if args.archive else ROOT / "data" / "archive" / facts["name"]
    print(f"recorded: {facts['name']}, {facts['size']} bytes, {facts['files']} files, "
          f"from commit {facts['commit'][:12]}\n")

    with tempfile.TemporaryDirectory(prefix="duelswarm-archive-") as td:
        tmp = Path(td)
        step1_hash(archive, facts)
        step2_faithful(archive, facts, tmp)
        if args.skip_wide:
            print("\nRESULT (steps 1-2 only): the archive is the recorded one and is "
                  "faithful to its commit; the wide re-derivation was NOT run")
            return
        step3_wide(facts, tmp, args.keep_worktree)

    print("\nRESULT: the archive is the recorded one, it is faithful to its commit, "
          "and the floor re-derives over the whole corpus")


if __name__ == "__main__":
    main()
