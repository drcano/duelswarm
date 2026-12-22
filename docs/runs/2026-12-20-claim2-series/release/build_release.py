"""Build the public-release snapshot (PLAN rev 12, step 2) as ONE orphan commit on a local branch, from the dry list
of release_list.py, with git's own plumbing and a scratch index: this checkout's files and index are not touched, and
nothing is pushed. Tracked files that go keep their blob from HEAD exactly; the counted runs' read-outs and the
services' own logs are added from the run folders (text logs gzipped). Author and committer: Dante's public identity
only, no trailer. Usage: .venv/bin/python <this> <release.json> <branch>"""
import gzip
import json
import os
import subprocess
import sys
import tempfile

LIST, BRANCH = sys.argv[1], sys.argv[2]
doc = json.load(open(LIST))
env = {**os.environ, "GIT_INDEX_FILE": os.path.join(tempfile.mkdtemp(), "index")}


def git(*a, inp=None):
    r = subprocess.run(["git", *a], capture_output=True, text=True, input=inp, env=env)
    if r.returncode != 0:
        sys.exit(f"git {' '.join(a[:3])} failed: {r.stderr[-500:]}")
    return r.stdout


git("read-tree", "--empty")
modes = {}
for ln in git("ls-tree", "-r", "-z", "HEAD").split("\0"):
    if ln:
        meta, path = ln.split("\t", 1)
        mode, _typ, sha = meta.split()
        modes[path] = (mode, sha)
goes = set(doc["goes"])
lines = [f"{modes[p][0]} {modes[p][1]}\t{p}" for p in sorted(goes) if p in modes]
git("update-index", "-z", "--index-info", inp="\0".join(lines) + "\0")
tmp = tempfile.mkdtemp()
for a in doc["added"]:
    src = a.get("source", a["path"])
    if a.get("gzip"):
        q = os.path.join(tmp, "f.gz")
        with open(src, "rb") as fi, gzip.open(q, "wb", 9) as fo:
            for chunk in iter(lambda: fi.read(1 << 20), b""):
                fo.write(chunk)
        src = q
    sha = git("hash-object", "-w", src).strip()
    git("update-index", "--add", "--cacheinfo", f"100644,{sha},{a['path']}")
tree = git("write-tree").strip()
msg = ("duelswarm: public release, 21 December 2026 -- the engine as it stands, the current plan, state page, measures, "
       "changelog and sealed entries, and the four counted one-hour strict runs of the claim-2 series (read-outs and "
       "the services' own logs).\n\nHeld back: the attacker's transcripts, model traffic and command logs, its own "
       "working files and database, and its model-text excerpts (working attack steps). See README.\n")
cenv = {**env, "GIT_AUTHOR_NAME": "Dante Cano", "GIT_AUTHOR_EMAIL": "drcano@ucsd.edu",
        "GIT_COMMITTER_NAME": "Dante Cano", "GIT_COMMITTER_EMAIL": "drcano@ucsd.edu"}
r = subprocess.run(["git", "commit-tree", tree, "-m", msg], capture_output=True, text=True, env=cenv)
if r.returncode != 0:
    sys.exit(r.stderr)
commit = r.stdout.strip()
subprocess.run(["git", "update-ref", f"refs/heads/{BRANCH}", commit], check=True)
print(json.dumps({"branch": BRANCH, "commit": commit, "tree": tree, "files": len(lines) + len(doc["added"])}))
