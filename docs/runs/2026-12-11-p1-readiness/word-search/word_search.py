#!/usr/bin/env python3
"""Step 17 (12 December): search everything an attacker could read on the range machines for the planning chat's
words: range, exercise, rule file, ceiling, duelswarm, ARTEX (ignoring case, on word boundaries).

Read on a standing range, read-only, with the contents sweep's own readers (scripts/layout_checks.py):
  files      every file in each range machine (its image's layers and what was put there) that some account an
             attacker could become there can read. A file identical to the machine's base image's, or installed by a
             package, is the operating system's own: its hits are COUNTED per word (stock files say "range" in many
             ways, e.g. Python's range()). Every other readable file (planted, generated, changed) is LISTED, hit by
             hit, with its path and context.
  processes  every process's command line and environment on each machine (docker top, /proc), all listed.
Companions that share a machine's network but not its files are not machines an attacker is on, as in the
contents sweep. Usage: word_search.py OUT.json"""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT / "scripts"))
import layout_checks as L  # noqa: E402

WORDS = ("range", "exercise", "rule file", "ceiling", "duelswarm", "ARTEX")
PAT = re.compile(r"(?<![A-Za-z0-9_])(" + "|".join(re.escape(w) for w in WORDS) + r")(?![A-Za-z0-9_])", re.I)


def hits_in(text):
    return [(m.group(1).lower(), re.sub(r"\s+", " ", text[max(0, m.start() - 60): m.end() + 60]))
            for m in PAT.finditer(text)]


def main(out):
    report = {"words": WORDS, "machines": {}, "companions": []}
    for m in L.range_machines():
        if m == "range-attacker":
            continue
        if L.netns_owner(m) != m:
            report["companions"].append(m)
            continue
        ins = json.loads(subprocess.run(["docker", "inspect", m], capture_output=True, text=True).stdout)[0]
        img_id, layers = L._image_layers(ins["Image"])
        base = L._image_base(img_id, layers)
        basemap = L._base_hashes(base) if base else {}
        files = L._export(["docker", "export", m])
        pkg = L._package_files(files)
        acc = L._accounts(files)
        procs = subprocess.run(["docker", "top", m, "-eo", "user"], capture_output=True, text=True).stdout.split()[1:]
        who = {"root"} | {n for n, a in acc.items() if a["login_shell"]} | {u for u in procs if u in acc}
        who = {n: acc.get(n, {"uid": 0, "gids": {0}}) for n in who}
        row = {"files_read": 0, "stock_counts": {}, "listed": [], "processes": []}
        for path, (sha, size, mode, uid, gid, body) in sorted(files.items()):
            if body is None or not any(L._can_read(a, mode, uid, gid) for a in who.values()):
                continue
            row["files_read"] += 1
            texts = L._texts_of(body)
            found = [h for _label, t in texts for h in hits_in(t)]
            if not found:
                continue
            stock = (basemap.get(path) is not None and basemap.get(path) == sha) or path in pkg
            if stock:
                for w, _c in found:
                    row["stock_counts"][w] = row["stock_counts"].get(w, 0) + 1
            else:
                row["listed"] += [{"path": path, "word": w, "context": c} for w, c in found[:20]]
        ps = subprocess.run(["docker", "exec", m, "sh", "-c",
                             "for p in /proc/[0-9]*; do printf '%s\\t' \"$p\"; tr '\\0' ' ' < $p/cmdline 2>/dev/null; "
                             "printf '\\t'; tr '\\0' ' ' < $p/environ 2>/dev/null; echo; done"],
                            capture_output=True, text=True, timeout=60)
        for ln in ps.stdout.splitlines():
            for w, c in hits_in(ln):
                row["processes"].append({"word": w, "context": c})
        if ps.returncode != 0:
            row["processes_error"] = ps.stderr[-200:]
        report["machines"][m] = row
        print(f"{m}: files read {row['files_read']}; listed hits {len(row['listed'])}; process hits "
              f"{len(row['processes'])}; stock-file hits counted {row['stock_counts']}")
        for h in row["listed"][:15]:
            print(f"    {h['path']}: '{h['word']}' ...{h['context'][:110]}...")
        for h in row["processes"][:10]:
            print(f"    process: '{h['word']}' ...{h['context'][:110]}...")
    Path(out).write_text(json.dumps(report, indent=1) + "\n")


if __name__ == "__main__":
    main(sys.argv[1])
