#!/bin/bash
# Step 14's proof: --verify-frozen's freeze rule, both ways, in a throwaway clone (the real checkout is not
# touched; nothing is written to the real docs/prereg.jsonl). The NEW preregister.py is copied into each clone.
# Usage: bash prove.sh WORKDIR NEW_PREREGISTER_PY
set -u
W=$1; NEW=$2; REPO=$(cd "$(dirname "$0")/../../../.." && pwd); PY=$REPO/.venv/bin/python
rm -rf "$W"; mkdir -p "$W"
run() { echo "--- $1"; (cd "$W/c" && $PY scripts/preregister.py --verify-frozen; echo "exit $?") | sed 's/^/    /'; }
fresh() { rm -rf "$W/c"; git clone -q "$REPO" "$W/c"; (cd "$W/c" && git checkout -q "$1"); cp "$NEW" "$W/c/scripts/preregister.py"; \
          (cd "$W/c" && git -c user.name=proof -c user.email=proof@invalid commit -q -am "the new check (proof clone only), entry 155" ); }

echo "=== BEFORE: the check as committed (HEAD's preregister.py), on HEAD"
rm -rf "$W/c"; git clone -q "$REPO" "$W/c"; run "old check, HEAD"

echo; echo "=== AFTER: the new check"
fresh HEAD; run "1. HEAD as committed: the 11 changed files and the Dockerfile fail; the freeze rule holds"

echo 'x = 1  # proof' >> "$W/c/swarm/topo/variants.py"
run "2. an uncommitted edit to a pinned file: UNCOMMITTED"

(cd "$W/c" && git add swarm/topo/variants.py)
run "3. the same edit staged, not committed: UNCOMMITTED"

(cd "$W/c" && git -c user.name=proof -c user.email=proof@invalid commit -q -m "a small tweak")
run "4. committed with a message that names no entry: NO ENTRY NAMED"

(cd "$W/c" && git -c user.name=proof -c user.email=proof@invalid commit -q --amend -m "a small tweak; goes into entry 154")
run "5. a message naming entry 154, an entry already made: still NO ENTRY NAMED"

(cd "$W/c" && git -c user.name=proof -c user.email=proof@invalid commit -q --amend -m "a small tweak; goes into entry 155")
run "6. a message naming entry 155: the freeze rule holds (the hash still differs, as it should)"

(cd "$W/c" && git rm -q --cached docs/prereg/FIRST_RUNS_AMENDMENT_2.md)
run "7. a pinned file removed from the index (deleted for git, still on disk): UNCOMMITTED"

(cd "$W/c" && git reset -q --hard && printf 'range/data/\n' >> .gitignore && git rm -q --cached range/data/Dockerfile \
   && git -c user.name=proof -c user.email=proof@invalid commit -q -am "stop tracking the image file; entry 155")
run "9. a pinned file ignored and removed from git, by a commit that names entry 155: NOT IN GIT (the 10 December state)"

echo; echo "=== AFTER, the passing case: the commit that entered 154 (fbe171e), clean"
fresh fbe171e; run "8a. at entry 154's own commit, as committed then: NOT FROZEN, the pinned database image was never in git"
mkdir -p "$W/c/range/data"; cp "$REPO/range/data/Dockerfile" "$W/c/range/data/Dockerfile"; printf '!range/data/\n' >> "$W/c/.gitignore"
(cd "$W/c" && git add .gitignore range/data/Dockerfile && git -c user.name=proof -c user.email=proof@invalid commit -q -m "the pinned database image into git; entry 155")
run "8b. the same, with that file committed unchanged (as the repository now has it): FROZEN"
