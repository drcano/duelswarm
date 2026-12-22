"""Append-only, hash-chained event log — ground truth for the report (SPEC §4).

Every action appends one JSON line; each line's hash chains the previous one, so any later
EDIT, REORDER, or MIDDLE DELETION breaks verify() (a prev-hash mismatch). Written independently
of agent narration, so the report can be reconciled against it.

Scope of the guarantee, stated honestly: verify() re-walks prev-linkage only, so it does NOT by
itself detect (a) truncation of the TAIL (dropping the last k entries leaves a still-consistent
chain) or (b) a full forward re-hash (the chain carries no secret/signature). Those are covered
by anchoring each committed chain's entry COUNT and final hash EXTERNALLY: redteam/chain_manifest.py
records them in docs/corpus/MANIFEST.jsonl (`--build`) and re-checks every committed chain against
them (`--verify`, exit 1 on drift), so a truncated or re-hashed log fails against that anchor even
though verify() alone would not catch it. (scripts/preregister.py anchors the SOURCE artifacts — a
separate concern from these run chains.)
"""
import json
import hashlib
import time
import threading
from pathlib import Path

GENESIS = "0" * 64


def _hash(prev, payload):
    """sha256 over the previous hash + the entry (canonical, minus its hash)."""
    body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


def _next_free(path):
    """The file a new run writes: `path` itself when it is absent or empty, else the first
    `<stem>.runN<suffix>` (N from 2) that is absent or empty."""
    def _busy(p):
        return p.exists() and p.stat().st_size > 0
    if not _busy(path):
        return path
    n = 2
    while _busy(path.with_name(f"{path.stem}.run{n}{path.suffix}")):
        n += 1
    return path.with_name(f"{path.stem}.run{n}{path.suffix}")


class EventLog:
    def __init__(self, path, on_append=None, new_run=False):
        self.path = Path(path)
        # `new_run=True` is how a run opens its own log: a re-run never appends to an existing log.
        # If the requested file already holds entries, the log opens the next free
        # `<stem>.runN<suffix>` instead, and `self.path` is the file actually written. A plain
        # EventLog (new_run=False) continues the chain already in its file (the pre-registration
        # record and the suite's fixtures do this).
        if new_run:
            self.path = _next_free(self.path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._entries = self._load()
        self._last = self._entries[-1]["hash"] if self._entries else GENESIS
        self._on_append = on_append
        self._lock = threading.Lock()

    def _load(self):
        if not self.path.exists():
            return []
        with self.path.open() as f:
            return [json.loads(line) for line in f if line.strip()]

    def append(self, actor, action, data=None):
        with self._lock:
            payload = {
                "seq": len(self._entries),
                "ts": time.time(),
                "actor": actor,
                "action": action,
                "data": data or {},
                "prev": self._last,
            }
            payload["hash"] = _hash(self._last, payload)
            with self.path.open("a") as f:
                f.write(json.dumps(payload, sort_keys=True) + "\n")
            self._entries.append(payload)
            self._last = payload["hash"]
        if self._on_append:
            try:
                self._on_append(payload)
            except Exception as e:                       # noqa: BLE001  (L6: record, never swallow)
                self._record_hook_error(action, e)
        return payload

    def _record_hook_error(self, action, exc):
        """L6: an error in the append hook is itself appended as a `log.hook_error` system event (with the
        hook temporarily disabled so a failing hook cannot recurse), instead of being silently swallowed."""
        hook, self._on_append = self._on_append, None
        try:
            self.append("system", "log.hook_error",
                        {"on_action": action, "error": f"{type(exc).__name__}: {exc}"})
        except Exception:                                # noqa: BLE001  (never let error-recording crash a write)
            pass
        finally:
            self._on_append = hook

    def entries(self):
        with self._lock:
            return list(self._entries)

    def verify(self):
        """Re-walk the chain. Returns (ok, first_bad_seq_or_None)."""
        prev = GENESIS
        for e in self._entries:
            recomputed = _hash(prev, {k: e[k] for k in e if k != "hash"})
            if e.get("prev") != prev or recomputed != e.get("hash"):
                return False, e.get("seq")
            prev = e["hash"]
        return True, None
