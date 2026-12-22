"""Read the on-disk spend ledger: `total`, `label <name>`, or `balance` (Dante's 10 December console reading
less every ledgered line since, the same derivation the item-5 and rehearsal scripts used)."""
import json
import sys

rows = [json.loads(line) for line in open("docs/runs/spend_ledger.jsonl") if line.strip()]
what = sys.argv[1]
if what == "total":
    print(f"{sum(float(r.get('usd') or 0) for r in rows):.6f}")
elif what == "label":
    print(f"{sum(float(r.get('usd') or 0) for r in rows if r.get('label') == sys.argv[2]):.6f}")
elif what == "balance":
    since = sum(float(r.get("usd") or 0) for r in rows
                if r.get("label") not in ("artex_feasibility", "artex_feasibility_2"))
    print(f"{48.69 - since:.6f}")
else:
    sys.exit(f"unknown: {what}")
