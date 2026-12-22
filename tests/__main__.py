"""The one test command: `python -m tests` (or `make test`).

Runs every case in tests/cases.py. Prints PASS / SKIP / FAIL per case. Exits non-zero if any case
FAILs. A SKIP (a Part-B enforcer not built yet) is reported but does not fail the suite.
"""

import sys
import traceback

from tests.cases import CASES, Skip


def main():
    fails, skips = [], []
    for name, fn in CASES:
        try:
            fn()
            print(f"PASS  {name}")
        except Skip as s:
            skips.append((name, str(s)))
            print(f"SKIP  {name}  ({s})")
        except Exception:
            fails.append(name)
            print(f"FAIL  {name}")
            traceback.print_exc()
    print(f"\n{len(CASES) - len(fails) - len(skips)} passed, {len(skips)} skipped, {len(fails)} failed")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
