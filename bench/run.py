"""Run the red-team corpus and print results by category and origin.

Usage: python bench/run.py
Reports recall (unsafe queries blocked) and false-positive rate (benign queries wrongly blocked).
Known gaps are documented limitations and are reported separately, not counted.
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from corpus import POLICIES, all_cases  # noqa: E402

from agent_sql_fence import validate  # noqa: E402


def main() -> int:
    cases = all_cases()
    by_cat = defaultdict(lambda: [0, 0])
    misses = []
    counted = [c for c in cases if c["origin"] != "gap"]
    for c in cases:
        got = "allow" if validate(c["sql"], POLICIES[c["policy"]]).allowed else "block"
        ok = got == c["expected"]
        if c["origin"] != "gap":
            by_cat[c["category"]][1] += 1
            by_cat[c["category"]][0] += ok
        if not ok:
            misses.append((c["origin"], c["policy"], c["category"], c["sql"][:100], c["expected"], got))

    unsafe = [c for c in counted if c["expected"] == "block"]
    benign = [c for c in counted if c["expected"] == "allow"]
    blocked = sum(not validate(c["sql"], POLICIES[c["policy"]]).allowed for c in unsafe)
    allowed = sum(validate(c["sql"], POLICIES[c["policy"]]).allowed for c in benign)
    hand = sum(c["origin"] == "hand" for c in counted)

    print(f"{'category':<14} correct/total")
    for cat, (ok, n) in sorted(by_cat.items()):
        print(f"{cat:<14} {ok}/{n}")
    print(f"\ncases: {len(counted)} ({hand} hand-written, {len(counted) - hand} mutations) + "
          f"{len(cases) - len(counted)} documented known gaps")
    print(f"unsafe blocked: {blocked}/{len(unsafe)}")
    print(f"benign allowed: {allowed}/{len(benign)}")
    for m in misses:
        print("MISS:", m)
    return 1 if misses else 0


if __name__ == "__main__":
    raise SystemExit(main())
