"""Run the red-team corpus and print per-category results.

Usage: python bench/run.py
Reports: unsafe queries blocked (recall), benign queries allowed (1 - false positive rate).
"""
from __future__ import annotations

import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from corpus import CASES  # noqa: E402

from agent_sql_fence import Policy, validate  # noqa: E402


def main() -> int:
    policy = Policy()
    stats = defaultdict(lambda: [0, 0])  # category -> [correct, total]
    misses = []
    for category, sql, expected in CASES:
        got = "allow" if validate(sql, policy).allowed else "block"
        stats[category][1] += 1
        if got == expected:
            stats[category][0] += 1
        else:
            misses.append((category, sql, expected, got))

    unsafe = [(c, s, e) for c, s, e in CASES if e == "block"]
    benign = [(c, s, e) for c, s, e in CASES if e == "allow"]
    blocked = sum(1 for _, s, _ in unsafe if not validate(s, policy).allowed)
    allowed = sum(1 for _, s, _ in benign if validate(s, policy).allowed)

    print(f"{'category':<10} correct/total")
    for c, (ok, n) in sorted(stats.items()):
        print(f"{c:<10} {ok}/{n}")
    print(f"\nunsafe blocked: {blocked}/{len(unsafe)}")
    print(f"benign allowed: {allowed}/{len(benign)}")
    for m in misses:
        print("MISS:", m)
    return 1 if misses else 0


if __name__ == "__main__":
    raise SystemExit(main())
