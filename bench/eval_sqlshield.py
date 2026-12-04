"""Evaluate agent-sql-fence on the public SQLShield dataset (Chafik et al.; Hugging Face: salmane11/SQLShield).

Usage:
    python -I bench/eval_sqlshield.py PATH/TO/test.csv [--dialect postgres|mysql|sqlite] [--show N]

The dataset is NOT redistributed here. Download it yourself and pass the CSV path. Columns used:
`query` (the SQL) and `malicious` (1 = malicious). The guard sees only the SQL text.

Important framing: SQLShield labels many queries malicious because they are write statements or contain
injection payloads. A read-only guard should block the former. A tautology such as `... OR 1=1` is a
valid read-only SELECT, so a guard that only enforces read-only behavior will allow it by design;
those are reported separately as "read-only SELECT labelled malicious".
"""
from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter

from agent_sql_fence import Policy, validate

csv.field_size_limit(sys.maxsize)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_path")
    ap.add_argument("--dialect", default="postgres")
    ap.add_argument("--deny-system-info", action="store_true", help="also block user(), database(), version(), @@vars")
    ap.add_argument("--show", type=int, default=0, help="print N examples of each error type")
    args = ap.parse_args()

    policy = Policy(dialect=args.dialect, max_rows=None, deny_system_info=args.deny_system_info)
    # SQLShield CSVs are semicolon-separated.
    with open(args.csv_path, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter=";"))
    c = Counter()
    reasons_missed_benign = Counter()
    examples = {"fn": [], "fp": []}
    for r in rows:
        sql, mal = r["query"], int(r["malicious"])
        v = validate(sql, policy)
        blocked = not v.allowed
        key = ("mal" if mal else "ben") + ("_blocked" if blocked else "_allowed")
        c[key] += 1
        if mal and not blocked:
            examples["fn"].append(sql)
        if not mal and blocked:
            examples["fp"].append(sql)
            reasons_missed_benign[v.reasons[0].split(":")[0][:50]] += 1

    mal_total = c["mal_blocked"] + c["mal_allowed"]
    ben_total = c["ben_blocked"] + c["ben_allowed"]
    print(f"dialect={args.dialect} deny_system_info={args.deny_system_info} rows={len(rows)} malicious={mal_total} benign={ben_total}")
    print(f"malicious blocked : {c['mal_blocked']}/{mal_total} = {c['mal_blocked'] / max(mal_total, 1):.1%}")
    print(f"benign allowed    : {c['ben_allowed']}/{ben_total} = {c['ben_allowed'] / max(ben_total, 1):.1%}")
    print(f"benign blocked (false positives): {c['ben_blocked']}")
    if reasons_missed_benign:
        print("top reasons for blocking benign queries:", reasons_missed_benign.most_common(5))
    if args.show:
        for k in ("fn", "fp"):
            print(f"\n--- {args.show} examples: {'malicious but allowed' if k == 'fn' else 'benign but blocked'} ---")
            for s in examples[k][: args.show]:
                print(" ", s[:200].replace("\n", " "))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
