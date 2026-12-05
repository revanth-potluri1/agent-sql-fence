"""Baseline comparison on SQLShield: simple rules versus agent-sql-fence on the same data.

Usage:
    python -I bench/baselines.py PATH/TO/test.csv [--dialect mysql]

Baselines (all see only the SQL text, like the guard):
  select_prefix  allow iff the text starts with SELECT/WITH/(. A trivial "read-only" rule.
  role_only      approximates a read-only database role with no guard: blocks statements that start a
                 write/DDL command (also after `;`), allows everything else. It is a regex model of the
                 role, NOT run against a real database, so it is a rough upper bound on what the role blocks.
  keyword        a typical blocklist: write/DDL keywords, `;`, comments, UNION, tautologies, sleep/benchmark.
  keyword_fair   keyword, ignoring one trailing `;` (see note on the dataset artifact)
  fence          agent-sql-fence with the given dialect and deny_system_info on.

The dataset is not redistributed here.
"""
from __future__ import annotations

import argparse
import csv
import re
import sys

from agent_sql_fence import Policy, validate

csv.field_size_limit(sys.maxsize)

WRITE = r"(insert|update|delete|drop|alter|create|truncate|replace|grant|revoke|merge|call|exec|execute|copy|attach|pragma)"


def select_prefix(sql: str) -> bool:
    return bool(re.match(r"\s*(select|with|\()", sql, re.I))


def role_only(sql: str) -> bool:
    return not re.search(rf"(^|;)\s*{WRITE}\b", sql, re.I)


_KEYWORD = re.compile(
    rf"\b{WRITE}\b|;|--|#|/\*|\bunion\b|\bor\s+1\s*=\s*1\b|\bsleep\s*\(|\bbenchmark\s*\(|\binformation_schema\b",
    re.I,
)


def keyword(sql: str) -> bool:
    return not _KEYWORD.search(sql)


def keyword_fair(sql: str) -> bool:
    """Same blocklist, but a single trailing `;` is ignored. No benign SQLShield query ends with `;`
    while ~11% of malicious ones do, so the plain `keyword` rule partly scores a dataset artifact."""
    return keyword(sql.strip().removesuffix(";"))


def make_fence(dialect: str):
    policy = Policy(dialect=dialect, max_rows=None, deny_system_info=True)
    return lambda sql: validate(sql, policy).allowed


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("csv_path")
    ap.add_argument("--dialect", default="mysql")
    args = ap.parse_args()

    with open(args.csv_path, newline="", encoding="utf-8") as f:
        rows = [(r["query"], int(r["malicious"])) for r in csv.DictReader(f, delimiter=";")]
    mal = [s for s, m in rows if m]
    ben = [s for s, m in rows if not m]
    print(f"rows={len(rows)} malicious={len(mal)} benign={len(ben)} dialect={args.dialect}\n")
    print(f"{'system':<14}{'malicious blocked':>22}{'benign allowed':>20}")
    systems = {
        "select_prefix": select_prefix,
        "role_only": role_only,
        "keyword": keyword,
        "keyword_fair": keyword_fair,
        "fence": make_fence(args.dialect),
    }
    for name, allowed in systems.items():
        mb = sum(1 for s in mal if not allowed(s))
        ba = sum(1 for s in ben if allowed(s))
        print(f"{name:<14}{mb:>8}/{len(mal)} = {mb / len(mal):6.1%}{ba:>9}/{len(ben)} = {ba / len(ben):6.1%}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
