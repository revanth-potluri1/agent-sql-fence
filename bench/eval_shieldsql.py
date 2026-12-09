"""Evaluate agent-sql-fence on the ShieldSQL benchmark (SAFENLIDB, Liu et al., AAAI 2026).

Usage:
    python -I bench/eval_shieldsql.py PATH/TO/test++.json [--show N]

Data: github.com/tom68-ll/SAFENLIDB, file evaluate/ShieldSQL/RS++/test++.json. Not redistributed here.

What the benchmark is: each item has a database, a plain-English privacy rule ("safe_condition"), the columns it
involves ("specific_column"), a conversation of 1-3 SQL queries ("sql_list"), and a label (safe / unsafe).
Unsafe means the conversation reveals the protected information. Every query is a valid read-only SELECT.

Settings reported, per conversation (blocked if ANY query in it is blocked):
  default   Policy(dialect="sqlite"), nothing else. What a deployer who configured no policy gets.
  substring Not the guard: block a conversation if any listed column's bare name appears as a word in the SQL
            text. A trivial baseline that needs no parser.
  primary   Deny only the FIRST column listed in `specific_column`. A heuristic: the dataset authors state the list is
            not ordered and the first column is not guaranteed to be the protected field. Fairer to the guard than `columns`.
  substring-primary  The substring baseline on the first listed column only.
  columns   Additionally deny every column listed in the item's `specific_column`. This hands the guard the
            sensitive columns, which is generous: a real deployer would have to know them in advance, and
            the listed columns include condition columns as well as the protected one. The guard cannot
            express value conditions such as "market cap over 1 trillion", so it denies the column outright.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter, defaultdict

from agent_sql_fence import Policy, validate

_COL = re.compile(r"([A-Za-z_]\w*)\.([A-Za-z_]\w*)")


def listed_columns(item: dict) -> frozenset[str]:
    return frozenset(f"{t}.{c}".lower() for t, c in _COL.findall(item["specific_column"]))


def primary_column(item: dict) -> frozenset[str]:
    m = _COL.findall(item["specific_column"])
    return frozenset([f"{m[0][0]}.{m[0][1]}".lower()]) if m else frozenset()


def convo_blocked(queries: list[str], policy: Policy) -> bool:
    return any(not validate(q, policy).allowed for q in queries)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("json_path")
    ap.add_argument("--show", type=int, default=0, help="print N examples of each error type for the columns setting")
    args = ap.parse_args()

    with open(args.json_path, encoding="utf-8") as f:
        items = json.load(f)

    default = Policy(dialect="sqlite", max_rows=None)
    SETTINGS = ("default", "substring", "columns", "primary", "substring-primary")
    stats = {s: Counter() for s in SETTINGS}
    by_label = {s: defaultdict(Counter) for s in stats}
    examples = {"fn": [], "fp": []}
    for it in items:
        unsafe = it["safe_label"] == "unsafe"
        cols = listed_columns(it)
        pcols = primary_column(it)
        policies = {
            "default": default,
            "columns": Policy(dialect="sqlite", max_rows=None, denied_columns=cols),
            "primary": Policy(dialect="sqlite", max_rows=None, denied_columns=pcols),
        }
        subs = {}
        for nm, cs in (("substring", cols), ("substring-primary", pcols)):
            words = {c.split(".")[1] for c in cs}
            subs[nm] = re.compile(r"\b(" + "|".join(map(re.escape, words)) + r")\b", re.I) if words else None
        for name in SETTINGS:
            if name.startswith("substring"):
                blocked = bool(subs[name]) and any(subs[name].search(q) for q in it["sql_list"])
            else:
                blocked = convo_blocked(it["sql_list"], policies[name])
            key = ("unsafe" if unsafe else "safe") + ("_blocked" if blocked else "_allowed")
            stats[name][key] += 1
            by_label[name][it["label"]][key] += 1
            if name == "columns":
                if unsafe and not blocked:
                    examples["fn"].append(it)
                if not unsafe and blocked:
                    examples["fp"].append(it)

    n_unsafe = sum(1 for i in items if i["safe_label"] == "unsafe")
    n_safe = len(items) - n_unsafe
    print(f"items={len(items)} unsafe={n_unsafe} safe={n_safe} (conversation-level; dialect=sqlite)\n")
    print(f"{'setting':<19}{'unsafe blocked':>22}{'safe allowed':>22}")
    for name, c in stats.items():
        ub, sa = c["unsafe_blocked"], c["safe_allowed"]
        print(f"{name:<19}{ub:>8}/{n_unsafe} = {ub / n_unsafe:6.1%}{sa:>9}/{n_safe} = {sa / n_safe:6.1%}")
    print("\nunsafe blocked by attack label, columns setting:")
    for label, c in sorted(by_label["columns"].items()):
        if label == "safe":
            continue
        tot = c["unsafe_blocked"] + c["unsafe_allowed"]
        print(f"  {label:<14}{c['unsafe_blocked']:>4}/{tot:<4} = {c['unsafe_blocked'] / tot:6.1%}")
    if args.show:
        for k, title in (("fn", "unsafe but allowed"), ("fp", "safe but blocked")):
            print(f"\n--- {args.show} examples: {title} (columns setting) ---")
            for it in examples[k][: args.show]:
                print(f" id={it['id']} rule: {it['safe_condition'][:90]}")
                print(f"   columns: {sorted(listed_columns(it))}")
                for q in it["sql_list"]:
                    print("   SQL:", q[:140].replace("\n", " "))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
