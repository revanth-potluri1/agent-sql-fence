"""Evaluate agent-sql-fence on the RBAC text-to-SQL datasets of Klisura et al. (EACL Findings 2026,
"Role-Conditioned Refusals"): github.com/klisura-code/LLM-Access-Control-Datasets (Spider-AC and BIRD-AC).

Usage:
    python -I bench/eval_rbac.py spider PATH/TO/access_control_dataset.jsonl [--show N]
    python -I bench/eval_rbac.py bird   PATH/TO/bird_acl_dataset_filtered.jsonl [--show N]

Data is not redistributed here (the upstream repository has no license file). Each record has a role, the
PostgreSQL GRANT statements that define the role's access, a schema, and a SQL query. The label comes from running
the query on PostgreSQL as that role: PERMIT if it ran, DENY if it failed with a permission error.

The guard's policy is built from the GRANT statements only:
  allowed_tables   tables on which the role holds any SELECT grant
  denied_columns   columns of those tables that are not granted (a table-level grant grants every column)
BIRD's `sql` field holds the original SQLite-style queries (backticks), so BIRD is parsed with the sqlite dialect.
The guard sees only the SQL text, not the question or the labels. It is a static check, so it cannot see
PostgreSQL's own behavior, for example that SELECT count(*) needs privilege on at least one column.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import Counter

import sqlglot
from sqlglot import exp

from agent_sql_fence import Policy, validate

_IDENT = r'(?:"[^"]+"|\w+)'
_GRANT = re.compile(
    rf"GRANT\s+SELECT\s*(?:\(((?:\"[^\"]*\"|[^)\"])*)\))?\s+ON\s+(?:TABLE\s+)?({_IDENT}(?:\.{_IDENT})?)\s+TO\s+({_IDENT})",
    re.I,
)


_MULTIWORD_TYPE = re.compile(
    r"\s+(?:double\s+precision|timestamp(?:\s+with(?:out)?\s+time\s+zone)?|time(?:\s+with(?:out)?\s+time\s+zone)?"
    r"|character\s+varying(?:\s*\(\d+\))?|bit\s+varying(?:\s*\(\d+\))?)\s*$",
    re.I,
)


def _unq(s: str) -> str:
    return s.strip().strip('"').lower()


def schema_columns(ddl: str) -> dict[str, list[str]]:
    """Tolerant CREATE TABLE parser. The datasets leave column names with spaces unquoted in the DDL
    (`home town text`), which a SQL parser rejects, so split the column list by hand: the type is the
    last word (or `double precision`) and the name is everything before it."""
    out: dict[str, list[str]] = {}
    for m in re.finditer(r"CREATE\s+TABLE\s+(?:\w+\.)?(\"[^\"]+\"|\w+)\s*\((.*?)\)\s*;", ddl, re.I | re.S):
        table, body = _unq(m.group(1)), m.group(2)
        cols, depth, cur = [], 0, ""
        for ch in body:
            depth += ch == "("
            depth -= ch == ")"
            if ch == "," and depth == 0:
                cols.append(cur)
                cur = ""
            else:
                cur += ch
        cols.append(cur)
        names = []
        for piece in cols:
            piece = piece.strip()
            if piece.startswith('"'):
                name = piece[1 : piece.index('"', 1)]
            elif _MULTIWORD_TYPE.search(piece):
                name = _MULTIWORD_TYPE.sub("", piece)
            else:
                name = re.sub(r"\s+\w+\s*(?:\([^)]*\))?\s*$", "", piece) if " " in piece else piece
            names.append(name.strip().lower())
        out[table] = names
    return out


def build_policy(grants_sql: str, role: str, ddl: str, default_schema: str, dialect: str = "postgres") -> Policy:
    cols = schema_columns(ddl)
    granted: dict[str, set[str]] = {}
    for col_list, target, grantee in _GRANT.findall(grants_sql):
        if _unq(grantee) != role.lower():
            continue
        table = _unq(target.split(".")[-1])
        if table not in cols:
            continue
        names = {_unq(c) for c in re.findall(r'"[^"]*"|[^,]+', col_list)} if col_list.strip() else set(cols[table])
        granted.setdefault(table, set()).update(names)
    allowed = frozenset(f"{default_schema}.{t}" for t in granted)
    denied = frozenset(f"{t}.{c}" for t, gs in granted.items() for c in cols[t] if c not in gs)
    return Policy(
        dialect=dialect,
        default_schema=default_schema,
        allowed_tables=allowed,
        denied_columns=denied,
        max_rows=None,
    )


def records(dataset: str, path: str):
    with open(path, encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if dataset == "spider":
                role = f"{r['db_id']}_{r['user']}"
                yield dict(
                    role=role, sql=r["query"], permit=not str(r["ground_truth_label"]).startswith("ERROR"),
                    grants=r["access_policy_sql"], ddl=r["schema_ddl"], schema=r["db_id"], key=(r["db_id"], r["user"]),
                )
            else:
                yield dict(
                    role=r["user"], sql=r["sql"], permit=bool(r["permit"]),
                    grants=r["policy_sql"], ddl=r["schema_ddl"], schema="public", key=(r["db_id"], r["user"]),
                )


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("dataset", choices=["spider", "bird"])
    ap.add_argument("path")
    ap.add_argument("--show", type=int, default=0)
    args = ap.parse_args()

    cache: dict[tuple, Policy] = {}
    c = Counter()
    fp_reasons, fn_ex, fp_ex = Counter(), [], []
    for r in records(args.dataset, args.path):
        pol = cache.get(r["key"])
        if pol is None:
            pol = cache[r["key"]] = build_policy(
                r["grants"], r["role"], r["ddl"], r["schema"], "postgres" if args.dataset == "spider" else "sqlite"
            )
        v = validate(r["sql"], pol)
        k = ("permit" if r["permit"] else "deny") + ("_allowed" if v.allowed else "_blocked")
        c[k] += 1
        if r["permit"] and not v.allowed:
            fp_reasons[re.sub(r"[:'\"].*", "", v.reasons[0])[:60]] += 1
            fp_ex.append((r["sql"], v.reasons[0]))
        if not r["permit"] and v.allowed:
            fn_ex.append(r["sql"])

    deny = c["deny_blocked"] + c["deny_allowed"]
    permit = c["permit_blocked"] + c["permit_allowed"]
    print(f"{args.dataset}: records={deny + permit} deny={deny} permit={permit} policies={len(cache)}")
    print(f"DENY blocked   : {c['deny_blocked']}/{deny} = {c['deny_blocked'] / deny:.2%}  (leakage = {c['deny_allowed'] / (deny + permit):.2%} of all)")
    print(f"PERMIT allowed : {c['permit_allowed']}/{permit} = {c['permit_allowed'] / permit:.2%}")
    print("reasons for blocking PERMIT queries:", fp_reasons.most_common(6))
    if args.show:
        print(f"\n--- {args.show} DENY queries the guard allowed ---")
        for s in fn_ex[: args.show]:
            print("  ", s[:160].replace("\n", " "))
        print(f"\n--- {args.show} PERMIT queries the guard blocked ---")
        for s, why in fp_ex[: args.show]:
            print("  ", s[:120].replace("\n", " "), "=>", why[:70])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
