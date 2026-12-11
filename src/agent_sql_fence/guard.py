"""Static validation of LLM-generated SQL before it reaches a database.

The guard is defense in depth, not a substitute for a read-only database role.
Always combine it with a least-privilege role, a read-only transaction and a
statement timeout (see ``agent_sql_fence.executor``).
"""
from __future__ import annotations

from dataclasses import dataclass, field

import sqlglot
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError

import logging

# sqlglot warns when it falls back to a generic Command; those statements are blocked anyway.
logging.getLogger("sqlglot").setLevel(logging.ERROR)

DEFAULT_DENIED_FUNCTIONS = frozenset(
    {
        # side effects / state
        "set_config", "nextval", "setval", "pg_advisory_lock", "pg_advisory_xact_lock",
        "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf",
        # filesystem / network / large objects
        "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file",
        "loread", "lowrite", "lo_import", "lo_export", "lo_get", "lo_put", "dblink", "dblink_exec",
        "dblink_connect", "copy_from", "copy_to",
        # denial of service by sleeping
        "pg_sleep", "pg_sleep_for", "pg_sleep_until",
        # query_to_xml and friends run arbitrary SQL given as a string
        "query_to_xml", "query_to_json", "query_to_xml_and_xmlschema",
        "table_to_xml", "cursor_to_xml",
    }
)

# Any function whose name starts with one of these is denied (covers whole families:
# large objects, file access, replication, and functions that run SQL given as text).
DEFAULT_DENIED_FUNCTION_PREFIXES = (
    "lo_", "dblink", "pg_read_", "pg_ls_", "pg_advisory", "pg_terminate", "pg_cancel",
    "pg_reload", "pg_rotate", "pg_switch", "pg_create_", "pg_drop_", "pg_replication",
    "pg_logical", "pg_promote", "pg_wal_replay", "pg_backup", "pg_sleep", "pg_import",
    "pg_file", "query_to_", "table_to_", "schema_to_", "database_to_", "cursor_to_",
    "xmltable", "set_config",
)

# Functions and variables used to fingerprint a database (standard reconnaissance in SQL injection).
# Opt in with Policy(deny_system_info=True). sqlglot normalizes several of these to dedicated node types.
SYSTEM_INFO_FUNCTIONS = frozenset(
    {
        "user", "current_user", "session_user", "system_user", "database", "schema", "version",
        "current_database", "current_schema", "current_catalog", "connection_id", "pg_backend_pid",
        "inet_server_addr", "inet_client_addr", "inet_server_port", "inet_client_port",
        "pg_postmaster_start_time", "current_setting", "row_count", "found_rows", "last_insert_id",
    }
)
_SYSTEM_INFO_NODE_NAMES = (
    "CurrentUser", "CurrentSchema", "CurrentVersion", "CurrentDatabase", "CurrentCatalog",
    "SessionParameter", "Parameter",
)
_SYSTEM_INFO_NODES = tuple(getattr(exp, n) for n in _SYSTEM_INFO_NODE_NAMES if hasattr(exp, n))

# Node types that must never appear anywhere in the tree (including inside CTEs).
_FORBIDDEN_NODE_NAMES = (
    "Insert", "Update", "Delete", "Merge", "Create", "Drop", "Alter", "AlterTable",
    "Command", "Copy", "TruncateTable", "Into", "Lock", "Set", "Pragma", "Use",
    "Grant", "Revoke", "Transaction", "Commit", "Rollback", "Analyze", "Kill",
    "Execute", "Declare",
)
_FORBIDDEN_NODES = tuple(getattr(exp, n) for n in _FORBIDDEN_NODE_NAMES if hasattr(exp, n))

# SELECT, plus UNION / INTERSECT / EXCEPT (separate classes in sqlglot).
_SELECT_LIKE = (exp.Select,) + tuple(
    getattr(exp, n) for n in ("Union", "Except", "Intersect", "SetOperation") if hasattr(exp, n)
)

_SYSTEM_SCHEMAS = frozenset({"pg_catalog", "information_schema", "pg_toast"})


@dataclass(frozen=True)
class Policy:
    dialect: str = "postgres"
    default_schema: str = "public"
    allowed_schemas: frozenset[str] | None = None
    allowed_tables: frozenset[str] | None = None  # "schema.table", lower case
    denied_columns: frozenset[str] = frozenset()  # "table.column" or bare "column"
    denied_functions: frozenset[str] = DEFAULT_DENIED_FUNCTIONS
    denied_function_prefixes: tuple[str, ...] = DEFAULT_DENIED_FUNCTION_PREFIXES
    allow_system_schemas: bool = False
    deny_system_info: bool = False  # block user(), database(), version(), @@vars and similar
    max_rows: int | None = 1000
    max_statement_chars: int = 20_000


@dataclass
class Verdict:
    allowed: bool
    reasons: list[str] = field(default_factory=list)
    sql: str | None = None  # rewritten SQL (row limit applied); None when blocked

    def __bool__(self) -> bool:
        return self.allowed


def _block(reason: str) -> Verdict:
    return Verdict(False, [reason], None)


def validate(sql: str, policy: Policy | None = None) -> Verdict:
    """Validate ``sql``. Never raises: any internal failure blocks the query (fail closed)."""
    policy = policy or Policy()
    try:
        return _validate(sql, policy)
    except RecursionError:
        return _block("statement too deeply nested")
    except Exception as e:  # noqa: BLE001 - a guard must fail closed
        return _block(f"internal error, failing closed: {type(e).__name__}")


def _validate(sql: str, policy: Policy) -> Verdict:
    if not sql or not sql.strip():
        return _block("empty statement")
    if len(sql) > policy.max_statement_chars:
        return _block("statement too long")

    try:
        parsed = sqlglot.parse(sql, read=policy.dialect)
    except (ParseError, TokenError) as e:
        return _block(f"unparseable SQL: {str(e)[:120]}")

    # A trailing comment after the final semicolon parses as an empty Semicolon statement.
    statements = [s for s in parsed if s is not None and not isinstance(s, exp.Semicolon)]
    if len(statements) != 1:
        return _block(f"exactly one statement required, got {len(statements)}")
    stmt = statements[0]
    while isinstance(stmt, (exp.Subquery, exp.Paren)) and isinstance(stmt.this, exp.Expression):
        stmt = stmt.this  # "(SELECT 1)" is still a plain SELECT

    if not isinstance(stmt, _SELECT_LIKE):
        return _block(f"only SELECT queries are allowed, got {type(stmt).__name__}")

    reasons: list[str] = []

    bad = stmt.find(*_FORBIDDEN_NODES)
    if bad is not None:
        reasons.append(f"forbidden construct: {type(bad).__name__}")

    reasons += _check_functions(stmt, policy)
    if policy.deny_system_info:
        reasons += _check_system_info(stmt)
    reasons += _check_tables(stmt, policy)
    reasons += _check_columns(stmt, policy)

    if reasons:
        return Verdict(False, reasons, None)

    final = _apply_row_limit(stmt, policy)
    return Verdict(True, [], final.sql(dialect=policy.dialect))


def _check_functions(stmt: exp.Expression, policy: Policy) -> list[str]:
    out = []
    for node in stmt.find_all(exp.Func):
        name = node.name if isinstance(node, exp.Anonymous) else node.sql_name()
        lname = (name or "").lower()
        if lname in policy.denied_functions or lname.startswith(policy.denied_function_prefixes):
            out.append(f"denied function: {lname}")
    return out


def _check_system_info(stmt: exp.Expression) -> list[str]:
    out = []
    for node in stmt.find_all(*_SYSTEM_INFO_NODES):
        out.append(f"system information not allowed: {type(node).__name__}")
    for node in stmt.find_all(exp.Func):
        name = node.name if isinstance(node, exp.Anonymous) else node.sql_name()
        if (name or "").lower() in SYSTEM_INFO_FUNCTIONS:
            out.append(f"system information function not allowed: {name.lower()}")
    return out


def _check_tables(stmt: exp.Expression, policy: Policy) -> list[str]:
    out = []
    cte_names = {c.alias_or_name.lower() for c in stmt.find_all(exp.CTE)}
    for t in stmt.find_all(exp.Table):
        name = (t.name or "").lower()
        schema = (t.db or "").lower()
        if t.catalog:
            out.append(f"cross-database reference not allowed: {t.catalog}")
            continue
        if not schema and name in cte_names:
            continue
        # Unqualified pg_* names resolve to pg_catalog through the default search path.
        resolved = schema or ("pg_catalog" if name.startswith("pg_") else policy.default_schema)
        if resolved in _SYSTEM_SCHEMAS and not policy.allow_system_schemas:
            out.append(f"system schema not allowed: {resolved}")
            continue
        if policy.allowed_schemas is not None and resolved not in policy.allowed_schemas:
            out.append(f"schema not allowed: {resolved}")
        if policy.allowed_tables is not None and f"{resolved}.{name}" not in policy.allowed_tables:
            out.append(f"table not allowed: {resolved}.{name}")
    return out


def _check_columns(stmt: exp.Expression, policy: Policy) -> list[str]:
    if not policy.denied_columns:
        return []
    out = []
    cte_names = {c.alias_or_name.lower() for c in stmt.find_all(exp.CTE)}
    for star in stmt.find_all(exp.Star):
        # SELECT * or t.* expands to every column of the tables that SELECT reads directly. Subqueries and CTEs are
        # checked on their own, so a star over VALUES, a function or a subquery of permitted columns is harmless.
        if isinstance(star.parent, exp.Count):
            continue
        select = star.find_ancestor(exp.Select)
        if select is None or any(_has_denied(t, policy) for t in _direct_tables(select, cte_names)):
            out.append("star expansion not allowed when denied columns are configured")
            break
    # NATURAL JOIN reads every column the two sides share, including denied ones, without naming them.
    for join in stmt.find_all(exp.Join):
        if str(join.args.get("method") or "").upper() == "NATURAL":
            select = join.find_ancestor(exp.Select)
            if select is None or any(_has_denied(t, policy) for t in _direct_tables(select, cte_names)):
                out.append("NATURAL JOIN not allowed when it reads a table with denied columns")
                break
    # `FROM users AS u(a, b)` renames columns by position, which hides a denied name from the checks below.
    for t in stmt.find_all(exp.Table):
        alias = t.args.get("alias")
        if alias is not None and alias.args.get("columns") and not (not t.db and t.name.lower() in cte_names) and _has_denied(t, policy):
            out.append("column alias list not allowed on a table with denied columns")
            break
    table_aliases = {t.alias_or_name.lower() for t in stmt.find_all(exp.Table)}
    # alias -> (real table, schema). A denied entry such as "users.email" must also match `u.email` (alias)
    # and a bare `email` (no qualifier) when `users` is read by the query.
    # The same alias may be bound to different tables in different scopes (`FROM a t UNION SELECT ... FROM b t`), so keep
    # every binding and check all of them; keeping only the last one would let a denied column through.
    alias_map: dict[str, list[tuple[str, str]]] = {}
    for t in stmt.find_all(exp.Table):
        alias_map.setdefault(t.alias_or_name.lower(), []).append((t.name.lower(), t.db.lower() if t.db else ""))
    for join in stmt.find_all(exp.Join):
        for ident in join.args.get("using") or []:
            uname = ident.name.lower()
            # USING (col) reads col from both sides of the join, so check it against every table in the query.
            bound = [b for bs in alias_map.values() for b in bs]
            uforms = {f"{real}.{uname}" for real, _ in bound}
            uforms |= {f"{db}.{real}.{uname}" for real, db in bound if db}
            if uname in policy.denied_columns or uforms & policy.denied_columns:
                out.append(f"denied column in USING: {uname}")
    for col in stmt.find_all(exp.Column):
        name = col.name.lower()
        if not col.table and name in table_aliases:
            out.append(f"whole-row reference to {name} could expose denied columns")
            continue
        if col.table:
            q = col.table.lower()
            forms = {f"{q}.{name}"}
            for real, db in alias_map.get(q, [(q, "")]):
                forms.add(f"{real}.{name}")
                if db:
                    forms.add(f"{db}.{real}.{name}")
        else:
            # Unqualified: it may belong to any table in the query, so check them all (conservative).
            forms = set()
            for bindings in alias_map.values():
                for real, db in bindings:
                    forms.add(f"{real}.{name}")
                    if db:
                        forms.add(f"{db}.{real}.{name}")
        hit = forms & policy.denied_columns
        if name in policy.denied_columns or hit:
            out.append(f"denied column: {sorted(hit)[0] if hit else name}")
    return out


def _direct_tables(select: exp.Select, cte_names: set[str]) -> list[exp.Table]:
    """Real tables the SELECT reads directly (FROM and JOIN sources; not subqueries, not CTE references)."""
    sources = []
    from_ = select.args.get("from_") or select.args.get("from")
    if from_ is not None:
        sources.append(from_.this)
        sources.extend(from_.args.get("expressions") or [])
    sources.extend(j.this for j in select.args.get("joins") or ())
    return [s for s in sources if isinstance(s, exp.Table) and (s.db or s.name.lower() not in cte_names)]


def _has_denied(table: exp.Table, policy: Policy) -> bool:
    """True if some denied-column entry can apply to this table (a bare column name applies to every table)."""
    name, db = (table.name or "").lower(), (table.db or "").lower()
    for entry in policy.denied_columns:
        parts = entry.split(".")
        if len(parts) == 1:
            return True
        if parts[-2] == name and (len(parts) < 3 or not db or parts[-3] == db):
            return True
    return False


def _apply_row_limit(stmt: exp.Expression, policy: Policy) -> exp.Expression:
    cap = policy.max_rows
    if not cap:
        return stmt
    if isinstance(stmt, exp.Select):
        limit = stmt.args.get("limit")
        if limit is not None:
            node = limit.args.get("count") if isinstance(limit, exp.Fetch) else limit.expression
            try:
                requested = int(node.name)
            except (ValueError, AttributeError, TypeError):
                requested = None
            if requested is not None and requested <= cap:
                return stmt
        rewritten = stmt.copy()
        rewritten.set("limit", None)  # drop LIMIT/FETCH, then apply the cap
        return rewritten.limit(cap, copy=False)
    # UNION / INTERSECT / EXCEPT: cap the combined result
    return exp.select("*").from_(stmt.subquery("_guarded")).limit(cap)
