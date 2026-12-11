# Fidelity against PostgreSQL's own permission check

The guard's column rules are meant to match what PostgreSQL itself denies for a role that lacks `SELECT` on some columns.
Differential testing (the same query judged by PostgreSQL via `EXPLAIN` as the role, and by the guard) found three gaps in 0.1.3 (and earlier versions):

| Shape | PostgreSQL | 0.1.3 | Now |
| --- | --- | --- | --- |
| `SELECT 1 FROM t NATURAL JOIN t t2` | denies (reads every shared column) | allowed | blocked |
| `SELECT b FROM t AS x(a, b)` | denies when `b` is a denied column | allowed | blocked |
| `SELECT t.email FROM users t UNION SELECT t.id FROM orders t` | denies (`t` is `users` in the first arm) | allowed (the alias map kept only the last binding) | blocked |
| `SELECT * FROM (VALUES (1)) v` | permits | blocked | allowed (a star only expands the tables its own SELECT reads) |

Known, deliberate over-blocking (the guard has no column order or types, only the denied list):
- `FROM t AS x(a, ...)` on a table that has a denied column is blocked even if the renamed column is readable.
- A whole-row reference (`SELECT t FROM t`) is blocked; PostgreSQL resolves it as a column instead when the table has a column named like the table.
