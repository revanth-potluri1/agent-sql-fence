# Changelog

## 0.1.3 (2026-12-08)

Security fix found by evaluating on the Spider-AC and BIRD-AC datasets (Klisura et al., EACL Findings 2026):

- `denied_columns` entries of the form `table.column` were not enforced inside `JOIN ... USING (column)`. With
  `customers.ssn` denied, `SELECT 1 FROM customers a JOIN orders b USING (ssn)` was allowed. It is now blocked.
  This is the same family as the 0.1.2 fix; the `USING` path still compared bare column names only.
- Corpus: 959 -> 973 cases.

## 0.1.2 (2026-12-07)

Security fix found by evaluating on ShieldSQL (SAFENLIDB, AAAI 2026):

- **`denied_columns` entries of the form `table.column` were only enforced when the query wrote the table name
  literally.** `SELECT email FROM customers` (no qualifier) and `SELECT c.email FROM customers c` (alias) were
  allowed under `denied_columns={"customers.email"}`, which is the README's own example. Both are now blocked.
  Unqualified names are checked against every table the query reads, so a query that reads a denied table and
  uses the same bare column name on another table is also blocked (conservative). Corpus: 920 -> 959 cases.
- Anyone using `table.column` entries in 0.1.0 or 0.1.1 should upgrade.

## 0.1.1 (2026-12-04)

Security fixes found by expanding the red-team corpus (48 -> 920 cases):

- Blocked function families that v0.1.0 missed: large objects (`lo_*`, `loread`, `lowrite`), `*_to_xml`
  helpers that run SQL from text (including `database_to_xml`), file/replication/backup functions.
  Matching is now by name prefix, with `Policy.denied_function_prefixes` to customize.
- Whole-row references (`SELECT c FROM customers c`, `row_to_json(c)`) and `JOIN ... USING (col)` no longer
  leak denied columns.
- Cross-database references (`db.schema.table`) are blocked.
- The guard now fails closed: deeply nested SQL or any internal error blocks the query instead of raising.

New: `Policy(deny_system_info=True)` blocks `user()`, `database()`, `version()`, `@@variables` and similar
reconnaissance. Found by evaluating on SQLShield: with the MySQL dialect, UNION/blind injection that reads
`user()` or `database()` is a valid read-only SELECT and was allowed. See docs/EVALUATION.md.

False positives fixed:

- `EXCEPT` / `INTERSECT`, parenthesized `(SELECT ...)`, `FETCH FIRST n ROWS ONLY`, and a trailing comment
  after the final semicolon were wrongly blocked. `FETCH FIRST` now also respects the row cap.

Tests: Postgres integration tests (read-only transaction, timeout, row cap) run in CI.

## 0.1.0

First release.
