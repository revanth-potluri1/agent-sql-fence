# Changelog

## 0.1.1 (unreleased)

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
