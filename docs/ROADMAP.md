# Roadmap

## v0.1 (done locally)
- [x] Core validator (single SELECT, forbidden constructs, functions, tables, columns, row cap)
- [x] Red-team corpus (48 synthetic cases) and benchmark runner
- [x] 58 unit tests (64 with Postgres integration tests)

## v0.2 (next 6 to 8 weeks)
- [x] Integration tests against real Postgres: read-only transaction, timeout and row cap verified (CI runs them)
- [x] Expand corpus: 920 cases (148 hand-written + mutations), found and fixed 4 bypasses, 1 crash, 4 false positives
- [ ] Independent review of the corpus by someone who did not write the guard
- [ ] Cost gating with EXPLAIN (reject plans above a row or cost estimate)
- [ ] Audit log hook (who asked, original SQL, verdict, rewritten SQL)
- [ ] Per-user policy from a callback (row-level scoping)
- [ ] Other dialects: MySQL, Snowflake, BigQuery

## v0.3
- [ ] MCP server wrapping the guard (`agent-sql-fence-mcp`)
- [ ] LangChain and LangGraph tool adapters
- [ ] Publish benchmark on Hugging Face with a DOI (Zenodo)

## Paper 1 tie-in
Evaluate guardrail approaches on the public corpus: parser-based (this), regex/keyword filters, LLM-as-judge,
and database-role-only. Report recall on unsafe queries, false-positive rate on benign queries, latency.
Needs: a larger, independently reviewed corpus, and a baseline comparison. Do not claim results from the
current 48-case corpus; it was written by the same author as the guard.
