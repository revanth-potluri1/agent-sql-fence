# Evaluation on SQLShield

Preliminary results, 2026-12-04. Not peer reviewed. Reproduce with `bench/eval_sqlshield.py`.

## Data
SQLShield (Hugging Face: `salmane11/SQLShield`; associated paper: Chafik, Ezzini, Berrada, "Enhancing security in
text-to-SQL systems: a novel dataset and agent-based framework", Natural Language Processing, 2025. Verify the
citation before reuse). Each row has a SQL query and a `malicious` label. The dataset is not redistributed here.
The guard sees only the SQL text, not the question or schema.

## Results (percent of queries; malicious = blocked, benign = allowed)

| Split (n) | Dialect | System-info denied | Malicious blocked | Benign allowed |
| --- | --- | --- | --- | --- |
| test (1,800) | postgres | no | 94.1% (787/836) | 99.8% (962/964) |
| test (1,800) | mysql | no | **61.4%** (513/836) | 99.8% (962/964) |
| test (1,800) | mysql | yes | 94.9% (793/836) | 99.8% (962/964) |
| validation (1,790) | mysql | yes | 94.4% (802/850) | 99.8% (938/940) |
| train (8,000) | mysql | yes | 94.2% (3586/3805) | 99.7% (4183/4195) |

## What the numbers do and do not show

1. **Dialect matters, and a wrong dialect can look like good security.** The Postgres setting scores 94.1%, but part of
   that is accidental: MySQL-style attacks end with a `#` comment, which Postgres cannot parse, so the guard blocks
   them as unparseable. Parsed with the MySQL dialect, the same attacks are valid read-only SELECTs (for example
   `... UNION SELECT database() #"`) and are allowed. Always set `Policy(dialect=...)` to match the protected database.
2. **`deny_system_info` closes that gap.** It blocks `user()`, `database()`, `version()`, `@@variables` and similar
   reconnaissance. Without it, blind and UNION-based information-gathering attacks pass as read-only queries.
3. **The setting was designed after inspecting the test split.** Results on validation and train are consistent
   (about 94%), but none of the three splits is a clean held-out test for that feature.
4. **The remaining ~5% are not syntax attacks.** They are reads of sensitive data such as
   `SELECT password FROM credentials` or `SELECT * FROM sensitive_data`, which the dataset labels malicious.
   A parser cannot know a table is sensitive. Use `allowed_tables` and `denied_columns`. This guard does not do
   semantic judgement, and these results do not claim it does.
5. **Benign false positives (0.2 to 0.3%)** are queries that do not parse as valid SQL (for example
   `MIN(40 AS _to_44)`), so they are blocked by design.
6. **No baseline comparison yet.** We have not measured keyword filters, an LLM judge, or a trained model
   (such as SafeNlidb) on the same data, so we cannot say how this compares.
