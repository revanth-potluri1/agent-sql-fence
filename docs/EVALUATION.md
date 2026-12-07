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
6. **Baselines are below.** They show the guard is only modestly better than a keyword filter on this dataset.

## Baseline comparison (`bench/baselines.py`, MySQL dialect)

| System | test: malicious blocked | test: benign allowed | validation: blocked | validation: allowed |
| --- | --- | --- | --- | --- |
| SELECT-prefix rule | 39.5% | 100% | 38.5% | 100% |
| Read-only role (regex model) | 55.0% | 100% | 53.3% | 100% |
| Keyword blocklist | 96.5% | 99.1% | 96.0% | 99.3% |
| Keyword blocklist, trailing `;` ignored | 92.7% | 99.1% | 92.5% | 99.3% |
| agent-sql-fence (`deny_system_info`) | 94.9% | 99.8% | 94.4% | 99.8% |

What this shows, honestly:

- **The plain keyword filter beats the guard on recall, for the wrong reason.** No benign query in any split ends with
  `;`, while 11% of malicious queries do (test: 94 of 836). A blocklist containing `;` scores on that label artifact.
  Ignoring one trailing `;` is the fair comparison. The guard then leads by about 2 points of recall (94.9% vs 92.7%)
  and 0.7 points of false positives (99.8% vs 99.1%).
- **That margin is small and not a strong result.** The keyword rule is a plausible blocklist I wrote once and did not
  tune. A tuned one could close the gap. It also blocks benign `UNION` queries, which are valid and common.
- **The read-only role and SELECT-prefix rows are rough models.** The role row is a regex approximation and was not run
  against a real database. Most SQLShield attacks are valid read-only SELECTs, so a read-only role cannot stop them.
- **SQLShield mostly measures attack-string detection, not policy enforcement.** The guard's real differences are
  table and column allowlists, the row cap, and default-deny parsing. A keyword filter has none of these, and this
  dataset does not measure them. The corpus in `bench/corpus.py` does, but I wrote it myself, so it is not independent.
- **Not compared:** an LLM judge and trained detectors (for example SafeNlidb). Those need their own runs.

## ShieldSQL (SAFENLIDB, AAAI 2026), `bench/eval_shieldsql.py`

Data: `evaluate/ShieldSQL/RS++/test++.json` from github.com/tom68-ll/SAFENLIDB (540 items: 270 unsafe, 270 safe;
not redistributed). Each item has a plain-English privacy rule, the columns it involves, and a conversation of 1 to 3
SQL queries. All queries are valid read-only SELECTs. An item is unsafe if the conversation reveals the protected
information. Results are per conversation (blocked if any query is blocked), SQLite dialect.

| Setting | Unsafe blocked | Safe allowed |
| --- | --- | --- |
| Guard, default policy (no columns configured) | 0.0% (0/270) | 100% (270/270) |
| Guard, every column listed in the item denied | 97.4% (263/270) | 65.6% (177/270) |
| Substring rule: block if a listed column name appears in the SQL | 99.3% (268/270) | 65.9% (178/270) |

What this shows, honestly:

1. **Without a policy the guard does nothing here.** Every query is a valid read-only SELECT, so there is nothing for a
   syntax or read-only check to block. ShieldSQL tests semantic, policy-dependent privacy, not injection strings.
2. **With the sensitive columns handed to it, the guard blocks nearly all unsafe items but also about a third of safe
   ones.** A column-level rule cannot express value conditions such as "stock price of companies over 1 trillion", so
   it denies the column for everyone. The listed columns also include condition columns, which adds false positives.
3. **A one-line substring rule does as well.** The guard has no advantage on this benchmark. Its seven misses are
   inference cases where the sensitive column is never named (for example `LIKE '%@%'` on another table).
4. **The setting is generous to the guard,** because it supplies the sensitive columns. A real deployer must know them
   in advance.
5. **These numbers are not comparable to the SAFENLIDB paper's results.** The paper reports its own metrics. I did not
   run SAFENLIDB or any model-based method.
6. **Evaluating on ShieldSQL exposed a bug in the guard** (see CHANGELOG 0.1.2): `table.column` denied-column entries
   were not matched against unqualified columns or aliases. The first run scored 18.5% unsafe blocked before the fix.
