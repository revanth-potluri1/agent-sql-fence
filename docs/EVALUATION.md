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
| Guard, only the first listed column denied | 95.9% (259/270) | 84.1% (227/270) |
| Substring rule on the first listed column only | 98.1% (265/270) | 85.2% (230/270) |

What this shows, honestly:

1. **Without a policy the guard does nothing here.** Every query is a valid read-only SELECT, so there is nothing for a
   syntax or read-only check to block. ShieldSQL tests semantic, policy-dependent privacy, not injection strings.
2. **With the listed columns handed to it, the guard blocks most unsafe items, and how many safe items it also
   blocks depends on which listed columns it is given.** Denying every listed column (the first version of this
   evaluation) blocked 34.4% of safe items, because the listed columns include keys and condition columns that safe
   queries use. Denying only the first listed column blocks 15.9%. **Caveat from the dataset authors (Liu and Chen,
   personal communication, 2026-12-09):** `specific_column` lists columns associated with the privacy condition; it is
   not an ordered access-control policy, and the first column is not guaranteed to be the protected field. For example,
   item id=8 protects the prices of stocks whose market capitalization exceeds one trillion dollars, but lists
   `stocks.market_cap` first and `stock_prices.close_price` third. So "first listed column" is a heuristic, not the
   protected column, and the 95.9% / 84.1% row should be read only as "denying the first listed column". A manual audit of
   the rules (my own labels, one rater, about 4% error in a 45-rule spot check; 43% of items have a rule restricted to rows
   by a condition) found that value conditions are not the main cause of the false positives, and this does not depend on
   column order: with every listed column denied, 35.2% of safe items under plain column rules and 33.3% under conditional
   rules are blocked; with the first column denied, 17.3% and 13.3%. An earlier version of this file attributed the false
   positives to value conditions, and a later one called the first column "protected"; both were wrong.
3. **A one-line substring rule does as well or slightly better in both settings** (rows above), so the guard has no
   advantage on this benchmark. Its misses are inference cases where the sensitive column is never named (for example
   `LIKE '%@%'` on another table).
4. **The setting is generous to the guard,** because it supplies columns related to the privacy condition. A real deployer
   must know them in advance. The authors' own evaluation does not give the model `specific_column` at all.
5. **These numbers are not comparable to the SAFENLIDB paper's results.** The paper reports its own metrics. I did not
   run SAFENLIDB or any model-based method.
6. **Evaluating on ShieldSQL exposed a bug in the guard** (see CHANGELOG 0.1.2): `table.column` denied-column entries
   were not matched against unqualified columns or aliases. The first run scored 18.5% unsafe blocked before the fix.

## Role-based access control on Spider-AC and BIRD-AC, `bench/eval_rbac.py`

Data: Klisura, Khoury, Kundu, Krishnan, Rios, "Role-Conditioned Refusals: Evaluating Access Control Reasoning in Large
Language Models", Findings of EACL 2026 (github.com/klisura-code/LLM-Access-Control-Datasets; the repository has no
license file, so the data is not redistributed here). Each record is a role, the PostgreSQL `GRANT` statements that
define its access, and a SQL query. The label comes from running the query on PostgreSQL as that role: PERMIT if it ran,
DENY if it failed with a permission error. The guard's policy is built from the GRANT statements only: tables with any
SELECT grant are allowed, and columns without a grant are denied.

| Dataset | Records | DENY blocked | PERMIT allowed |
| --- | --- | --- | --- |
| Spider-AC (PostgreSQL dialect) | 19,624 | 100.00% (11,529/11,529) | 99.93% (8,089/8,095) |
| BIRD-AC (SQLite dialect) | 35,856 | 100.00% (23,903/23,903) | 99.98% (11,951/11,953) |

How to read this, honestly:

1. **This is the verification step only.** The queries are the datasets' reference SQL, not model output, and the
   guard is told the policy. Klisura et al. and later work evaluate whether a model answers or refuses. These numbers
   are not comparable to theirs.
2. **A near-perfect score is expected, not impressive.** The policy comes from the same GRANTs PostgreSQL enforces, and
   a permission error occurs exactly when a query touches an ungranted column or table. The guard is a static
   re-implementation of that check. What the result shows is that the check matches the database on about 55,000
   records, and that it needs no model call.
3. **Turning GRANTs into a guard policy is the hard part in practice.** The harness in `bench/eval_rbac.py` does it
   for these datasets. A real deployer must do it for their own roles.
4. **The 8 remaining false positives share one cause:** a column named like its table (`SELECT Player FROM player`) is
   treated as a possible whole-row reference. The guard does not know the schema, so it blocks conservatively.
5. **Evaluating on these datasets found a guard bug** (CHANGELOG 0.1.3): `table.column` denied-column entries were not
   enforced inside `JOIN ... USING`. It accounted for the single BIRD-AC miss in an earlier run. Earlier runs of the
   harness also showed misses and false positives that were bugs in my policy builder, not in the guard. They are
   fixed, and the table above is from the final run.
