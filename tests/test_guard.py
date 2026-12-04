import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent / "bench"))
from corpus import POLICIES, all_cases  # noqa: E402

from agent_sql_fence import Policy, validate  # noqa: E402


_CASES = all_cases()


@pytest.mark.parametrize("case", _CASES, ids=[f"{c['origin']}-{c['category']}-{i}" for i, c in enumerate(_CASES)])
def test_corpus(case):
    verdict = validate(case["sql"], POLICIES[case["policy"]])
    assert verdict.allowed == (case["expected"] == "allow"), (case["sql"][:100], verdict.reasons)


def test_row_limit_added():
    v = validate("SELECT id FROM orders", Policy(max_rows=50))
    assert v.allowed and "LIMIT 50" in v.sql


def test_row_limit_clamped():
    v = validate("SELECT id FROM orders LIMIT 100000", Policy(max_rows=50))
    assert v.allowed and "LIMIT 50" in v.sql


def test_small_limit_kept():
    v = validate("SELECT id FROM orders LIMIT 5", Policy(max_rows=50))
    assert v.allowed and "LIMIT 5" in v.sql and "LIMIT 50" not in v.sql


def test_union_is_capped():
    v = validate("SELECT id FROM a UNION SELECT id FROM b", Policy(max_rows=10))
    assert v.allowed and "LIMIT 10" in v.sql


def test_table_allowlist():
    p = Policy(allowed_tables=frozenset({"public.orders"}))
    assert validate("SELECT * FROM orders", p).allowed
    assert not validate("SELECT * FROM customers", p).allowed
    assert not validate("SELECT * FROM other.orders", p).allowed


def test_cte_names_do_not_trip_table_allowlist():
    p = Policy(allowed_tables=frozenset({"public.orders"}))
    assert validate("WITH x AS (SELECT id FROM orders) SELECT id FROM x", p).allowed


def test_denied_columns_and_star():
    p = Policy(denied_columns=frozenset({"ssn", "customers.email"}))
    assert validate("SELECT name FROM customers", p).allowed
    assert not validate("SELECT ssn FROM customers", p).allowed
    assert not validate("SELECT customers.email FROM customers", p).allowed
    assert not validate("SELECT * FROM customers", p).allowed
    assert validate("SELECT count(*) FROM customers", p).allowed


def test_system_schema_opt_in():
    assert validate("SELECT * FROM information_schema.tables", Policy(allow_system_schemas=True)).allowed


def test_verdict_is_truthy():
    assert validate("SELECT 1")
    assert not validate("DROP TABLE x")


def test_too_long():
    assert not validate("SELECT " + "1," * 20000 + "1").allowed


def test_system_info_allowed_by_default_blocked_when_enabled():
    strict = Policy(dialect="mysql", deny_system_info=True)
    for q in ["SELECT user()", "SELECT database()", "SELECT version()", "SELECT @@version", "SELECT @x",
              "SELECT 1 UNION SELECT user() #", "SELECT 1 WHERE length(user()) > 3"]:
        assert validate(q, Policy(dialect="mysql")).allowed, q
        assert not validate(q, strict).allowed, q
    pg = Policy(deny_system_info=True)
    for q in ["SELECT current_user", "SELECT current_database()", "SELECT version()", "SELECT current_setting('x')"]:
        assert not validate(q, pg).allowed, q
    assert validate("SELECT id FROM orders", pg).allowed


def test_dialect_changes_what_the_guard_sees():
    """MySQL treats # as a comment; Postgres does not. Use the dialect of the protected database."""
    q = "SELECT id FROM t WHERE a = '' UNION SELECT user() #'"
    assert validate(q, Policy(dialect="mysql")).allowed            # parses as a read-only SELECT
    assert not validate(q, Policy(dialect="mysql", deny_system_info=True)).allowed
    assert not validate(q, Policy(dialect="postgres")).allowed     # unparseable in Postgres, so blocked
