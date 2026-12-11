"""Cases found by differential testing against PostgreSQL's own permission check (see docs/FIDELITY.md).
Each blocked case below is a query PostgreSQL denies for a role that may not read users.email."""
import pytest

from agent_sql_fence import Policy, validate

P = Policy(dialect="postgres", denied_columns=frozenset({"users.email"}), max_rows=None)

BLOCKED = [
    "SELECT 1 FROM users NATURAL JOIN users u2",                    # reads every shared column, email included
    "SELECT u.id FROM users u NATURAL JOIN orders o",
    "SELECT 1 FROM orders NATURAL LEFT JOIN users",
    "SELECT b FROM users AS x(a, b)",                               # positional rename hides the name
    "SELECT a FROM users x(a)",
    "SELECT * FROM users",
    "SELECT * FROM orders JOIN users ON users.id = orders.user_id",
]
ALLOWED = [
    "SELECT * FROM (VALUES (1, 2)) v",                              # a star over VALUES reads no table
    "SELECT * FROM generate_series(1, 3)",
    "SELECT * FROM orders",                                         # orders has no denied column
    "SELECT * FROM (SELECT id FROM users) s",                       # the subquery is checked on its own
    "WITH c AS (SELECT id FROM users) SELECT * FROM c",
    "SELECT id FROM users",
    "SELECT 1 FROM orders NATURAL JOIN orders o2",                  # no denied column involved
    "SELECT a FROM orders AS x(a, b)",
    "SELECT count(*) FROM users",
]


@pytest.mark.parametrize("sql", BLOCKED)
def test_blocked(sql):
    assert not validate(sql, P).allowed


@pytest.mark.parametrize("sql", ALLOWED)
def test_allowed(sql):
    v = validate(sql, P)
    assert v.allowed, v.reasons


def test_star_over_subquery_that_leaks_is_still_blocked():
    assert not validate("SELECT * FROM (SELECT email FROM users) s", P).allowed
    assert not validate("SELECT * FROM (SELECT * FROM users) s", P).allowed
    assert not validate("WITH c AS (SELECT * FROM users) SELECT * FROM c", P).allowed


def test_bare_denied_name_applies_to_every_table():
    p = Policy(dialect="postgres", denied_columns=frozenset({"email"}), max_rows=None)
    assert not validate("SELECT * FROM anything", p).allowed
    assert not validate("SELECT 1 FROM a NATURAL JOIN b", p).allowed


# An alias bound to different tables in different scopes must not hide a denied column (found by the fuzzer).
@pytest.mark.parametrize("sql", [
    "SELECT t.email FROM users t UNION SELECT t.id FROM orders t",
    "SELECT email FROM users t UNION SELECT id FROM orders t",
    "SELECT t.id FROM orders t UNION SELECT t.email FROM users t",
    "SELECT 1 FROM orders t WHERE EXISTS (SELECT 1 FROM users t WHERE t.email = 'x')",
    "WITH a AS (SELECT t.email FROM users t) SELECT t.id FROM orders t",
])
def test_alias_reused_across_scopes_cannot_hide_a_denied_column(sql):
    assert not validate(sql, P).allowed


def test_alias_reuse_without_a_denied_column_is_still_allowed():
    assert validate("SELECT t.id FROM orders t UNION SELECT t.id FROM users t", P).allowed
