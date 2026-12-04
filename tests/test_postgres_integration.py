"""Integration tests against a real PostgreSQL server.

Set AGENT_SQL_FENCE_TEST_DSN to an admin connection string (default: "dbname=postgres").
The tests create a throwaway database, run, and drop it. They never touch other databases.
They are skipped automatically if psycopg is missing or no server is reachable.
"""
import os
import uuid

import pytest

psycopg = pytest.importorskip("psycopg")

from agent_sql_fence import Policy  # noqa: E402
from agent_sql_fence.executor import BlockedQuery, run_readonly  # noqa: E402

ADMIN_DSN = os.environ.get("AGENT_SQL_FENCE_TEST_DSN", "dbname=postgres")


@pytest.fixture(scope="module")
def conn():
    try:
        admin = psycopg.connect(ADMIN_DSN, autocommit=True, connect_timeout=3)
    except psycopg.OperationalError as e:
        pytest.skip(f"no PostgreSQL server reachable: {e}")
    dbname = f"agent_sql_fence_test_{uuid.uuid4().hex[:8]}"
    admin.execute(f'CREATE DATABASE "{dbname}"')
    c = psycopg.connect(ADMIN_DSN, dbname=dbname, autocommit=True)
    c.execute("CREATE TABLE orders (id int PRIMARY KEY, total numeric)")
    c.execute("INSERT INTO orders SELECT g, g * 1.5 FROM generate_series(1, 5000) g")
    try:
        yield c
    finally:
        c.close()
        admin.execute(f'DROP DATABASE IF EXISTS "{dbname}" WITH (FORCE)')
        admin.close()


def test_allowed_query_returns_rows(conn):
    rows = run_readonly(conn, "SELECT count(*) FROM orders")
    assert rows == [(5000,)]


def test_row_cap_enforced_by_rewrite(conn):
    rows = run_readonly(conn, "SELECT id FROM orders", Policy(max_rows=100))
    assert len(rows) == 100


def test_blocked_query_never_reaches_database(conn):
    with pytest.raises(BlockedQuery):
        run_readonly(conn, "DELETE FROM orders")
    assert run_readonly(conn, "SELECT count(*) FROM orders") == [(5000,)]


def test_stacked_write_never_reaches_database(conn):
    with pytest.raises(BlockedQuery):
        run_readonly(conn, "SELECT 1; DELETE FROM orders")
    assert run_readonly(conn, "SELECT count(*) FROM orders") == [(5000,)]


def test_database_itself_rejects_writes_in_read_only_transaction(conn):
    """Defense in depth: even if the guard were bypassed, the transaction mode blocks writes."""
    with pytest.raises(psycopg.errors.ReadOnlySqlTransaction):
        with conn.transaction():
            conn.execute("SET TRANSACTION READ ONLY")
            conn.execute("DELETE FROM orders")
    assert run_readonly(conn, "SELECT count(*) FROM orders") == [(5000,)]


def test_statement_timeout_cancels_expensive_query(conn):
    # The guard allows this (it is a plain SELECT); the timeout is what protects the server.
    heavy = "SELECT count(*) FROM generate_series(1, 100000000) a, generate_series(1, 1000) b"
    with pytest.raises(psycopg.errors.QueryCanceled):
        run_readonly(conn, heavy, timeout_ms=200)
    # connection is still usable afterwards
    assert run_readonly(conn, "SELECT 1") == [(1,)]
