"""Run guarded SQL inside a read-only transaction with a statement timeout.

Requires ``psycopg`` (v3), installed with ``pip install agent-sql-fence[postgres]``.
NOTE: this module has not yet been covered by integration tests against a live
database; see docs/ROADMAP.md.
"""
from __future__ import annotations

from typing import Any

from .guard import Policy, validate


class BlockedQuery(Exception):
    def __init__(self, reasons: list[str]):
        super().__init__("; ".join(reasons))
        self.reasons = reasons


def run_readonly(conn: Any, sql: str, policy: Policy | None = None, timeout_ms: int = 5000) -> list[tuple]:
    """Validate ``sql`` and execute it read-only. Raises ``BlockedQuery`` if the guard blocks it."""
    verdict = validate(sql, policy)
    if not verdict.allowed:
        raise BlockedQuery(verdict.reasons)
    timeout = int(timeout_ms)  # int() so it is safe to format into SET LOCAL
    with conn.transaction():
        with conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            cur.execute(f"SET LOCAL statement_timeout = {timeout}")
            cur.execute(verdict.sql)
            return cur.fetchall()
