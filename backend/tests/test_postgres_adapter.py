import os
import subprocess

import pytest

psycopg = pytest.importorskip("psycopg")


def _postgres_available() -> bool:
    try:
        subprocess.check_call(["pg_isready"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True
    except Exception:
        return False


@pytest.mark.skipif(not _postgres_available(), reason="PostgreSQL is not running")
def test_postgres_session_is_read_only_and_timed_out():
    from privacy_gateway.adapters.postgres import PostgresAdapter

    dsn = os.environ.get(
        "TEST_POSTGRES_DSN",
        "postgresql://postgres:postgres@127.0.0.1:5432/postgres",
    )
    try:
        adapter = PostgresAdapter(dsn, statement_timeout_ms=15000)
        with adapter._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SHOW default_transaction_read_only")
                row = cur.fetchone()
                value = list(row.values())[0] if isinstance(row, dict) else row[0]
                assert str(value).lower() in {"on", "true"}
                cur.execute("SHOW statement_timeout")
                timeout = cur.fetchone()
                timeout_val = list(timeout.values())[0] if isinstance(timeout, dict) else timeout[0]
                assert "15" in str(timeout_val)
                with pytest.raises(Exception):
                    cur.execute("CREATE TABLE should_fail(id int)")
    except psycopg.OperationalError:
        pytest.skip("Could not connect to local PostgreSQL")
