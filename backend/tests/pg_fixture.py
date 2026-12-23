"""Create and seed the local PostgreSQL example warehouse for tests."""

from __future__ import annotations

import os

import psycopg

from privacy_gateway.synthetic.seed import seed_postgres_sql

ADMIN_DSN = os.environ.get(
    "TEST_POSTGRES_ADMIN_DSN",
    "postgresql://postgres:postgres@127.0.0.1:5432/postgres",
)
APP_DSN = os.environ.get(
    "TEST_POSTGRES_DSN",
    "postgresql://gateway:gateway@127.0.0.1:5432/clinic_dw",
)
VAULT_DSN = os.environ.get(
    "TEST_VAULT_DSN",
    "postgresql://gateway:gateway@127.0.0.1:5432/gateway_vault",
)


def postgres_available() -> bool:
    try:
        with psycopg.connect(ADMIN_DSN, connect_timeout=3) as conn:
            conn.execute("SELECT 1")
        return True
    except Exception:
        return False


def ensure_postgres_fixture() -> None:
    with psycopg.connect(ADMIN_DSN, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'gateway'").fetchone()
        if not exists:
            conn.execute("CREATE ROLE gateway LOGIN PASSWORD 'gateway'")
        for db in ("clinic_dw", "gateway_vault"):
            found = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (db,)).fetchone()
            if not found:
                conn.execute(f"CREATE DATABASE {db} OWNER gateway")
        conn.execute("GRANT ALL PRIVILEGES ON DATABASE clinic_dw TO gateway")
        conn.execute("GRANT ALL PRIVILEGES ON DATABASE gateway_vault TO gateway")

    with psycopg.connect(
        "postgresql://postgres:postgres@127.0.0.1:5432/clinic_dw",
        autocommit=True,
    ) as conn:
        conn.execute(seed_postgres_sql())
        conn.execute('GRANT USAGE ON SCHEMA "PREP" TO gateway')
        conn.execute('GRANT USAGE ON SCHEMA "HR" TO gateway')
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "PREP" TO gateway')
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "HR" TO gateway')
        conn.execute("ALTER ROLE gateway IN DATABASE clinic_dw SET default_transaction_read_only = on")
        conn.execute("ALTER ROLE gateway IN DATABASE clinic_dw SET statement_timeout = '15s'")
