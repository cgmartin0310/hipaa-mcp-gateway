from __future__ import annotations

import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(scope="session", autouse=True)
def _env(tmp_path_factory):
    from tests.pg_fixture import APP_DSN, VAULT_DSN, ensure_postgres_fixture, postgres_available

    if not postgres_available():
        pytest.exit("PostgreSQL is required for this test suite", returncode=1)

    ensure_postgres_fixture()
    data = tmp_path_factory.mktemp("gateway-data")
    os.environ["POLICY_PATH"] = str(ROOT / "config" / "example_policy.yaml")
    os.environ["DATABASE_ADAPTER"] = "postgres"
    os.environ["POSTGRES_DSN"] = APP_DSN
    os.environ["POSTGRES_STATEMENT_TIMEOUT_MS"] = "15000"
    os.environ["VAULT_BACKEND"] = "postgres"
    os.environ["VAULT_POSTGRES_DSN"] = VAULT_DSN
    os.environ["VAULT_SQLITE_PATH"] = str(data / "vault.sqlite")
    os.environ["AUDIT_SQLITE_PATH"] = str(data / "audit.sqlite")
    os.environ["VAULT_MASTER_KEY"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    os.environ["GATEWAY_API_TOKEN"] = "test-agent-token"
    os.environ["DECODE_UI_USERNAME"] = "privacy.officer"
    os.environ["DECODE_UI_PASSWORD"] = "test-decode-password"
    os.environ["DECODE_UI_JWT_SECRET"] = "test-jwt-secret"
    os.environ["DECODE_UI_BASE_URL"] = "http://localhost:8080"
    os.environ["GATEWAY_PUBLIC_URL"] = "http://localhost:8000"
    os.environ["DATA_DIR"] = str(data)
    from privacy_gateway.settings import get_settings

    get_settings.cache_clear()
    yield


@pytest.fixture()
def policy():
    from privacy_gateway.policy.loader import load_policy

    return load_policy(ROOT / "config" / "example_policy.yaml")


@pytest.fixture()
def guard(policy):
    from privacy_gateway.policy.ast_guard import SqlGuard

    return SqlGuard(policy)


@pytest.fixture()
def service(tmp_path):
    from privacy_gateway.adapters.postgres import PostgresAdapter
    from privacy_gateway.audit.log import AuditLog
    from privacy_gateway.policy.loader import load_policy
    from privacy_gateway.service import GatewayService
    from privacy_gateway.settings import Settings
    from privacy_gateway.vault.store import TokenVault
    from tests.pg_fixture import APP_DSN, VAULT_DSN

    settings = Settings(
        policy_path=str(ROOT / "config" / "example_policy.yaml"),
        database_adapter="postgres",
        postgres_dsn=APP_DSN,
        vault_backend="postgres",
        vault_postgres_dsn=VAULT_DSN,
        vault_sqlite_path=str(tmp_path / "vault.sqlite"),
        audit_sqlite_path=str(tmp_path / "audit.sqlite"),
        vault_master_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        data_dir=str(tmp_path),
        gateway_api_token="test-agent-token",
    )
    policy = load_policy(settings.policy_path)
    adapter = PostgresAdapter(
        settings.postgres_dsn,
        statement_timeout_ms=settings.postgres_statement_timeout_ms,
        catalog_database=policy.document.catalog.database,
        quoted_relations=[
            (table.schema_name, table.table) for table in policy.document.allowed_tables.values()
        ],
    )
    vault = TokenVault(settings)
    audit = AuditLog(settings)
    svc = GatewayService(settings, policy, adapter, vault, audit)
    yield svc
    adapter.close()
