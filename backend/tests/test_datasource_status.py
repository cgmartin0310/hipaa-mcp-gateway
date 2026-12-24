from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.adapters.snowflake import SnowflakeAdapter
from privacy_gateway.api import router, set_service
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.errors import GatewayError
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings
from privacy_gateway.vault.store import TokenVault
from tests.pg_fixture import APP_DSN, VAULT_DSN
from tests.snowflake_fakes import FakeSnowflakeConnector

ROOT = Path(__file__).resolve().parents[2]
PAT = "pat-secret-token-value-xyz"
PASSWORD = "gateway"


def _settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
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
        decode_ui_username="privacy.officer",
        decode_ui_password="test-decode-password",
        decode_ui_jwt_secret="test-jwt-secret",
        snowflake_account="xy12345.us-east-1",
        snowflake_user="GATEWAY_SVC",
        snowflake_role="GATEWAY_READONLY_ROLE",
        snowflake_warehouse="ANALYTICS_WH",
        snowflake_database="CLINIC_DW",
        snowflake_schema="PREP",
        snowflake_auth_method="pat",
        snowflake_pat=PAT,
        snowflake_statement_timeout_s=15,
    )
    values.update(overrides)
    return Settings(**values)


def _snowflake_service(tmp_path: Path, **overrides) -> GatewayService:
    settings = _settings(tmp_path, database_adapter="snowflake", **overrides)
    policy = load_policy(settings.policy_path)
    adapter = SnowflakeAdapter(
        account=settings.snowflake_account,
        user=settings.snowflake_user,
        warehouse=settings.snowflake_warehouse,
        database=settings.snowflake_database,
        schema=settings.snowflake_schema,
        role=settings.snowflake_role,
        auth_method=settings.snowflake_auth_method,
        token=settings.snowflake_pat,
        catalog_database=settings.snowflake_database,
    )
    return GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))


def _postgres_service(tmp_path: Path) -> GatewayService:
    settings = _settings(tmp_path, database_adapter="postgres")
    policy = load_policy(settings.policy_path)
    adapter = PostgresAdapter(
        settings.postgres_dsn,
        statement_timeout_ms=settings.postgres_statement_timeout_ms,
        catalog_database=policy.document.catalog.database,
        quoted_relations=[
            (table.schema_name, table.table) for table in policy.document.allowed_tables.values()
        ],
    )
    return GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))


def _client(service: GatewayService) -> TestClient:
    app = FastAPI()
    app.include_router(router)

    @app.exception_handler(GatewayError)
    async def _gateway_error(_, exc: GatewayError):
        from fastapi.responses import JSONResponse

        return JSONResponse(status_code=exc.http_status, content=exc.to_dict())

    set_service(service)
    return TestClient(app)


def _login(client: TestClient) -> dict[str, str]:
    login = client.post(
        "/api/v1/auth/login",
        json={"username": "privacy.officer", "password": "test-decode-password"},
    )
    assert login.status_code == 200, login.text
    return {"Authorization": f"Bearer {login.json()['token']}"}


def _assert_no_secrets(blob: str) -> None:
    lowered = blob.lower()
    assert PAT not in blob
    assert "pat-secret-token-value-xyz" not in lowered
    assert "postgresql://" not in lowered
    assert "private_key_pem" not in lowered
    assert "private_key_passphrase" not in lowered
    assert '"password"' not in lowered
    assert '"token"' not in lowered


def test_get_datasource_postgres_default_stays_readonly(tmp_path):
    service = _postgres_service(tmp_path)
    try:
        client = _client(service)
        headers = _login(client)
        source = client.get("/api/v1/datasource", headers=headers)
        assert source.status_code == 200, source.text
        body = source.json()
        assert body["using_default"] is True
        assert body["active"]["kind"] == "postgres"
        assert body["active"]["is_readonly"] is True
        _assert_no_secrets(source.text)
    finally:
        service.adapter.close()


def test_get_datasource_env_snowflake_accountadmin_is_not_readonly(tmp_path):
    service = _snowflake_service(tmp_path, snowflake_role="ACCOUNTADMIN")
    try:
        client = _client(service)
        headers = _login(client)
        source = client.get("/api/v1/datasource", headers=headers)
        assert source.status_code == 200, source.text
        body = source.json()
        assert body["using_default"] is True
        assert body["active"]["kind"] == "snowflake"
        assert body["active"]["role"] == "ACCOUNTADMIN"
        assert body["active"]["is_readonly"] is False
        assert body["default"]["is_readonly"] is False
        _assert_no_secrets(source.text)
    finally:
        service.adapter.close()


def test_get_datasource_env_snowflake_uninspected_role_is_unverified(tmp_path):
    for role in ("", "GATEWAY_READONLY_ROLE"):
        service = _snowflake_service(tmp_path / (role or "blank"), snowflake_role=role)
        try:
            client = _client(service)
            headers = _login(client)
            source = client.get("/api/v1/datasource", headers=headers)
            assert source.status_code == 200, source.text
            body = source.json()
            assert body["active"]["kind"] == "snowflake"
            assert body["active"]["is_readonly"] is None
            _assert_no_secrets(source.text)
        finally:
            service.adapter.close()


def test_test_active_postgres_default(tmp_path):
    service = _postgres_service(tmp_path)
    try:
        client = _client(service)
        headers = _login(client)
        denied = client.post("/api/v1/datasource/test-active")
        assert denied.status_code == 401
        agent = client.post(
            "/api/v1/datasource/test-active",
            headers={"Authorization": "Bearer test-agent-token"},
        )
        assert agent.status_code == 403
        result = client.post("/api/v1/datasource/test-active", headers=headers)
        assert result.status_code == 200, result.text
        body = result.json()
        assert body["ok"] is True
        assert body["kind"] == "postgres"
        assert body["is_readonly"] in {True, False}
        assert "postgres_version" in body
        assert "schemas" in body
        _assert_no_secrets(result.text)
        assert f":{PASSWORD}@" not in result.text
    finally:
        service.adapter.close()


def test_test_active_env_snowflake_accountadmin(tmp_path):
    fake = FakeSnowflakeConnector()
    fake.role = "ACCOUNTADMIN"
    fake.restrict_grants = True
    service = _snowflake_service(tmp_path, snowflake_role="ACCOUNTADMIN")
    try:
        client = _client(service)
        headers = _login(client)
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            result = client.post("/api/v1/datasource/test-active", headers=headers)
        assert result.status_code == 200, result.text
        body = result.json()
        assert body["ok"] is True
        assert body["kind"] == "snowflake"
        assert body["role"] == "ACCOUNTADMIN"
        assert body["is_readonly"] is False
        assert body["warehouse"]
        assert "privilege_warning" in body
        blob = json.dumps(body)
        _assert_no_secrets(blob)
        assert PAT not in blob
        events = json.dumps(service.audit.list_events(limit=20))
        assert PAT not in events
    finally:
        service.adapter.close()


def test_test_active_env_snowflake_uninspected_is_null(tmp_path):
    fake = FakeSnowflakeConnector()
    fake.restrict_grants = True
    service = _snowflake_service(tmp_path, snowflake_role="GATEWAY_READONLY_ROLE")
    try:
        client = _client(service)
        headers = _login(client)
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            result = client.post("/api/v1/datasource/test-active", headers=headers)
        assert result.status_code == 200, result.text
        body = result.json()
        assert body["ok"] is True
        assert body["is_readonly"] is None
        blob = json.dumps(body)
        _assert_no_secrets(blob)
        assert PAT not in blob
    finally:
        service.adapter.close()
