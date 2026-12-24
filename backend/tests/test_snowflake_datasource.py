from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.datasource.sqlgen import generate_snowflake_readonly_sql
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings
from privacy_gateway.vault.store import TokenVault
from tests.pg_fixture import APP_DSN, VAULT_DSN
from tests.snowflake_fakes import FakeSnowflakeConnector

ROOT = Path(__file__).resolve().parents[2]
PAT = "pat-secret-token-value-xyz"
PASSPHRASE = "pem-passphrase-secret"
TEMPLATE = ROOT / "sql" / "snowflake_readonly_role.sql"


def _pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(PASSPHRASE.encode("utf-8")),
    ).decode("utf-8")


def _copy_policy(tmp_path: Path) -> Path:
    dest = tmp_path / "policy.yaml"
    dest.write_text((ROOT / "config" / "example_policy.yaml").read_text())
    return dest


def _service(tmp_path: Path, policy_path: Path) -> GatewayService:
    settings = Settings(
        policy_path=str(policy_path),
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
        snowflake_statement_timeout_s=15,
    )
    policy = load_policy(policy_path)
    adapter = PostgresAdapter(
        settings.postgres_dsn,
        statement_timeout_ms=settings.postgres_statement_timeout_ms,
        catalog_database=policy.document.catalog.database,
        quoted_relations=[
            (table.schema_name, table.table) for table in policy.document.allowed_tables.values()
        ],
    )
    return GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))


def _payload(pem: str, **overrides):
    body = {
        "kind": "snowflake",
        "name": "Analytics warehouse",
        "account": "xy12345.us-east-1",
        "user": "GATEWAY_SVC",
        "role": "GATEWAY_READONLY_ROLE",
        "warehouse": "ANALYTICS_WH",
        "database": "CLINIC_DW",
        "schema": "PREP",
        "auth_method": "key_pair",
        "private_key_pem": pem,
        "private_key_passphrase": PASSPHRASE,
        "schemas": ["PREP"],
        "scan": False,
    }
    body.update(overrides)
    return body


def _assert_no_snowflake_secrets(blob: str, pem: str) -> None:
    assert PAT not in blob
    assert PASSPHRASE not in blob
    assert pem not in blob
    assert "BEGIN PRIVATE KEY" not in blob
    assert "BEGIN RSA PRIVATE KEY" not in blob
    lowered = blob.lower()
    assert "pat-secret-token-value-xyz" not in lowered


def test_snowflake_sql_template_file_has_placeholders_only():
    text = TEMPLATE.read_text(encoding="utf-8")
    for placeholder in (
        "<ROLE_NAME>",
        "<WAREHOUSE_NAME>",
        "<DATABASE_NAME>",
        "<SCHEMA_NAME>",
        "<SVC_USER>",
        "<ALLOWED_TABLES>",
        "<RSA_PUBLIC_KEY>",
    ):
        assert placeholder in text
    assert "xy12345" not in text
    assert "BEGIN PRIVATE KEY" not in text
    generated = generate_snowflake_readonly_sql(
        database="CLINIC_DW",
        schemas=["PREP"],
        role_name="GATEWAY_READONLY_ROLE",
        warehouse="ANALYTICS_WH",
        svc_user="GATEWAY_SVC",
        tables=["CLINIC_DW.PREP.APPOINTMENT"],
    )
    sql = generated["sql"]
    assert "GRANT SELECT" in sql
    assert "<RSA_PUBLIC_KEY>" in sql
    assert "INSERT" not in sql.split("Do not grant")[0]


def test_snowflake_probe_save_activate_mask_delete_round_trip(tmp_path):
    pem = _pem()
    fake = FakeSnowflakeConnector()
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    try:
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            probe = service.test_datasource(_payload(pem), actor="privacy.officer")
            assert probe["ok"] is True
            assert probe["kind"] == "snowflake"
            assert probe["role"]
            assert probe["warehouse"]
            assert probe["session_read_only_supported"] is False
            _assert_no_snowflake_secrets(json.dumps(probe), pem)

            generated = service.generate_datasource_sql(
                {
                    "kind": "snowflake",
                    "database": "CLINIC_DW",
                    "schemas": ["PREP"],
                    "role_name": "GATEWAY_READONLY_ROLE",
                    "warehouse": "ANALYTICS_WH",
                    "svc_user": "GATEWAY_SVC",
                },
                actor="privacy.officer",
            )
            assert "<RSA_PUBLIC_KEY>" in generated["sql"]
            _assert_no_snowflake_secrets(json.dumps(generated), pem)

            activated = service.activate_datasource(_payload(pem, scan=False), actor="privacy.officer")
            public = json.dumps(activated)
            _assert_no_snowflake_secrets(public, pem)
            assert activated["connection"]["kind"] == "snowflake"
            assert "private_key" not in public
            status = service.datasource_status()
            _assert_no_snowflake_secrets(json.dumps(status), pem)
            store_bytes = (tmp_path / "datasources.sqlite").read_bytes()
            assert pem.encode("utf-8") not in store_bytes
            assert PASSPHRASE.encode("utf-8") not in store_bytes
            assert service.adapter.dialect == "snowflake"
            assert service.policy.document.dialect_default == "snowflake"

            events = json.dumps(service.audit.list_events(limit=100))
            _assert_no_snowflake_secrets(events, pem)

            restored = service.use_default_datasource(actor="privacy.officer")
            assert restored["using_default"] is True
            assert service.adapter.dialect == "postgres"

            saved_id = activated["connection"]["id"]
            again = service.activate_saved_datasource(saved_id, actor="privacy.officer")
            assert again["connection"]["kind"] == "snowflake"
            assert service.adapter.dialect == "snowflake"
            deleted = service.delete_datasource(saved_id, actor="privacy.officer")
            _assert_no_snowflake_secrets(json.dumps(deleted), pem)
            assert service.adapter.dialect == "postgres"
    finally:
        service.adapter.close()


def test_snowflake_pat_errors_and_audit_are_scrubbed(tmp_path):
    pem = _pem()
    fake = FakeSnowflakeConnector()
    fake.fail_with = RuntimeError(f"authentication failed token={PAT} key={pem}")
    service = _service(tmp_path, _copy_policy(tmp_path))
    try:
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            try:
                service.test_datasource(
                    _payload(pem, auth_method="pat", private_key_pem="", token=PAT, private_key_passphrase=""),
                    actor="privacy.officer",
                )
                raise AssertionError("expected failure")
            except Exception as exc:
                blob = json.dumps(getattr(exc, "to_dict", lambda: {"message": str(exc)})())
                _assert_no_snowflake_secrets(blob, pem)
        events = json.dumps(service.audit.list_events(limit=50))
        _assert_no_snowflake_secrets(events, pem)
    finally:
        service.adapter.close()


def test_show_grants_restriction_does_not_block_probe(tmp_path):
    pem = _pem()
    fake = FakeSnowflakeConnector()
    fake.restrict_grants = True
    service = _service(tmp_path, _copy_policy(tmp_path))
    try:
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            probe = service.test_datasource(_payload(pem), actor="privacy.officer")
        assert probe["ok"] is True
        assert probe["privileges"]["inspected"] is False
        assert probe["is_readonly"] is None
        assert probe["privilege_warning"]
        _assert_no_snowflake_secrets(json.dumps(probe), pem)
    finally:
        service.adapter.close()


def test_hot_swap_between_postgres_and_snowflake(tmp_path):
    pem = _pem()
    fake = FakeSnowflakeConnector()
    service = _service(tmp_path, _copy_policy(tmp_path))
    try:
        baseline = service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            dialect="postgres",
        )
        assert baseline["row_count"] >= 1
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            service.activate_datasource(_payload(pem, scan=False), actor="privacy.officer")
            assert service.adapter.dialect == "snowflake"
            status = service.datasource_status()
            assert status["active"]["kind"] == "snowflake"
        restored = service.use_default_datasource(actor="privacy.officer")
        assert restored["using_default"] is True
        assert service.adapter.dialect == "postgres"
        again = service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            dialect="postgres",
        )
        assert again["row_count"] >= 1
    finally:
        service.adapter.close()
