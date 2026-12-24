from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from privacy_gateway.adapters.snowflake import SnowflakeAdapter, map_snowflake_exception
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.datasource.bootstrap import fail_closed_policy
from privacy_gateway.errors import GatewayError, PolicyViolation
from privacy_gateway.policy.ast_guard import SqlGuard
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.runtime import apply_startup_policy, prepare_runtime
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings
from privacy_gateway.vault.store import TokenVault
from tests.pg_fixture import APP_DSN, VAULT_DSN
from tests.snowflake_fakes import FakeSnowflakeConnector

ROOT = Path(__file__).resolve().parents[2]
PAT = "pat-secret-token-value-xyz"
PASSPHRASE = "pem-passphrase-secret"


def _pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(PASSPHRASE.encode("utf-8")),
    ).decode("utf-8")


def _settings(tmp_path: Path, **overrides) -> Settings:
    values = dict(
        policy_path=str(tmp_path / "policy.yaml"),
        database_adapter="postgres",
        postgres_dsn=APP_DSN,
        vault_backend="postgres",
        vault_postgres_dsn=VAULT_DSN,
        vault_sqlite_path=str(tmp_path / "vault.sqlite"),
        audit_sqlite_path=str(tmp_path / "audit.sqlite"),
        vault_master_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        data_dir=str(tmp_path),
        gateway_api_token="test-agent-token",
        snowflake_account="xy12345.us-east-1",
        snowflake_user="GATEWAY_SVC",
        snowflake_role="GATEWAY_READONLY_ROLE",
        snowflake_warehouse="ANALYTICS_WH",
        snowflake_database="ACME_DW",
        snowflake_schema="PREP",
        snowflake_auth_method="pat",
        snowflake_pat=PAT,
    )
    values.update(overrides)
    return Settings(**values)


def test_postgres_fixture_still_loads_example_policy(tmp_path):
    settings = _settings(tmp_path, policy_path=str(tmp_path / "missing-policy.yaml"))
    path = prepare_runtime(settings)
    policy = apply_startup_policy(settings, load_policy(path), path)
    assert policy.document.example is True
    assert policy.document.name == "example_clinic"
    assert policy.document.catalog.database == "CLINIC_DW"
    assert "APPOINTMENT" in policy.document.allowed_tables


def test_snowflake_default_example_policy_starts_fail_closed(tmp_path):
    example_copy = tmp_path / "policy.yaml"
    example_copy.write_text((ROOT / "config" / "example_policy.yaml").read_text(encoding="utf-8"))
    settings = _settings(
        tmp_path,
        database_adapter="snowflake",
        policy_path=str(example_copy),
        snowflake_database="ACME_DW",
    )
    path = prepare_runtime(settings)
    policy = apply_startup_policy(settings, load_policy(path), path)
    assert policy.document.example is False
    assert policy.document.allowed_tables == {}
    assert policy.document.catalog.database == "ACME_DW"
    guard = SqlGuard(policy, source_database="ACME_DW")
    with pytest.raises(PolicyViolation, match="approved"):
        guard.analyze(
            'SELECT "Status", COUNT(*) AS n FROM ACME_DW.PREP.APPOINTMENT GROUP BY "Status"',
            mode="mode1",
            dialect="snowflake",
        )
    with pytest.raises(PolicyViolation, match="approved"):
        guard.analyze(
            'SELECT * FROM ACME_DW.PREP.APPOINTMENT',
            mode="mode2",
            dialect="snowflake",
        )


def test_snowflake_example_policy_fail_closed_even_when_catalog_name_matches(tmp_path):
    example_copy = tmp_path / "policy.yaml"
    example_copy.write_text((ROOT / "config" / "example_policy.yaml").read_text(encoding="utf-8"))
    settings = _settings(
        tmp_path,
        database_adapter="snowflake",
        policy_path=str(example_copy),
        snowflake_database="CLINIC_DW",
    )
    path = prepare_runtime(settings)
    policy = apply_startup_policy(settings, load_policy(path), path)
    assert policy.document.allowed_tables == {}
    assert policy.document.example is False


def test_private_matching_policy_is_kept_for_snowflake(tmp_path):
    private = tmp_path / "private_policy.yaml"
    text = (ROOT / "config" / "example_policy.yaml").read_text(encoding="utf-8")
    text = text.replace("example: true", "example: false").replace("name: example_clinic", "name: private_acme")
    text = text.replace("CLINIC_DW", "ACME_DW")
    private.write_text(text, encoding="utf-8")
    settings = _settings(
        tmp_path,
        database_adapter="snowflake",
        policy_path=str(private),
        snowflake_database="ACME_DW",
    )
    path = prepare_runtime(settings)
    policy = apply_startup_policy(settings, load_policy(path), path)
    assert policy.document.name == "private_acme"
    assert "APPOINTMENT" in policy.document.allowed_tables
    assert policy.document.catalog.database == "ACME_DW"


def test_unqualified_names_cannot_bypass_mismatched_source_catalog(policy):
    guard = SqlGuard(policy, source_database="ACME_DW")
    for sql, mode in (
        ('SELECT "Status", COUNT(*) AS n FROM PREP.APPOINTMENT GROUP BY "Status"', "mode1"),
        ("SELECT * FROM PREP.APPOINTMENT", "mode2"),
        ('SELECT "Status", COUNT(*) AS n FROM APPOINTMENT GROUP BY "Status"', "mode1"),
        ("SELECT * FROM APPOINTMENT", "mode2"),
    ):
        with pytest.raises(PolicyViolation):
            guard.analyze(sql, mode=mode, dialect="snowflake")
    allowed = SqlGuard(policy, source_database="clinic_dw").analyze(
        'SELECT "Status", COUNT(*) AS n FROM PREP.APPOINTMENT GROUP BY "Status"',
        mode="mode1",
        dialect="postgres",
    )
    assert allowed.allowed


def test_fail_closed_service_denies_mode1_and_mode2(tmp_path):
    settings = _settings(tmp_path, database_adapter="snowflake")
    policy = fail_closed_policy(database="ACME_DW", schema="PREP", dialect="snowflake")
    adapter = SnowflakeAdapter(
        account=settings.snowflake_account,
        user=settings.snowflake_user,
        warehouse=settings.snowflake_warehouse,
        database=settings.snowflake_database,
        schema=settings.snowflake_schema,
        role=settings.snowflake_role,
        auth_method="pat",
        private_key_pem="",
        token=PAT,
        catalog_database="ACME_DW",
    )
    service = GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))
    try:
        with pytest.raises(PolicyViolation):
            service.query_aggregate(
                'SELECT "Status", COUNT(*) AS n FROM PREP.APPOINTMENT GROUP BY "Status"',
                dialect="snowflake",
            )
        with pytest.raises(PolicyViolation):
            service.query_tokenized("SELECT * FROM PREP.APPOINTMENT", dialect="snowflake")
        with pytest.raises(PolicyViolation):
            service.query_tokenized("SELECT * FROM APPOINTMENT", dialect="snowflake")
    finally:
        adapter.close()


def test_mcp_query_tools_use_same_fail_closed_guard(tmp_path):
    from privacy_gateway.mcp_server import query_aggregate, query_tokenized, set_mcp_service

    settings = _settings(tmp_path, database_adapter="snowflake")
    policy = fail_closed_policy(database="ACME_DW", schema="PREP", dialect="snowflake")
    adapter = SnowflakeAdapter(
        account=settings.snowflake_account,
        user=settings.snowflake_user,
        database="ACME_DW",
        schema="PREP",
        auth_method="pat",
        token=PAT,
        catalog_database="ACME_DW",
    )
    service = GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))
    set_mcp_service(service)
    try:
        mode1 = query_aggregate("SELECT COUNT(*) FROM PREP.APPOINTMENT", dialect="snowflake")
        mode2 = query_tokenized("SELECT * FROM APPOINTMENT", dialect="snowflake")
        assert mode1["error"] == "POLICY_VIOLATION"
        assert mode2["error"] == "POLICY_VIOLATION"
    finally:
        adapter.close()
        from privacy_gateway.mcp_server import set_mcp_service as _set

        _set(service)


def test_accountadmin_and_unverified_grants(tmp_path):
    pem = _pem()
    from privacy_gateway.datasource.snowflake import parse_snowflake_connection, test_snowflake_connection
    from unittest.mock import patch

    spec = parse_snowflake_connection(
        {
            "account": "xy12345.us-east-1",
            "user": "GATEWAY_SVC",
            "role": "ACCOUNTADMIN",
            "warehouse": "ANALYTICS_WH",
            "database": "ACME_DW",
            "schema": "PREP",
            "auth_method": "key_pair",
            "private_key_pem": pem,
            "private_key_passphrase": PASSPHRASE,
        }
    )
    fake = FakeSnowflakeConnector()
    fake.role = "ACCOUNTADMIN"
    fake.restrict_grants = True
    with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
        probe = test_snowflake_connection(spec)
    assert probe["is_readonly"] is False
    assert probe["privileges"]["inspected"] is False
    assert "high-privilege" in (probe["privilege_warning"] or "").lower()
    blob = json.dumps(probe)
    assert pem not in blob
    assert PASSPHRASE not in blob

    fake_unverified = FakeSnowflakeConnector()
    fake_unverified.restrict_grants = True
    spec_reader = parse_snowflake_connection(
        {
            "account": "xy12345.east-us-2.azure",
            "user": "GATEWAY_SVC",
            "role": "GATEWAY_READONLY_ROLE",
            "warehouse": "ANALYTICS_WH",
            "database": "ACME_DW",
            "schema": "PREP",
            "auth_method": "pat",
            "token": PAT,
        }
    )
    with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake_unverified, object)):
        unverified = test_snowflake_connection(spec_reader)
    assert unverified["is_readonly"] is None
    assert unverified["privileges"]["inspected"] is False
    assert PAT not in json.dumps(unverified)


@pytest.mark.parametrize(
    "role",
    ["SECURITYADMIN", "ORGADMIN", "SYSADMIN", "USERADMIN"],
)
def test_other_high_privilege_roles_are_not_readonly(role):
    from unittest.mock import patch

    from privacy_gateway.datasource.snowflake import parse_snowflake_connection, test_snowflake_connection

    spec = parse_snowflake_connection(
        {
            "account": "xy12345.us-east-1",
            "user": "GATEWAY_SVC",
            "role": role,
            "warehouse": "ANALYTICS_WH",
            "database": "ACME_DW",
            "auth_method": "pat",
            "token": PAT,
        }
    )
    fake = FakeSnowflakeConnector()
    fake.role = role
    with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
        probe = test_snowflake_connection(spec)
    assert probe["is_readonly"] is False
    assert probe["privilege_warning"]


def test_snowflake_sql_errors_are_mapped_without_secrets_or_rows():
    from snowflake.connector.errors import InterfaceError, OperationalError, ProgrammingError

    identifier = ProgrammingError(
        msg='SQL compilation error: invalid identifier \'"AppointmentId"\' PAT=pat-secret-token-value-xyz',
        errno=904,
        sqlstate="42000",
    )
    mapped = map_snowflake_exception(identifier, [PAT, PASSPHRASE])
    assert mapped is not None
    assert mapped.http_status == 422
    blob = json.dumps(mapped.to_dict())
    assert PAT not in blob
    assert PASSPHRASE not in blob
    assert "AppointmentId" not in mapped.message

    privilege = ProgrammingError(
        msg="SQL access control error: Insufficient privileges to operate on table",
        errno=3001,
        sqlstate="42501",
    )
    mapped_priv = map_snowflake_exception(privilege)
    assert mapped_priv is not None
    assert mapped_priv.http_status == 403

    timeout = OperationalError(
        msg="Statement reached its statement or warehouse timeout of 15 second(s)",
        errno=604,
        sqlstate="57014",
    )
    mapped_timeout = map_snowflake_exception(timeout)
    assert mapped_timeout is not None
    assert mapped_timeout.http_status == 504

    connectivity = InterfaceError(msg="Could not connect to Snowflake backend after 1 attempt(s). 404 Not Found")
    mapped_conn = map_snowflake_exception(connectivity)
    assert mapped_conn is not None
    assert mapped_conn.http_status == 502


def test_query_tokenized_returns_structured_snowflake_errors(tmp_path):
    from unittest.mock import patch

    from snowflake.connector.errors import ProgrammingError

    settings = _settings(
        tmp_path,
        database_adapter="snowflake",
        snowflake_database="CLINIC_DW",
        policy_path=str(ROOT / "config" / "example_policy.yaml"),
    )
    policy = load_policy(ROOT / "config" / "example_policy.yaml")
    adapter = SnowflakeAdapter(
        account=settings.snowflake_account,
        user=settings.snowflake_user,
        warehouse=settings.snowflake_warehouse,
        database="CLINIC_DW",
        schema="PREP",
        role=settings.snowflake_role,
        auth_method="pat",
        token=PAT,
        catalog_database="CLINIC_DW",
        quoted_relations=[("CLINIC_DW", "PREP", "APPOINTMENT")],
    )
    service = GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))
    fake = FakeSnowflakeConnector()
    fake.execute_error = ProgrammingError(
        msg='SQL compilation error: invalid identifier \'"AppointmentId"\' token=pat-secret-token-value-xyz row=Jane Doe',
        errno=904,
        sqlstate="42000",
    )
    try:
        with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
            with pytest.raises(GatewayError) as caught:
                service.query_tokenized(
                    'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
                    dialect="snowflake",
                )
        assert caught.value.http_status == 422
        blob = json.dumps(caught.value.to_dict())
        assert PAT not in blob
        assert "Jane Doe" not in blob
        events = json.dumps(service.audit.list_events(limit=20))
        assert PAT not in events
        assert "Jane Doe" not in events
    finally:
        adapter.close()


def test_existing_postgres_service_fixture_still_queries(service):
    result = service.query_aggregate(
        'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
        dialect="postgres",
    )
    assert result["row_count"] >= 1
    two_part = service.query_aggregate(
        'SELECT "Status", COUNT(*) AS n FROM PREP.APPOINTMENT GROUP BY "Status"',
        dialect="postgres",
    )
    assert two_part["row_count"] >= 1
