from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from privacy_gateway.adapters.factory import create_adapter
from privacy_gateway.adapters.snowflake import (
    SnowflakeAdapter,
    bound_statement_timeout_s,
    pem_to_der,
    preserve_three_part_names,
    quote_policy_relations,
)
from privacy_gateway.errors import PolicyViolation
from privacy_gateway.modes.enrich import fetch_source_rows
from privacy_gateway.policy.ast_guard import SqlGuard
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.settings import Settings
from tests.snowflake_fakes import FakeSnowflakeConnector

ROOT = Path(__file__).resolve().parents[2]


def _ephemeral_pem(passphrase: str | None = None) -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    encryption = (
        serialization.BestAvailableEncryption(passphrase.encode("utf-8"))
        if passphrase
        else serialization.NoEncryption()
    )
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    ).decode("utf-8")


def _adapter(**overrides) -> SnowflakeAdapter:
    pem = overrides.pop("private_key_pem", _ephemeral_pem())
    params = dict(
        account="xy12345.us-east-1",
        user="GATEWAY_SVC",
        warehouse="ANALYTICS_WH",
        database="CLINIC_DW",
        schema="PREP",
        role="GATEWAY_READONLY_ROLE",
        auth_method="key_pair",
        private_key_pem=pem,
        statement_timeout_s=15,
        quoted_identifiers=True,
        catalog_database="CLINIC_DW",
        quoted_relations=[("CLINIC_DW", "PREP", "APPOINTMENT")],
    )
    params.update(overrides)
    return SnowflakeAdapter(**params)


def test_rsa_connect_kwargs_use_der_and_timeout():
    pem = _ephemeral_pem("optional-pass")
    adapter = _adapter(private_key_pem=pem, private_key_passphrase="optional-pass")
    kwargs = adapter.connect_kwargs()
    assert kwargs["account"] == "xy12345.us-east-1"
    assert kwargs["authenticator"] == "SNOWFLAKE_JWT"
    assert isinstance(kwargs["private_key"], (bytes, bytearray))
    assert kwargs["private_key"] == pem_to_der(pem, "optional-pass")
    assert kwargs["session_parameters"]["STATEMENT_TIMEOUT_IN_SECONDS"] == 15
    assert kwargs["paramstyle"] == "pyformat"
    assert "password" not in kwargs
    assert pem not in str({k: v for k, v in kwargs.items() if k != "private_key"})


def test_pat_connect_kwargs():
    adapter = _adapter(auth_method="pat", private_key_pem="", token="pat-test-token-value")
    kwargs = adapter.connect_kwargs()
    assert kwargs["authenticator"] == "PROGRAMMATIC_ACCESS_TOKEN"
    assert kwargs["token"] == "pat-test-token-value"
    assert "private_key" not in kwargs


def test_timeout_is_bounded():
    assert bound_statement_timeout_s(0) == 1
    assert bound_statement_timeout_s(99999) == 3600
    adapter = _adapter(statement_timeout_s=15)
    fake = FakeSnowflakeConnector()
    with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
        adapter.execute('SELECT "Status" FROM CLINIC_DW.PREP.APPOINTMENT')
    statements = [sql for conn in fake.connections for sql, _params in conn.statements]
    assert any("STATEMENT_TIMEOUT_IN_SECONDS = 15" in sql for sql in statements)


def test_three_part_names_are_preserved_and_quoted():
    sql = 'SELECT "Status" FROM CLINIC_DW.PREP.APPOINTMENT'
    assert preserve_three_part_names(sql, "CLINIC_DW") == sql
    quoted = quote_policy_relations(
        "SELECT Status FROM CLINIC_DW.PREP.APPOINTMENT",
        [("CLINIC_DW", "PREP", "APPOINTMENT")],
        quoted=True,
        database="CLINIC_DW",
    )
    assert '"CLINIC_DW"."PREP"."APPOINTMENT"' in quoted
    unquoted = quote_policy_relations(
        "select status from clinic_dw.prep.appointment",
        [("CLINIC_DW", "PREP", "APPOINTMENT")],
        quoted=False,
        database="CLINIC_DW",
    )
    assert "CLINIC_DW.PREP.APPOINTMENT" in unquoted
    mixed = quote_policy_relations(
        'SELECT "MemberKey" FROM "CareOps"."VisitLedger"',
        [("CLINIC_DW", "CareOps", "VisitLedger")],
        quoted=True,
        database="CLINIC_DW",
    )
    assert '"CareOps"."VisitLedger"' in mixed


def test_mode1_snowflake_dialect_injects_having_count_distinct(guard):
    result = guard.analyze(
        'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
        mode="mode1",
        dialect="snowflake",
    )
    assert result.allowed
    rewritten = result.rewritten_sql.upper()
    assert "HAVING" in rewritten
    assert "COUNT(DISTINCT" in rewritten.replace(" ", "")
    assert "CLINIC_DW" in result.rewritten_sql.upper() or "CLINIC_DW" in result.original_sql.upper()


def test_mode2_snowflake_dialect_and_human_enrichment_sql():
    policy = load_policy(ROOT / "config" / "example_policy.yaml")
    guard = SqlGuard(policy)
    result = guard.analyze(
        'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
        mode="mode2",
        dialect="snowflake",
    )
    assert result.allowed
    table = policy.get_table("APPOINTMENT")
    source = policy.get_table(table.human_enrichment_source or "PATIENT")

    captured: dict[str, object] = {}

    class FakeAdapter:
        dialect = "snowflake"

        def execute_params(self, sql, params):
            captured["sql"] = sql
            captured["params"] = params
            return ["PatientId", "DateOfBirth"], [{"PatientId": "SYN-P0001", "DateOfBirth": "1990-01-01"}]

    rows, warnings = fetch_source_rows(
        FakeAdapter(),
        source,
        ["DateOfBirth"],
        ["SYN-P0001"],
        quoted=True,
        max_rows=20,
    )
    sql = str(captured["sql"])
    assert "%s" in sql
    assert "ANY(" not in sql.upper()
    assert "DISTINCT ON" not in sql.upper()
    assert '"CLINIC_DW"."PREP"."PATIENT"' in sql or '"PREP"."PATIENT"' in sql
    assert captured["params"][0] == "SYN-P0001"
    assert rows["SYN-P0001"]["DateOfBirth"] == "1990-01-01"
    assert warnings == [] or isinstance(warnings, list)
    with pytest.raises(PolicyViolation):
        guard.analyze('SELECT * FROM CLINIC_DW.HR.EMPLOYEES', mode="mode1", dialect="snowflake")


def test_introspect_and_sample_return_metadata_and_counts_only():
    adapter = _adapter()
    fake = FakeSnowflakeConnector()
    with patch("privacy_gateway.adapters.snowflake._import_connector", return_value=(fake, object)):
        columns = adapter.introspect_schema("PREP")
        counts = adapter.sample_pattern_counts("PREP", "APPOINTMENT", "Status", limit=5)
    assert columns
    assert set(columns[0]) >= {"schema", "table", "column", "data_type", "ordinal_position"}
    blob = str(columns) + str(counts)
    assert "secret-sample-value" not in blob
    assert "another-secret" not in blob
    assert counts["sampled"] == 2
    executed = " ".join(sql for conn in fake.connections for sql, _params in conn.statements)
    assert "INFORMATION_SCHEMA.COLUMNS" in executed.upper()
    assert "LIMIT %s" in executed.upper() or "LIMIT %S" in executed.upper()
    assert "CLINIC_DW" in executed.upper()


def test_factory_builds_snowflake_adapter_from_settings():
    settings = Settings(
        database_adapter="snowflake",
        snowflake_account="xy12345.us-east-1",
        snowflake_user="GATEWAY_SVC",
        snowflake_role="GATEWAY_READONLY_ROLE",
        snowflake_warehouse="ANALYTICS_WH",
        snowflake_database="CLINIC_DW",
        snowflake_schema="PREP",
        snowflake_auth_method="pat",
        snowflake_pat="pat-test-token-value",
        snowflake_statement_timeout_s=12,
    )
    adapter = create_adapter(settings)
    assert adapter.dialect == "snowflake"
    assert adapter.statement_timeout_s == 12
    kwargs = adapter.connect_kwargs()
    assert kwargs["token"] == "pat-test-token-value"


def test_postgres_factory_still_default():
    settings = Settings(database_adapter="postgres")
    adapter = create_adapter(settings)
    assert adapter.dialect == "postgres"
