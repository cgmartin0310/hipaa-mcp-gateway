from __future__ import annotations

import json
from pathlib import Path

import psycopg
import pytest
from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.datasource.sqlgen import generate_readonly_sql
from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings
from privacy_gateway.vault.store import TokenVault
from tests.pg_fixture import APP_DSN, VAULT_DSN

ROOT = Path(__file__).resolve().parents[2]
ADMIN = "postgresql://postgres:postgres@127.0.0.1:5432/postgres"
SECRET = "ui-onboard-secret-password"
SECOND_DB = "onboard_dw"
SECOND_DSN = f"postgresql://gateway:{SECRET}@127.0.0.1:5432/{SECOND_DB}"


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


def _ensure_second_database() -> None:
    with psycopg.connect(ADMIN, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = 'onboard_reader'").fetchone()
        if not exists:
            conn.execute(f"CREATE ROLE onboard_reader LOGIN PASSWORD '{SECRET}'")
        else:
            conn.execute(f"ALTER ROLE onboard_reader LOGIN PASSWORD '{SECRET}'")
        found = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (SECOND_DB,)).fetchone()
        if not found:
            conn.execute(f"CREATE DATABASE {SECOND_DB} OWNER postgres")
        conn.execute(f"GRANT CONNECT ON DATABASE {SECOND_DB} TO gateway")
        conn.execute(f"GRANT CONNECT ON DATABASE {SECOND_DB} TO onboard_reader")

    with psycopg.connect(f"postgresql://postgres:postgres@127.0.0.1:5432/{SECOND_DB}", autocommit=True) as conn:
        conn.execute('CREATE SCHEMA IF NOT EXISTS "APP"')
        conn.execute(
            '''
            CREATE TABLE IF NOT EXISTS "APP"."VISIT" (
                "VisitId" TEXT,
                "Status" TEXT,
                "PatientName" TEXT
            )
            '''
        )
        conn.execute('DELETE FROM "APP"."VISIT"')
        conn.execute(
            '''
            INSERT INTO "APP"."VISIT" ("VisitId", "Status", "PatientName")
            SELECT 'V' || g, CASE WHEN g % 2 = 0 THEN 'open' ELSE 'closed' END, 'Invented Person'
            FROM generate_series(1, 12) AS g
            '''
        )
        conn.execute('GRANT USAGE ON SCHEMA "APP" TO gateway')
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "APP" TO gateway')
        conn.execute('GRANT USAGE ON SCHEMA "APP" TO onboard_reader')
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "APP" TO onboard_reader')
        conn.execute(f"ALTER ROLE onboard_reader IN DATABASE {SECOND_DB} SET default_transaction_read_only = on")

    # Point the gateway fixture role at the second database as well.
    with psycopg.connect(ADMIN, autocommit=True) as conn:
        conn.execute(f"ALTER ROLE gateway IN DATABASE {SECOND_DB} SET default_transaction_read_only = on")
        conn.execute(f"GRANT CONNECT ON DATABASE {SECOND_DB} TO gateway")
        conn.execute(f"ALTER ROLE gateway PASSWORD 'gateway'")


def _assert_no_secrets(blob: str) -> None:
    lowered = blob.lower()
    assert SECRET not in blob
    assert "ui-onboard-secret-password" not in blob
    assert "postgresql://gateway:gateway@" not in lowered
    assert SECOND_DSN.lower() not in lowered
    assert APP_DSN.lower() not in lowered


def test_readonly_sql_generator_quotes_identifiers_and_keeps_placeholder():
    generated = generate_readonly_sql(
        database='odd"db',
        schemas=['App Schema'],
        role_name='reader role',
        tables=['App Schema.Visit Table'],
    )
    sql = generated["sql"]
    assert "<READONLY_PASSWORD>" in sql
    assert "PASSWORD '<READONLY_PASSWORD>'" in sql
    assert '"odd""db"' in sql
    assert '"App Schema"' in sql
    assert '"Visit Table"' in sql
    assert "CREATE ROLE" in sql
    assert SECRET not in sql


def test_connection_success_schema_list_and_privilege_warning(tmp_path):
    _ensure_second_database()
    service = _service(tmp_path, _copy_policy(tmp_path))
    try:
        ok = service.test_datasource(
            {
                "host": "127.0.0.1",
                "port": 5432,
                "database": SECOND_DB,
                "username": "onboard_reader",
                "password": SECRET,
                "sslmode": "prefer",
            },
            actor="privacy.officer",
        )
        assert ok["ok"] is True
        assert "PostgreSQL" in str(ok["postgres_version"])
        assert ok["is_readonly"] is True
        schemas = {row["schema"]: row["table_count"] for row in ok["schemas"]}
        assert schemas.get("APP", 0) >= 1
        _assert_no_secrets(json.dumps(ok))

        warned = service.test_datasource(
            {
                "dsn": "postgresql://postgres:postgres@127.0.0.1:5432/clinic_dw",
            },
            actor="privacy.officer",
        )
        assert warned["ok"] is True
        assert warned["is_readonly"] is False
        assert warned["privilege_warning"]
        _assert_no_secrets(json.dumps(warned))
        events = json.dumps(service.audit.list_events(limit=50))
        _assert_no_secrets(events)
        assert service.audit.verify_chain()
    finally:
        service.adapter.close()


def test_connection_failure_modes_scrub_secrets(tmp_path):
    service = _service(tmp_path, _copy_policy(tmp_path))
    try:
        with pytest.raises(Exception) as bad_scheme:
            service.test_datasource({"dsn": "mysql://reader:secret@localhost:3306/db"}, actor="privacy.officer")
        assert "postgresql://" in str(bad_scheme.value.message)
        _assert_no_secrets(str(bad_scheme.value.to_dict()))

        with pytest.raises(Exception) as bad_auth:
            service.test_datasource(
                {
                    "host": "127.0.0.1",
                    "port": 5432,
                    "database": "clinic_dw",
                    "username": "gateway",
                    "password": SECRET,
                },
                actor="privacy.officer",
            )
        assert bad_auth.value.code == "AUTH_FAILED"
        _assert_no_secrets(json.dumps(bad_auth.value.to_dict()))

        with pytest.raises(Exception) as bad_host:
            service.test_datasource(
                {
                    "host": "no-such-gateway-host.invalid",
                    "port": 5432,
                    "database": "clinic_dw",
                    "username": "gateway",
                    "password": SECRET,
                },
                actor="privacy.officer",
            )
        assert bad_host.value.code in {"HOST_UNREACHABLE", "CONNECTION_TIMEOUT", "CONNECTION_FAILED"}
        _assert_no_secrets(json.dumps(bad_host.value.to_dict()))
        events = json.dumps(service.audit.list_events(limit=50))
        _assert_no_secrets(events)
    finally:
        service.adapter.close()


def test_saved_connection_is_encrypted_and_never_returned(tmp_path):
    _ensure_second_database()
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    try:
        saved = service.activate_datasource(
            {
                "name": "Onboard warehouse",
                "host": "127.0.0.1",
                "port": 5432,
                "database": SECOND_DB,
                "username": "onboard_reader",
                "password": SECRET,
                "sslmode": "prefer",
                "schemas": ["APP"],
                "scan": True,
            },
            actor="privacy.officer",
        )
        public = json.dumps(saved)
        _assert_no_secrets(public)
        assert "password" not in public.lower()
        status = service.datasource_status()
        _assert_no_secrets(json.dumps(status))
        store_bytes = (tmp_path / "datasources.sqlite").read_bytes()
        assert SECRET.encode("utf-8") not in store_bytes
        assert SECOND_DSN.encode("utf-8") not in store_bytes
        events = json.dumps(service.audit.list_events(limit=100))
        _assert_no_secrets(events)
    finally:
        service.adapter.close()


def test_zero_yaml_onboarding_fail_closed_then_switch_back(tmp_path):
    _ensure_second_database()
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    try:
        baseline = service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            dialect="postgres",
        )
        assert baseline["row_count"] >= 1

        activated = service.activate_datasource(
            {
                "host": "127.0.0.1",
                "port": 5432,
                "database": SECOND_DB,
                "username": "onboard_reader",
                "password": SECRET,
                "schemas": ["APP"],
                "scan": True,
            },
            actor="privacy.officer",
        )
        assert activated["scan"]["scan"]["tables_seen"] >= 1
        visit = service.policy.get_table("VISIT")
        assert visit.column_classifications["Status"].status == "needs_review"
        inventory = service.classifications.inventory()
        assert inventory["kpis"]["needs_review"] >= 1

        with pytest.raises(PolicyViolation):
            service.query_aggregate(
                'SELECT "Status", COUNT(*) AS n FROM onboard_dw.APP.VISIT GROUP BY "Status"',
                dialect="postgres",
            )
        with pytest.raises(PolicyViolation):
            service.query_tokenized(
                'SELECT "VisitId", "Status" FROM onboard_dw.APP.VISIT',
                dialect="postgres",
            )
        with pytest.raises(PolicyViolation):
            service.query_aggregate(
                'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
                dialect="postgres",
            )

        for column, patch in (
            ("VisitId", {"hipaa": True, "safe_harbor": 18, "action": "tokenize"}),
            ("Status", {"hipaa": False, "action": "allow_group"}),
            ("PatientName", {"hipaa": True, "safe_harbor": 1, "action": "strip"}),
        ):
            service.classifications.update_column("VISIT", column, patch, actor="privacy.officer", approve=True)
        service.replace_policy(service.policy)

        mode1 = service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM onboard_dw.APP.VISIT GROUP BY "Status"',
            dialect="postgres",
        )
        mode2 = service.query_tokenized(
            'SELECT "VisitId", "Status" FROM onboard_dw.APP.VISIT',
            dialect="postgres",
        )
        assert mode1["row_count"] >= 1
        assert mode2["row_count"] >= 1
        assert "PatientName" not in mode2["rows"][0]

        restored = service.use_default_datasource(actor="privacy.officer")
        assert restored["using_default"] is True
        again = service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            dialect="postgres",
        )
        assert again["row_count"] >= 1
        with pytest.raises(PolicyViolation):
            service.query_aggregate(
                'SELECT "Status", COUNT(*) AS n FROM onboard_dw.APP.VISIT GROUP BY "Status"',
                dialect="postgres",
            )
    finally:
        service.adapter.close()


