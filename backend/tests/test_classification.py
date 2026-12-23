from pathlib import Path

import psycopg
import pytest
from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.classify.heuristics import classify_column
from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings
from privacy_gateway.vault.store import TokenVault
from tests.pg_fixture import APP_DSN, VAULT_DSN

ROOT = Path(__file__).resolve().parents[2]
ADMIN = "postgresql://postgres:postgres@127.0.0.1:5432/clinic_dw"


def _service(tmp_path, policy_path: Path) -> GatewayService:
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


def _copy_policy(tmp_path) -> Path:
    dest = tmp_path / "policy.yaml"
    dest.write_text((ROOT / "config" / "example_policy.yaml").read_text())
    return dest


def test_heuristics_cover_safe_harbor_names():
    assert classify_column("PatientFirstName")["safe_harbor"] == 1
    assert classify_column("Email")["safe_harbor"] == 6
    assert classify_column("SSN")["safe_harbor"] == 7
    assert classify_column("Zip")["action"] == "block"
    assert classify_column("State")["action"] == "allow_state"
    assert classify_column("DateOfBirth", sql_type="date")["safe_harbor"] == 3
    assert classify_column("ClinicalNotes")["action"] == "block"
    assert classify_column("ClinicalNotes")["risk_class"] == "free_text"
    phone = classify_column("ContactValue", pattern_counts={"sampled": 10, "phone": 9, "ssn": 0, "email": 0, "ip": 0, "url": 0, "zip": 0, "dob": 0})
    assert phone["safe_harbor"] == 4
    assert "Sample values stayed inside the gateway" in phone["rationale"]


def test_scan_preserves_human_tags_and_flags_new_columns(tmp_path):
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    with psycopg.connect(ADMIN, autocommit=True) as conn:
        conn.execute('ALTER TABLE "PREP"."PATIENT" ADD COLUMN IF NOT EXISTS "NickName" TEXT')
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "PREP" TO gateway')
    try:
        before = service.policy.get_table("PATIENT").column_classifications["PatientFirstName"].model_dump()
        summary = service.scan_schema(sample_patterns=False, actor="privacy.officer")
        patient = service.policy.get_table("PATIENT")
        assert patient.column_classifications["PatientFirstName"].status == "approved"
        assert patient.column_classifications["PatientFirstName"].source == "human"
        assert patient.column_classifications["PatientFirstName"].safe_harbor == before["safe_harbor"]
        nick = patient.column_classifications["NickName"]
        assert nick.status == "needs_review"
        assert nick.source == "auto"
        assert nick.safe_harbor == 1
        assert summary["scan"]["added_columns"] >= 1
        with pytest.raises(PolicyViolation):
            service.query_tokenized(
                'SELECT "NickName" FROM CLINIC_DW.PREP.PATIENT',
                dialect="postgres",
            )
        service.classifications.update_column(
            "PATIENT",
            "NickName",
            {"hipaa": True, "safe_harbor": 1, "action": "strip"},
            actor="privacy.officer",
            approve=True,
        )
        service.replace_policy(service.policy)
        result = service.query_tokenized(
            'SELECT "PatientId", "NickName" FROM CLINIC_DW.PREP.PATIENT',
            dialect="postgres",
        )
        assert result["row_count"] >= 1
        assert "NickName" not in result["rows"][0]
    finally:
        with psycopg.connect(ADMIN, autocommit=True) as conn:
            conn.execute('ALTER TABLE "PREP"."PATIENT" DROP COLUMN IF EXISTS "NickName"')
        service.adapter.close()


def test_bounded_sampling_improves_classification_without_leaking_values(tmp_path):
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    secret = "alex.sample@example.test"
    with psycopg.connect(ADMIN, autocommit=True) as conn:
        conn.execute('ALTER TABLE "PREP"."PATIENT" ADD COLUMN IF NOT EXISTS "ContactBlob" TEXT')
        conn.execute('UPDATE "PREP"."PATIENT" SET "ContactBlob" = %s', (secret,))
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "PREP" TO gateway')
    try:
        service.scan_schema(sample_patterns=True, actor="privacy.officer")
        item = service.policy.get_table("PATIENT").column_classifications["ContactBlob"]
        assert item.safe_harbor == 6
        assert item.status == "needs_review"
        blob = str(service.classifications.inventory())
        assert secret not in blob
        events = service.audit.list_events(limit=50)
        assert secret not in str(events)
        assert service.audit.verify_chain()
    finally:
        with psycopg.connect(ADMIN, autocommit=True) as conn:
            conn.execute('ALTER TABLE "PREP"."PATIENT" DROP COLUMN IF EXISTS "ContactBlob"')
        service.adapter.close()


def test_fail_closed_then_mode1_mode2_after_approval(service):
    table = service.policy.get_table("APPOINTMENT")
    table.column_classifications["Status"].status = "needs_review"
    from privacy_gateway.policy.classification import sync_lists_from_classifications

    sync_lists_from_classifications(table)
    service.replace_policy(service.policy)
    with pytest.raises(PolicyViolation):
        service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            dialect="postgres",
        )
    with pytest.raises(PolicyViolation):
        service.query_tokenized(
            'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
            dialect="postgres",
        )
    table.column_classifications["Status"].status = "approved"
    sync_lists_from_classifications(table)
    service.replace_policy(service.policy)
    mode1 = service.query_aggregate(
        'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
        dialect="postgres",
    )
    mode2 = service.query_tokenized(
        'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
        dialect="postgres",
    )
    assert mode1["row_count"] >= 1
    assert mode2["row_count"] >= 1


def test_clear_safe_harbor_tag(tmp_path):
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    try:
        updated = service.classifications.update_column(
            "PATIENT",
            "Gender",
            {"safe_harbor": None, "action": "allow_group"},
            actor="privacy.officer",
            approve=True,
        )
        assert updated["safe_harbor"] is None
        assert service.policy.get_table("PATIENT").column_classifications["Gender"].safe_harbor is None
    finally:
        service.adapter.close()


def test_yaml_export_round_trip_and_apply(tmp_path):
    policy_path = _copy_policy(tmp_path)
    service = _service(tmp_path, policy_path)
    try:
        service.classifications.update_column(
            "PATIENT",
            "Gender",
            {"notes": "round-trip"},
            actor="privacy.officer",
            approve=True,
        )
        saved = service.classifications.apply(actor="privacy.officer")
        assert saved["saved"] is True
        reloaded = load_policy(policy_path)
        assert reloaded.get_table("PATIENT").column_classifications["Gender"].notes == "round-trip"
        exported_yaml = service.classifications.export_yaml()["yaml"]
        round_trip = tmp_path / "round.yaml"
        round_trip.write_text(exported_yaml)
        assert load_policy(round_trip).get_table("PATIENT").column_classifications["Gender"].status == "approved"
        assert service.audit.verify_chain()
    finally:
        service.adapter.close()
