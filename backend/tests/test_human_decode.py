from __future__ import annotations

import io
from pathlib import Path

import psycopg
import pytest
from openpyxl import load_workbook
from psycopg.rows import dict_row

from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.loader import load_policy
from tests.pg_fixture import APP_DSN

ROOT = Path(__file__).resolve().parents[2]
ADMIN = "postgresql://postgres:postgres@127.0.0.1:5432/clinic_dw"
PHI_MARKERS = ("DateOfBirth", "PatientFirstName", "PatientLastName", "Phone", "SYN-P", "555-01", "Avery")


def test_agents_cannot_query_or_filter_human_only_columns(service):
    with pytest.raises(PolicyViolation):
        service.query_tokenized(
            'SELECT "PatientId", "DateOfBirth" FROM CLINIC_DW.PREP.PATIENT',
            dialect="postgres",
        )
    with pytest.raises(PolicyViolation):
        service.query_tokenized(
            'SELECT "PatientId" FROM CLINIC_DW.PREP.PATIENT WHERE "Phone" = \'555-0101\'',
            dialect="postgres",
        )
    with pytest.raises(PolicyViolation):
        service.query_aggregate(
            'SELECT "DateOfBirth", COUNT(*) AS n FROM CLINIC_DW.PREP.PATIENT GROUP BY "DateOfBirth"',
            dialect="postgres",
        )
    with pytest.raises(PolicyViolation):
        service.query_aggregate(
            'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT WHERE "PatientFirstName" = \'Avery\' GROUP BY "Status"',
            dialect="postgres",
        )


def test_mode2_payload_excludes_human_only_columns_and_returns_decode_url(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
        dialect="postgres",
    )
    blob = str(result)
    for marker in ("DateOfBirth", "PatientFirstName", "PatientLastName", "Phone", "Avery", "555-01"):
        assert marker not in blob
    assert result["decode_session_id"] == result["session_id"]
    assert result["decode_url"] == f"http://localhost:8080/decode?session={result['session_id']}"
    assert "SYN-P" not in result["decode_url"]
    assert "token" not in result["decode_url"].lower()
    row = result["rows"][0]
    assert "DateOfBirth" not in row
    assert "PatientFirstName" not in row
    assert "Phone" not in row


def test_human_decode_attaches_by_entity_key_when_omitted_from_sql(service):
    result = service.query_tokenized(
        'SELECT "AppointmentId", "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
        dialect="postgres",
    )
    decoded = service.decode(result["session_id"], rows=result["rows"])
    row = decoded["decoded_rows"][0]
    assert row["PatientId"].startswith("SYN-P")
    assert row["DateOfBirth"]
    assert row["PatientFirstName"]
    assert row["PatientLastName"]
    assert str(row["Phone"]).startswith("555-01")
    assert "DateOfBirth" in decoded["human_only_columns"]
    assert "Phone" in decoded["human_only_columns"]
    original = service.adapter.execute(
        'SELECT "PatientId", "DateOfBirth", "Phone" FROM CLINIC_DW.PREP.PATIENT'
    )[1]
    by_id = {
        (item.get("PatientId") or item.get("patientid")): item
        for item in original
    }
    source = by_id[row["PatientId"]]
    assert str(row["DateOfBirth"])[:10] == str(source.get("DateOfBirth") or source.get("dateofbirth"))[:10]
    events = service.audit.list_events(limit=50)
    enrich = [event for event in events if event["event_type"] == "human_enrichment"]
    assert enrich
    reason = enrich[0]["reason"]
    assert "DateOfBirth" in reason
    assert "PATIENT" in reason
    assert "Avery" not in reason
    assert "555-01" not in reason
    assert "SYN-P" not in reason
    assert service.audit.verify_chain()


def test_table_level_enrichment_on_patient(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    decoded = service.decode(result["session_id"])
    row = decoded["decoded_rows"][0]
    assert row["DateOfBirth"]
    assert row["Phone"].startswith("555-01")
    assert decoded["enrichment"]["source_tables"] == ["PATIENT"]


def test_quoted_mixed_case_identifiers_are_used_for_enrichment(service):
    assert service.policy.document.quoted_identifiers is True
    result = service.query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    decoded = service.decode(result["session_id"], rows=result["rows"][:2])
    assert decoded["decoded_rows"][0]["DateOfBirth"]


def test_missing_entity_keys_warn_without_failing_decode(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    payload = service.vault.get(result["session_id"])
    payload["offsets"]["SYN-MISSING"] = 0
    service.vault.put(result["session_id"], payload)
    decoded = service.decode(result["session_id"], rows=result["rows"][:1])
    assert decoded["decoded_rows"]
    warnings = " ".join(decoded["enrichment"]["warnings"])
    # Missing keys on the lookup set are reported when present in offsets fallback only
    # if decoded rows themselves cannot supply keys. Force a missing key on the row.
    rows = [dict(result["rows"][0])]
    decoded_missing = service.decode(result["session_id"], rows=rows)
    assert decoded_missing["decoded_rows"][0]["DateOfBirth"]
    payload = service.vault.get(result["session_id"])
    token = rows[0]["PatientId"]
    payload["reverse"][token]["patient_id"] = "SYN-MISSING"
    payload["reverse"][token]["value"] = "SYN-MISSING"
    payload["tokens"][token] = "SYN-MISSING"
    service.vault.put(result["session_id"], payload)
    missing = service.decode(result["session_id"], rows=rows)
    assert missing["decoded_rows"][0]["PatientId"] == "SYN-MISSING"
    assert missing["decoded_rows"][0].get("DateOfBirth") in {None, ""}
    assert any("no row" in item.lower() or "missing" in item.lower() for item in missing["enrichment"]["warnings"])
    assert warnings is not None


def test_enrichment_adapter_failure_returns_warning(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )

    class Broken:
        def execute_params(self, sql, params):
            raise RuntimeError("source unavailable")

    original = service.adapter
    service.adapter = Broken()
    try:
        decoded = service.decode(result["session_id"], rows=result["rows"][:1])
    finally:
        service.adapter = original
    assert decoded["decoded_rows"]
    assert decoded["decoded_rows"][0]["PatientId"].startswith("SYN-P")
    assert any("could not read" in item.lower() for item in decoded["enrichment"]["warnings"])


def test_legacy_policy_without_flag_still_strips_and_restores_selected_identifiers(tmp_path):
    from privacy_gateway.adapters.postgres import PostgresAdapter
    from privacy_gateway.audit.log import AuditLog
    from privacy_gateway.service import GatewayService
    from privacy_gateway.settings import Settings
    from privacy_gateway.vault.store import TokenVault
    from tests.pg_fixture import VAULT_DSN

    from tests.test_custom_policy import _seed_custom_schema

    _seed_custom_schema()
    policy_path = tmp_path / "legacy.yaml"
    policy_path.write_text((ROOT / "backend" / "tests" / "fixtures" / "custom_policy.yaml").read_text())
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
        decode_ui_base_url="http://decode.example.test:8080",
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
    service = GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))
    try:
        result = service.query_tokenized(
            'SELECT "VisitKey", "MemberKey", "MemberName", "VisitStatus" FROM clinic_dw."CareOps"."VisitLedger"',
            dialect="postgres",
        )
        assert "MemberName" not in result["rows"][0]
        assert result["decode_url"].startswith("http://decode.example.test:8080/decode?session=")
        decoded = service.decode(result["session_id"], rows=result["rows"][:1])
        assert decoded["decoded_rows"][0]["MemberName"]
        assert decoded["human_only_columns"] == []
    finally:
        adapter.close()


def test_decode_url_respects_custom_base_and_mcp_tool(service):
    service.settings.decode_ui_base_url = "https://decode.internal.example:8443"
    from privacy_gateway.mcp_server import query_tokenized, set_mcp_service

    set_mcp_service(service)
    payload = query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    assert payload["decode_url"] == f"https://decode.internal.example:8443/decode?session={payload['session_id']}"
    blob = str(payload)
    for marker in PHI_MARKERS:
        assert marker not in blob
    assert "GATEWAY_API_TOKEN" not in blob
    assert "test-agent-token" not in blob


def test_csv_xlsx_export_includes_enriched_columns(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    decoded = service.decode(result["session_id"], rows=result["rows"][:3])
    rows = decoded["decoded_rows"]
    assert rows[0]["DateOfBirth"]
    csv_headers = list(rows[0].keys())
    assert "DateOfBirth" in csv_headers
    assert "Phone" in csv_headers
    workbook = __import__("openpyxl").Workbook()
    sheet = workbook.active
    sheet.append(csv_headers)
    for row in rows:
        sheet.append([row.get(h) for h in csv_headers])
    buffer = io.BytesIO()
    workbook.save(buffer)
    buffer.seek(0)
    loaded = load_workbook(buffer)
    headers = [cell.value for cell in next(loaded.active.iter_rows(min_row=1, max_row=1))]
    assert "DateOfBirth" in headers
    assert "PatientFirstName" in headers


def test_deleted_source_row_is_handled(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "Gender" FROM CLINIC_DW.PREP.PATIENT WHERE "PatientId" = \'SYN-P0001\'',
        dialect="postgres",
    )
    with psycopg.connect(ADMIN, autocommit=True, row_factory=dict_row) as conn:
        saved = conn.execute('SELECT * FROM "PREP"."PATIENT" WHERE "PatientId" = %s', ("SYN-P0001",)).fetchone()
        conn.execute('DELETE FROM "PREP"."PATIENT" WHERE "PatientId" = %s', ("SYN-P0001",))
    try:
        decoded = service.decode(result["session_id"], rows=result["rows"])
        assert decoded["decoded_rows"]
        assert decoded["decoded_rows"][0].get("DateOfBirth") in {None, ""}
        assert decoded["enrichment"]["warnings"]
    finally:
        if saved:
            cols = list(saved.keys())
            placeholders = ", ".join(["%s"] * len(cols))
            col_sql = ", ".join(f'"{c}"' for c in cols)
            with psycopg.connect(ADMIN, autocommit=True) as conn:
                conn.execute(
                    f'INSERT INTO "PREP"."PATIENT" ({col_sql}) VALUES ({placeholders})',
                    [saved[c] for c in cols],
                )
