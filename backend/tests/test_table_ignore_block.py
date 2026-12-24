"""Mocked table include/ignore and bulk-block coverage. No live warehouse connections."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from privacy_gateway.api import router, set_service
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings, get_settings
from privacy_gateway.vault.store import TokenVault

ROOT = Path(__file__).resolve().parents[2]


class FakeAdapter:
    dialect = "postgres"
    name = "fake"
    database = "CLINIC_DW"
    catalog_database = "CLINIC_DW"

    def __init__(self, schema: dict[str, list[tuple[str, str]]] | None = None) -> None:
        self.schema = schema or {}
        self.execute_calls: list[str] = []

    def introspect_schema(self, schema_name: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for table, columns in self.schema.items():
            for column, data_type in columns:
                rows.append(
                    {
                        "schema": schema_name,
                        "table": table,
                        "column": column,
                        "data_type": data_type,
                    }
                )
        return rows

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        self.execute_calls.append(sql)
        raise AssertionError("Mocked tests must fail closed before adapter execution")

    def execute_params(self, sql: str, params: tuple | list) -> tuple[list[str], list[dict[str, Any]]]:
        return self.execute(sql)

    def close(self) -> None:
        return None


def _copy_policy(tmp_path: Path) -> Path:
    dest = tmp_path / "policy.yaml"
    dest.write_text((ROOT / "config" / "example_policy.yaml").read_text(encoding="utf-8"), encoding="utf-8")
    return dest


def _service(tmp_path: Path, adapter: FakeAdapter | None = None) -> GatewayService:
    policy_path = _copy_policy(tmp_path)
    settings = Settings(
        policy_path=str(policy_path),
        database_adapter="postgres",
        postgres_dsn="postgresql://gateway:gateway@127.0.0.1:5432/clinic_dw",
        vault_backend="sqlite",
        vault_sqlite_path=str(tmp_path / "vault.sqlite"),
        vault_postgres_dsn="postgresql://gateway:gateway@127.0.0.1:5432/gateway_vault",
        audit_sqlite_path=str(tmp_path / "audit.sqlite"),
        vault_master_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        data_dir=str(tmp_path),
        gateway_api_token="test-agent-token",
        decode_ui_username="privacy.officer",
        decode_ui_password="test-decode-password",
        decode_ui_jwt_secret="test-jwt-secret",
    )
    policy = load_policy(policy_path)
    fake = adapter or FakeAdapter(
        {
            "APPOINTMENT": [("AppointmentId", "text"), ("PatientId", "text"), ("Status", "text")],
            "PATIENT": [("PatientId", "text"), ("Gender", "text")],
            "WAITLIST": [("WaitlistId", "text"), ("Status", "text"), ("Priority", "text")],
            "LEGACY_EXPORT": [("ExportId", "text"), ("PatientName", "text"), ("Notes", "text")],
            "LEGACY_APPOINTMENTS": [("AppointmentId", "text")],
        }
    )
    return GatewayService(settings, policy, fake, TokenVault(settings), AuditLog(settings))


def _schema_tables(service: GatewayService) -> set[str]:
    payload = service.list_schemas()
    return {str(item.get("table")) for item in payload.get("tables") or []}


def test_ignore_table_denies_and_scan_does_not_reenable(tmp_path):
    service = _service(tmp_path)
    try:
        waitlist = service.policy.get_table("WAITLIST")
        waitlist.column_classifications["Priority"].notes = "keep-priority-review"
        waitlist.column_classifications["Priority"].source = "human"
        service.classifications.ignore_table("WAITLIST", actor="privacy.officer", reason="Legacy waitlist extract")
        assert "WAITLIST" not in service.policy.document.allowed_tables
        denied = {(item.schema_name, item.table) for item in service.policy.document.denied_objects}
        assert ("PREP", "WAITLIST") in denied
        exported = service.classifications.export_yaml()["yaml"]
        assert "WAITLIST" in exported
        assert "denied_objects" in exported

        saved = service.classifications.apply(actor="privacy.officer")
        assert saved["saved"] is True
        reloaded = load_policy(service.classifications.policy_path)
        service.replace_policy(reloaded)
        assert "WAITLIST" not in _schema_tables(service)
        with pytest.raises(PolicyViolation):
            service.query_aggregate(
                'SELECT "Status", COUNT(*) AS n FROM CLINIC_DW.PREP.WAITLIST GROUP BY "Status"',
                dialect="postgres",
            )
        with pytest.raises(PolicyViolation):
            service.query_tokenized(
                'SELECT "WaitlistId", "Status" FROM CLINIC_DW.PREP.WAITLIST',
                dialect="postgres",
            )

        summary = service.scan_schema(sample_patterns=False, actor="privacy.officer")
        assert "WAITLIST" not in service.policy.document.allowed_tables
        inventory = service.classifications.inventory()
        ignored = [row for row in inventory["tables"] if row["table"] == "WAITLIST"]
        assert ignored and ignored[0]["status"] == "ignored"
        assert summary["scan"]["ignored_tables"]
        snapshot = service.classifications._find_ignored_snapshot("WAITLIST")
        assert snapshot is not None
        restored_notes = snapshot["table"]["column_classifications"]["Priority"]["notes"]
        assert restored_notes == "keep-priority-review"
    finally:
        service.adapter.close()


def test_reinclude_restores_preserved_classifications(tmp_path):
    service = _service(tmp_path)
    try:
        service.policy.get_table("WAITLIST").column_classifications["Priority"].notes = "restore-me"
        service.classifications.ignore_table("WAITLIST", actor="privacy.officer")
        service.classifications.apply(actor="privacy.officer")
        service.replace_policy(load_policy(service.classifications.policy_path))
        included = service.classifications.include_table("WAITLIST", actor="privacy.officer")
        assert included["status"] == "included"
        table = service.policy.get_table("WAITLIST")
        assert table.column_classifications["Priority"].notes == "restore-me"
        denied = [
            item
            for item in service.policy.document.denied_objects
            if item.table == "WAITLIST" and item.schema_name == "PREP"
        ]
        assert denied == []
        service.classifications.apply(actor="privacy.officer")
        service.replace_policy(load_policy(service.classifications.policy_path))
        assert "WAITLIST" in _schema_tables(service)
        assert service.policy.get_table("WAITLIST").column_classifications["Priority"].notes == "restore-me"
    finally:
        service.adapter.close()


def test_bulk_approve_skips_ignored_tables(tmp_path):
    service = _service(tmp_path)
    try:
        waitlist = service.policy.get_table("WAITLIST")
        waitlist.column_classifications["Status"].status = "needs_review"
        waitlist.column_classifications["Status"].confidence = 0.99
        waitlist.column_classifications["Status"].source = "auto"
        appointment = service.policy.get_table("APPOINTMENT")
        appointment.column_classifications["Status"].status = "needs_review"
        appointment.column_classifications["Status"].confidence = 0.99
        appointment.column_classifications["Status"].source = "auto"
        service.classifications.ignore_table("WAITLIST", actor="privacy.officer")
        result = service.classifications.approve_high_confidence(actor="privacy.officer", threshold=0.85)
        assert result["count"] >= 1
        assert appointment.column_classifications["Status"].status == "approved"
        snapshot = service.classifications._find_ignored_snapshot("WAITLIST")
        assert snapshot["table"]["column_classifications"]["Status"]["status"] == "needs_review"
        assert result["skipped_ignored"] >= 1
    finally:
        service.adapter.close()


def test_bulk_block_columns_and_table_fail_closed(tmp_path):
    service = _service(tmp_path)
    try:
        blocked = service.classifications.block_columns(
            actor="privacy.officer",
            items=[{"table": "APPOINTMENT", "column": "Status"}],
        )
        assert blocked["count"] == 1
        item = service.policy.get_table("APPOINTMENT").column_classifications["Status"]
        assert item.action == "block"
        assert item.status == "approved"
        assert item.source == "human"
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

        table_block = service.classifications.block_columns(
            actor="privacy.officer",
            table_name="WAITLIST",
        )
        assert table_block["count"] == len(service.policy.get_table("WAITLIST").columns)
        for column in service.policy.get_table("WAITLIST").columns:
            tagged = service.policy.get_table("WAITLIST").column_classifications[column]
            assert tagged.action == "block"
            assert tagged.status == "approved"
            assert tagged.source == "human"
        with pytest.raises(PolicyViolation):
            service.query_tokenized(
                'SELECT "WaitlistId" FROM CLINIC_DW.PREP.WAITLIST',
                dialect="postgres",
            )
        assert service.adapter.execute_calls == []
    finally:
        service.adapter.close()


def test_preexisting_denied_objects_stay_fail_closed(tmp_path):
    service = _service(tmp_path)
    try:
        assert service.policy.match_denied("CLINIC_DW", "PREP", "LEGACY_APPOINTMENTS") is not None
        assert "LEGACY_APPOINTMENTS" not in _schema_tables(service)
        with pytest.raises(PolicyViolation):
            service.policy.resolve_table("CLINIC_DW", "PREP", "LEGACY_APPOINTMENTS")
        service.scan_schema(sample_patterns=False, actor="privacy.officer")
        assert "LEGACY_APPOINTMENTS" not in service.policy.document.allowed_tables
        inventory = service.classifications.inventory()
        ignored = [row for row in inventory["tables"] if row["table"] == "LEGACY_APPOINTMENTS"]
        assert ignored and ignored[0]["status"] == "ignored"
        with pytest.raises(PolicyViolation):
            service.classifications.include_table("EMPLOYEES", actor="privacy.officer")
    finally:
        service.adapter.close()


def _auth_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    policy_path = _copy_policy(tmp_path)
    monkeypatch.setenv("POLICY_PATH", str(policy_path))
    monkeypatch.setenv("DATABASE_ADAPTER", "postgres")
    monkeypatch.setenv("POSTGRES_DSN", "postgresql://gateway:gateway@127.0.0.1:5432/clinic_dw")
    monkeypatch.setenv("VAULT_BACKEND", "sqlite")
    monkeypatch.setenv("VAULT_SQLITE_PATH", str(tmp_path / "vault.sqlite"))
    monkeypatch.setenv("AUDIT_SQLITE_PATH", str(tmp_path / "audit.sqlite"))
    monkeypatch.setenv("VAULT_MASTER_KEY", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    monkeypatch.setenv("DATA_DIR", str(tmp_path))
    monkeypatch.setenv("GATEWAY_API_TOKEN", "test-agent-token")
    monkeypatch.setenv("DECODE_UI_USERNAME", "privacy.officer")
    monkeypatch.setenv("DECODE_UI_PASSWORD", "test-decode-password")
    monkeypatch.setenv("DECODE_UI_JWT_SECRET", "test-jwt-secret")
    get_settings.cache_clear()
    service = _service(tmp_path)
    app = FastAPI()
    app.include_router(router)
    set_service(service)
    client = TestClient(app)
    client.service = service  # type: ignore[attr-defined]
    return client


def test_table_status_and_block_require_human_auth(tmp_path, monkeypatch):
    client = _auth_client(tmp_path, monkeypatch)
    try:
        unauth_status = client.post(
            "/api/v1/classification/tables/status",
            json={"table": "WAITLIST", "status": "ignored"},
        )
        unauth_toggle = client.post(
            "/api/v1/classification/tables/toggle",
            json={"table": "WAITLIST", "status": "ignored"},
        )
        unauth_block = client.post(
            "/api/v1/classification/block",
            json={"items": [{"table": "APPOINTMENT", "column": "Status"}]},
        )
        assert unauth_status.status_code == 401
        assert unauth_toggle.status_code == 401
        assert unauth_block.status_code == 401

        agent = {"Authorization": "Bearer test-agent-token"}
        assert client.post(
            "/api/v1/classification/tables/status",
            headers=agent,
            json={"table": "WAITLIST", "status": "ignored"},
        ).status_code == 403
        assert client.post(
            "/api/v1/classification/block",
            headers=agent,
            json={"table": "WAITLIST"},
        ).status_code == 403

        login = client.post(
            "/api/v1/auth/login",
            json={"username": "privacy.officer", "password": "test-decode-password"},
        )
        assert login.status_code == 200
        headers = {"Authorization": f"Bearer {login.json()['token']}"}
        ignored = client.post(
            "/api/v1/classification/tables/status",
            headers=headers,
            json={"table": "WAITLIST", "status": "ignored", "reason": "Hide legacy waitlist"},
        )
        assert ignored.status_code == 200, ignored.text
        assert ignored.json()["status"] == "ignored"
        blocked = client.post(
            "/api/v1/classification/block",
            headers=headers,
            json={"items": [{"table": "APPOINTMENT", "column": "ClinicId"}]},
        )
        assert blocked.status_code == 200, blocked.text
        assert blocked.json()["blocked"][0]["action"] == "block"
        assert blocked.json()["blocked"][0]["status"] == "approved"
        assert blocked.json()["blocked"][0]["source"] == "human"
    finally:
        client.service.adapter.close()  # type: ignore[attr-defined]
        get_settings.cache_clear()
        os.environ.pop("DECODE_UI_PASSWORD", None)
