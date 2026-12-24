"""REST API for agents and the Human Decode UI."""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from openpyxl import Workbook
from pydantic import BaseModel, Field

from privacy_gateway.auth import login, require_agent, require_human, require_human_only
from privacy_gateway.errors import GatewayError
from privacy_gateway.service import GatewayService

router = APIRouter()
_service: GatewayService | None = None


def set_service(service: GatewayService) -> None:
    global _service
    _service = service


def get_service() -> GatewayService:
    if _service is None:
        raise HTTPException(status_code=503, detail="Gateway is starting")
    return _service


class LoginBody(BaseModel):
    username: str
    password: str


class QueryBody(BaseModel):
    sql: str
    dialect: str | None = None
    session_id: str | None = None


class DecodeBody(BaseModel):
    session_id: str
    text: str | None = None
    rows: list[dict[str, Any]] | None = None


class ExportBody(BaseModel):
    session_id: str
    rows: list[dict[str, Any]] = Field(default_factory=list)
    text: str | None = None
    format: str = "csv"


class ScanBody(BaseModel):
    sample_patterns: bool = False
    schemas: list[str] | None = None


class DatasourceBody(BaseModel):
    kind: str | None = None
    dsn: str | None = None
    url: str | None = None
    name: str | None = None
    host: str | None = None
    port: int | None = 5432
    database: str | None = None
    username: str | None = None
    user: str | None = None
    password: str | None = None
    sslmode: str | None = "prefer"
    account: str | None = None
    role: str | None = None
    warehouse: str | None = None
    schema_name: str | None = Field(default=None, alias="schema")
    auth_method: str | None = None
    token: str | None = None
    pat: str | None = None
    private_key_pem: str | None = None
    private_key_passphrase: str | None = None
    schemas: list[str] = Field(default_factory=list)
    sample_patterns: bool = False
    scan: bool = True

    model_config = {"populate_by_name": True}


class ReadonlySqlBody(BaseModel):
    kind: str | None = None
    database: str
    schemas: list[str] = Field(default_factory=list)
    role_name: str = "gateway_reader"
    tables: list[str] = Field(default_factory=list)
    warehouse: str | None = None
    svc_user: str | None = None
    user: str | None = None
    rsa_public_key: str | None = None


class ColumnPatchBody(BaseModel):
    hipaa: bool | None = None
    safe_harbor: int | None = None
    action: str | None = None
    notes: str | None = None
    rationale: str | None = None
    risk_class: str | None = None
    status: str | None = None
    approve: bool = False
    attach_on_human_decode: bool | None = None


class ApproveItem(BaseModel):
    table: str
    column: str


class ApproveBody(BaseModel):
    items: list[ApproveItem] = Field(default_factory=list)
    high_confidence: bool = False
    threshold: float = 0.85


class TableStatusBody(BaseModel):
    table: str
    status: str
    reason: str | None = None


class BlockBody(BaseModel):
    items: list[ApproveItem] = Field(default_factory=list)
    table: str | None = None
    remaining_unapproved: bool = False
    previous: list[dict[str, Any]] = Field(default_factory=list)


def _raise(exc: GatewayError) -> None:
    raise HTTPException(status_code=exc.http_status, detail=exc.to_dict()) from exc


@router.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "healthcare-ai-privacy-gateway"}


@router.post("/api/v1/auth/login")
def auth_login(body: LoginBody) -> dict[str, Any]:
    return login(body.username, body.password)


@router.get("/api/v1/schemas")
def schemas(actor: str = Depends(require_human)) -> dict[str, Any]:
    return get_service().list_schemas()


@router.post("/api/v1/query/aggregate")
def query_aggregate(body: QueryBody, actor: str = Depends(require_agent)) -> dict[str, Any]:
    try:
        return get_service().query_aggregate(body.sql, dialect=body.dialect, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/query/tokenized")
def query_tokenized(body: QueryBody, actor: str = Depends(require_agent)) -> dict[str, Any]:
    try:
        return get_service().query_tokenized(
            body.sql, dialect=body.dialect, session_id=body.session_id, actor=actor
        )
    except GatewayError as exc:
        _raise(exc)
        raise


@router.get("/api/v1/sessions")
def list_sessions(actor: str = Depends(require_human)) -> dict[str, Any]:
    return {"sessions": get_service().vault.list_sessions()}


@router.get("/api/v1/sessions/{session_id}")
def get_session(session_id: str, actor: str = Depends(require_human)) -> dict[str, Any]:
    try:
        payload = get_service().vault.get(session_id)
    except GatewayError as exc:
        _raise(exc)
        raise
    return {
        "session_id": session_id,
        "table": payload.get("table"),
        "token_count": len(payload.get("tokens", {})),
        "patient_count": len(payload.get("offsets", {})),
        "tokens": sorted(payload.get("tokens", {}).keys()),
    }


@router.get("/api/v1/connect")
def connect_info(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    return get_service().connect_info()


@router.post("/api/v1/decode")
def decode(body: DecodeBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().decode(body.session_id, text=body.text, rows=body.rows, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/export")
def export_decoded(body: ExportBody, actor: str = Depends(require_human_only)):
    service = get_service()
    try:
        decoded = service.decode(body.session_id, text=body.text, rows=body.rows, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise
    rows = decoded.get("decoded_rows") or []
    if not rows and decoded.get("decoded_text"):
        rows = [{"decoded_text": decoded["decoded_text"]}]
    service.export_event(body.session_id, body.format, actor)
    if body.format == "xlsx":
        workbook = Workbook()
        sheet = workbook.active
        sheet.title = "decoded"
        if rows:
            headers = list(rows[0].keys())
            sheet.append(headers)
            for row in rows:
                sheet.append([row.get(h) for h in headers])
        buffer = io.BytesIO()
        workbook.save(buffer)
        buffer.seek(0)
        return StreamingResponse(
            buffer,
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": "attachment; filename=decoded.xlsx"},
        )
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
    return StreamingResponse(
        iter([buffer.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=decoded.csv"},
    )


@router.get("/api/v1/audit")
def audit_log(actor: str = Depends(require_human), limit: int = 200) -> dict[str, Any]:
    service = get_service()
    return {"events": service.audit.list_events(limit=limit), "chain_valid": service.audit.verify_chain()}


@router.get("/api/v1/kpis")
def kpis(actor: str = Depends(require_human)) -> dict[str, Any]:
    service = get_service()
    events = service.audit.list_events(limit=1000)
    sessions = service.vault.list_sessions()
    blocked = sum(1 for e in events if e.get("decision") == "blocked")
    allowed = sum(1 for e in events if e.get("decision") in {"allowed", "rewritten"})
    return {
        "active_sessions": len(sessions),
        "audit_events": len(events),
        "blocked_queries": blocked,
        "allowed_queries": allowed,
        "adapter": service.adapter.name,
        "default_k": service.policy.default_k,
    }


# Playground uses the same agent token from the authenticated UI session.
@router.post("/api/v1/playground/aggregate")
def playground_aggregate(body: QueryBody, actor: str = Depends(require_human)) -> dict[str, Any]:
    try:
        return get_service().query_aggregate(body.sql, dialect=body.dialect, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/playground/tokenized")
def playground_tokenized(body: QueryBody, actor: str = Depends(require_human)) -> dict[str, Any]:
    try:
        return get_service().query_tokenized(
            body.sql, dialect=body.dialect, session_id=body.session_id, actor=actor
        )
    except GatewayError as exc:
        _raise(exc)
        raise


@router.get("/api/v1/classification/identifiers")
def classification_identifiers(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    return get_service().classifications.identifiers()


@router.get("/api/v1/classification/inventory")
def classification_inventory(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    return get_service().classifications.inventory()


@router.post("/api/v1/classification/scan")
def classification_scan(body: ScanBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().scan_schema(
            sample_patterns=body.sample_patterns,
            schemas=body.schemas,
            actor=actor,
        )
    except GatewayError as exc:
        _raise(exc)
        raise


@router.patch("/api/v1/classification/columns/{table_name}/{column_name}")
def classification_update_column(
    table_name: str,
    column_name: str,
    body: ColumnPatchBody,
    actor: str = Depends(require_human_only),
) -> dict[str, Any]:
    service = get_service()
    try:
        updated = service.classifications.update_column(
            table_name,
            column_name,
            body.model_dump(exclude_unset=True),
            actor=actor,
            approve=body.approve,
        )
        service.replace_policy(service.policy)
        service.audit.append(
            event_type="classification_edit",
            actor=actor,
            decision="allowed",
            reason=(
                f"Updated {table_name}.{column_name} "
                f"hipaa={updated['hipaa']} safe_harbor={updated['safe_harbor']} "
                f"action={updated['action']} status={updated['status']} "
                f"attach_on_human_decode={updated.get('attach_on_human_decode')}"
            ),
        )
        return updated
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/classification/tables/status")
@router.post("/api/v1/classification/tables/toggle")
def classification_table_status(body: TableStatusBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    service = get_service()
    try:
        result = service.classifications.set_table_status(
            body.table,
            body.status,
            actor=actor,
            reason=body.reason,
        )
        service.replace_policy(service.policy)
        service.audit.append(
            event_type="classification_table_status",
            actor=actor,
            decision="allowed",
            reason=(
                f"Set table {result.get('schema')}.{result.get('table')} "
                f"status={result.get('status')} reason={result.get('reason') or ''}"
            ),
        )
        return result
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/classification/block")
def classification_block(body: BlockBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    service = get_service()
    try:
        result = service.classifications.block_columns(
            actor=actor,
            items=[item.model_dump() for item in body.items],
            table_name=body.table,
            remaining_unapproved=body.remaining_unapproved,
        )
        service.replace_policy(service.policy)
        service.audit.append(
            event_type="classification_block",
            actor=actor,
            decision="allowed",
            reason=f"Blocked {result['count']} column classifications.",
        )
        return result
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/classification/block/undo")
def classification_block_undo(body: BlockBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    service = get_service()
    try:
        result = service.classifications.restore_columns(body.previous, actor=actor)
        service.replace_policy(service.policy)
        service.audit.append(
            event_type="classification_block_undo",
            actor=actor,
            decision="allowed",
            reason=f"Restored {result['count']} column classifications after bulk-block.",
        )
        return result
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/classification/approve")
def classification_approve(body: ApproveBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    service = get_service()
    try:
        if body.high_confidence:
            result = service.classifications.approve_high_confidence(actor=actor, threshold=body.threshold)
        else:
            result = service.classifications.approve(
                [item.model_dump() for item in body.items],
                actor=actor,
            )
        service.replace_policy(service.policy)
        service.audit.append(
            event_type="classification_approve",
            actor=actor,
            decision="allowed",
            reason=f"Approved {result['count']} column classifications.",
        )
        return result
    except GatewayError as exc:
        _raise(exc)
        raise


@router.get("/api/v1/classification/export")
def classification_export(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    service = get_service()
    exported = service.classifications.export_yaml()
    service.audit.append(
        event_type="classification_export",
        actor=actor,
        decision="allowed",
        reason="Exported classification policy YAML and diff.",
    )
    return exported


@router.post("/api/v1/classification/apply")
def classification_apply(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    service = get_service()
    try:
        result = service.classifications.apply(actor=actor)
        from privacy_gateway.policy.loader import load_policy

        service.replace_policy(load_policy(service.settings.resolve_path(service.settings.policy_path)))
        service.audit.append(
            event_type="classification_apply",
            actor=actor,
            decision="allowed",
            reason="Saved updated policy YAML and reloaded in-memory policy.",
        )
        return result
    except GatewayError as exc:
        _raise(exc)
        raise


@router.get("/api/v1/datasource")
def datasource_status(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    return get_service().datasource_status()


@router.post("/api/v1/datasource/test")
def datasource_test(body: DatasourceBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().test_datasource(body.model_dump(by_alias=True), actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/datasource/test-active")
def datasource_test_active(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().test_active_datasource(actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/datasource/sql")
def datasource_sql(body: ReadonlySqlBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().generate_datasource_sql(body.model_dump(), actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/datasource/activate")
def datasource_activate(body: DatasourceBody, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().activate_datasource(body.model_dump(by_alias=True), actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/datasource/default")
def datasource_default(actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().use_default_datasource(actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/datasource/{connection_id}/activate")
def datasource_activate_saved(connection_id: str, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().activate_saved_datasource(connection_id, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.delete("/api/v1/datasource/{connection_id}")
def datasource_delete(connection_id: str, actor: str = Depends(require_human_only)) -> dict[str, Any]:
    try:
        return get_service().delete_datasource(connection_id, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise

