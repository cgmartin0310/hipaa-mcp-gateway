"""REST API for agents and the Human Decode UI."""

from __future__ import annotations

import csv
import io
from typing import Any

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from openpyxl import Workbook
from pydantic import BaseModel, Field

from privacy_gateway.auth import login, require_agent, require_human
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


@router.post("/api/v1/decode")
def decode(body: DecodeBody, actor: str = Depends(require_human)) -> dict[str, Any]:
    try:
        return get_service().decode(body.session_id, text=body.text, rows=body.rows, actor=actor)
    except GatewayError as exc:
        _raise(exc)
        raise


@router.post("/api/v1/export")
def export_decoded(body: ExportBody, actor: str = Depends(require_human)):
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
