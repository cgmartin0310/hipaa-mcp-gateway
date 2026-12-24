"""Official MCP Python SDK server (Streamable HTTP + SSE)."""

from __future__ import annotations

import json
from typing import Any

from mcp.server import MCPServer

from privacy_gateway.errors import GatewayError
from privacy_gateway.service import GatewayService

mcp = MCPServer(
    "healthcare-ai-privacy-gateway",
    title="Healthcare AI Privacy Gateway",
    description="Fail-closed PHI gateway for aggregate and tokenized healthcare queries.",
    version="0.1.0",
)

_service: GatewayService | None = None


def set_mcp_service(service: GatewayService) -> None:
    global _service
    _service = service


def _svc() -> GatewayService:
    if _service is None:
        raise RuntimeError("Gateway service is not initialized")
    return _service


def _error(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, GatewayError):
        return exc.to_dict()
    from privacy_gateway.adapters.snowflake import map_snowflake_exception

    mapped = map_snowflake_exception(exc)
    if mapped is not None:
        return mapped.to_dict()
    return {"error": "INTERNAL_ERROR", "message": "An unexpected error occurred."}


@mcp.tool()
def list_allowed_schemas() -> dict[str, Any]:
    """List allowlisted schemas, tables, PHI flags, and k thresholds."""
    return _svc().list_schemas()


@mcp.tool()
def query_aggregate(sql: str, dialect: str = "postgres") -> dict[str, Any]:
    """Mode 1: run an approved aggregate SELECT. PHI tables are k-anonymized."""
    try:
        return _svc().query_aggregate(sql, dialect=dialect, actor="mcp")
    except Exception as exc:
        return _error(exc)


@mcp.tool()
def query_tokenized(sql: str, dialect: str = "postgres", session_id: str | None = None) -> dict[str, Any]:
    """Mode 2: run a row-level operational SELECT and return tokenized rows plus decode_session_id."""
    try:
        return _svc().query_tokenized(sql, dialect=dialect, session_id=session_id, actor="mcp")
    except Exception as exc:
        return _error(exc)


@mcp.resource("policy://active")
def policy_resource() -> str:
    """Fail-closed allowlist summary."""
    return json.dumps(_svc().list_schemas(), indent=2)
