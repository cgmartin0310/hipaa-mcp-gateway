"""FastAPI application mounting REST, Streamable HTTP MCP, and SSE MCP."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from mcp.server.transport_security import TransportSecuritySettings

from privacy_gateway.adapters.factory import create_adapter
from privacy_gateway.api import router, set_service
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.auth import McpAuthMiddleware
from privacy_gateway.errors import GatewayError
from privacy_gateway.mcp_server import mcp, set_mcp_service
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.runtime import apply_startup_policy, prepare_runtime
from privacy_gateway.settings import get_settings
from privacy_gateway.vault.store import TokenVault

settings = get_settings()

_security = TransportSecuritySettings(
    enable_dns_rebinding_protection=True,
    allowed_hosts=settings.mcp_host_list or ["localhost:*", "127.0.0.1:*"],
    allowed_origins=settings.mcp_origin_list or ["http://localhost:*", "http://127.0.0.1:*"],
)

streamable_app = mcp.streamable_http_app(
    streamable_http_path="/mcp",
    stateless_http=True,
    json_response=True,
    transport_security=_security,
    host="0.0.0.0",
)
sse_app = mcp.sse_app(
    sse_path="/sse",
    message_path="/messages/",
    transport_security=_security,
    host="0.0.0.0",
)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    policy_path = prepare_runtime(settings)
    policy = apply_startup_policy(settings, load_policy(policy_path), policy_path)
    adapter = create_adapter(settings, policy)
    vault = TokenVault(settings)
    audit = AuditLog(settings)
    from privacy_gateway.service import GatewayService

    service = GatewayService(settings, policy, adapter, vault, audit)
    service.restore_active_datasource()
    set_service(service)
    set_mcp_service(service)
    app.state.service = service
    async with AsyncExitStack() as stack:
        await stack.enter_async_context(mcp.session_manager.run())
        yield
    service.adapter.close()


app = FastAPI(
    title="Healthcare AI Privacy Gateway",
    version="0.1.0",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list or ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Mcp-Session-Id"],
)
app.add_middleware(McpAuthMiddleware, settings=settings)
app.include_router(router)


@app.exception_handler(GatewayError)
async def gateway_error_handler(request: Request, exc: GatewayError) -> JSONResponse:
    return JSONResponse(status_code=exc.http_status, content=exc.to_dict())


@app.exception_handler(Exception)
async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
    from privacy_gateway.adapters.snowflake import map_snowflake_exception

    mapped = map_snowflake_exception(exc)
    if mapped is not None:
        return JSONResponse(status_code=mapped.http_status, content=mapped.to_dict())
    return JSONResponse(
        status_code=500,
        content={"error": "INTERNAL_ERROR", "message": "An unexpected error occurred."},
    )


# Mount MCP transports last so REST routes win.
app.mount("/mcp-sse", sse_app)
app.mount("/", streamable_app)
