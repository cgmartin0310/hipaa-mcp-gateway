"""MVP bearer / password auth. Swap for SSO by replacing these helpers."""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

from fastapi import Header, HTTPException, Request

from privacy_gateway.settings import Settings, get_settings


def _sign(secret: str, payload: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def issue_ui_token(settings: Settings, username: str) -> str:
    exp = int(time.time()) + 12 * 3600
    payload = f"{username}:{exp}"
    return f"{payload}:{_sign(settings.decode_ui_jwt_secret, payload)}"


def verify_ui_token(settings: Settings, token: str) -> str | None:
    try:
        username, exp, signature = token.rsplit(":", 2)
        payload = f"{username}:{exp}"
        if not hmac.compare_digest(signature, _sign(settings.decode_ui_jwt_secret, payload)):
            return None
        if int(exp) < int(time.time()):
            return None
        return username
    except Exception:
        return None


def _tokens_equal(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    return hmac.compare_digest(left, right)


def extract_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() != "bearer" or not value:
        return None
    return value.strip()


def require_agent(authorization: str | None = Header(default=None)) -> str:
    settings = get_settings()
    token = extract_bearer(authorization)
    if token and _tokens_equal(token, settings.gateway_api_token):
        return "agent"
    raise HTTPException(status_code=401, detail={"error": "UNAUTHORIZED", "message": "Agent bearer token required"})


def require_human_only(authorization: str | None = Header(default=None)) -> str:
    actor = require_human(authorization)
    if actor == "agent":
        raise HTTPException(
            status_code=403,
            detail={"error": "FORBIDDEN", "message": "Human Decode UI login required"},
        )
    return actor


def require_human(authorization: str | None = Header(default=None)) -> str:
    settings = get_settings()
    token = extract_bearer(authorization)
    if not token:
        raise HTTPException(status_code=401, detail={"error": "UNAUTHORIZED", "message": "Login required"})
    if _tokens_equal(token, settings.gateway_api_token):
        return "agent"
    username = verify_ui_token(settings, token)
    if username:
        return username
    raise HTTPException(status_code=401, detail={"error": "UNAUTHORIZED", "message": "Invalid session"})


def login(username: str, password: str) -> dict[str, Any]:
    settings = get_settings()
    if _tokens_equal(username, settings.decode_ui_username) and _tokens_equal(
        password, settings.decode_ui_password
    ):
        return {
            "token": issue_ui_token(settings, username),
            "username": username,
            "token_type": "bearer",
        }
    raise HTTPException(status_code=401, detail={"error": "UNAUTHORIZED", "message": "Invalid credentials"})


class McpAuthMiddleware:
    """FastAPI dependencies do not run for mounted MCP apps."""

    def __init__(self, app, settings: Settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            path = scope.get("path", "")
            if (
                path.startswith("/mcp")
                or path.startswith("/sse")
                or path.startswith("/messages")
                or path.startswith("/mcp-sse")
            ):
                headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
                token = extract_bearer(headers.get("authorization"))
                if not token or not _tokens_equal(token, self.settings.gateway_api_token):
                    body = b'{"error":"UNAUTHORIZED","message":"Agent bearer token required"}'
                    await send(
                        {
                            "type": "http.response.start",
                            "status": 401,
                            "headers": [(b"content-type", b"application/json")],
                        }
                    )
                    await send({"type": "http.response.body", "body": body})
                    return
        await self.app(scope, receive, send)
