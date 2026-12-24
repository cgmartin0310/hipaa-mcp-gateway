"""Parse, validate, and mask PostgreSQL connection settings. Never log secrets."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlparse

from privacy_gateway.errors import GatewayError

ALLOWED_SCHEMES = {"postgresql", "postgres"}
ALLOWED_SSLMODES = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}
_PASSWORD_IN_URL = re.compile(r"((?:postgres(?:ql)?://)[^:/?#\s]+:)([^@/\s]+)(@)", re.IGNORECASE)
_DSN_IN_TEXT = re.compile(r"postgres(?:ql)?://[^\s]+", re.IGNORECASE)


@dataclass
class ConnectionSpec:
    host: str
    port: int
    database: str
    username: str
    password: str = ""
    sslmode: str = "prefer"
    name: str = ""

    def masked(self) -> dict[str, Any]:
        return {
            "name": self.name or self.database,
            "host": self.host,
            "port": self.port,
            "database": self.database,
            "username": self.username,
            "sslmode": self.sslmode,
        }

    def to_dsn(self) -> str:
        user = quote(self.username, safe="")
        auth = user
        if self.password:
            auth = f"{user}:{quote(self.password, safe='')}"
        database = quote(self.database, safe="")
        query = f"?sslmode={quote(self.sslmode, safe='')}" if self.sslmode else ""
        return f"postgresql://{auth}@{self.host}:{int(self.port)}/{database}{query}"


def parse_connection(payload: dict[str, Any]) -> ConnectionSpec:
    dsn = (payload.get("dsn") or payload.get("url") or "").strip()
    if dsn:
        spec = parse_dsn(dsn)
    else:
        spec = _from_fields(payload)
    if payload.get("name"):
        spec.name = str(payload["name"]).strip()
    if payload.get("sslmode") and not dsn:
        spec.sslmode = _normalize_sslmode(str(payload["sslmode"]))
    return spec


def parse_dsn(dsn: str) -> ConnectionSpec:
    raw = dsn.strip()
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise GatewayError(
            "INVALID_DSN",
            "Use a postgresql:// or postgres:// URL. Other database schemes are not supported.",
            http_status=400,
        )
    if not parsed.hostname:
        raise GatewayError("INVALID_DSN", "The Postgres URL is missing a host.", http_status=400)
    database = unquote((parsed.path or "").lstrip("/"))
    if not database:
        raise GatewayError("INVALID_DSN", "The Postgres URL is missing a database name.", http_status=400)
    username = unquote(parsed.username or "")
    if not username:
        raise GatewayError("INVALID_DSN", "The Postgres URL is missing a username.", http_status=400)
    query = parse_qs(parsed.query or "")
    sslmode = _normalize_sslmode((query.get("sslmode") or ["prefer"])[0])
    return ConnectionSpec(
        host=parsed.hostname,
        port=int(parsed.port or 5432),
        database=database,
        username=username,
        password=unquote(parsed.password or ""),
        sslmode=sslmode,
        name=database,
    )


def spec_from_dsn_masked(dsn: str) -> dict[str, Any]:
    spec = parse_dsn(dsn)
    return spec.masked()


def scrub_secrets(text: str | None, secrets: list[str] | None = None) -> str:
    if not text:
        return ""
    cleaned = str(text)
    for secret in secrets or []:
        if secret:
            cleaned = cleaned.replace(secret, "***")
            encoded = quote(secret, safe="")
            if encoded != secret:
                cleaned = cleaned.replace(encoded, "***")
    cleaned = _PASSWORD_IN_URL.sub(r"\1***\3", cleaned)
    cleaned = _DSN_IN_TEXT.sub(_mask_dsn_match, cleaned)
    from privacy_gateway.datasource.snowflake import scrub_snowflake_secrets

    return scrub_snowflake_secrets(cleaned, secrets)


def _mask_dsn_match(match: re.Match[str]) -> str:
    value = match.group(0)
    try:
        spec = parse_dsn(value)
        return (
            f"postgresql://{spec.username}:***@{spec.host}:{spec.port}/{spec.database}"
        )
    except Exception:
        return "postgresql://***"


def _from_fields(payload: dict[str, Any]) -> ConnectionSpec:
    host = str(payload.get("host") or "").strip()
    database = str(payload.get("database") or "").strip()
    username = str(payload.get("username") or payload.get("user") or "").strip()
    password = str(payload.get("password") or "")
    if not host or not database or not username:
        raise GatewayError(
            "INVALID_CONNECTION",
            "Host, database, and username are required. Or paste a postgresql:// URL.",
            http_status=400,
        )
    try:
        port = int(payload.get("port") or 5432)
    except (TypeError, ValueError) as exc:
        raise GatewayError("INVALID_CONNECTION", "Port must be a number.", http_status=400) from exc
    if port < 1 or port > 65535:
        raise GatewayError("INVALID_CONNECTION", "Port must be between 1 and 65535.", http_status=400)
    return ConnectionSpec(
        host=host,
        port=port,
        database=database,
        username=username,
        password=password,
        sslmode=_normalize_sslmode(str(payload.get("sslmode") or "prefer")),
        name=str(payload.get("name") or database).strip(),
    )


def _normalize_sslmode(value: str) -> str:
    mode = (value or "prefer").strip().lower()
    if mode not in ALLOWED_SSLMODES:
        raise GatewayError(
            "INVALID_CONNECTION",
            "sslmode must be disable, allow, prefer, require, verify-ca, or verify-full.",
            http_status=400,
        )
    return mode
