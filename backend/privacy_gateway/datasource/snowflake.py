"""Parse, mask, probe, and scrub Snowflake connection settings. Never log secrets."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from privacy_gateway.adapters.snowflake import (
    SnowflakeAdapter,
    bound_statement_timeout_s,
    privilege_is_write,
    quote_ident,
)
from privacy_gateway.errors import GatewayError

_PEM_BLOCK = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    re.DOTALL,
)
_PAT_LIKE = re.compile(r"\b(?:pat|token)[=: ]+[A-Za-z0-9._\-]{8,}", re.IGNORECASE)
HIGH_PRIVILEGE_ROLES = {
    "ACCOUNTADMIN",
    "SECURITYADMIN",
    "ORGADMIN",
    "SYSADMIN",
    "USERADMIN",
}


def is_high_privilege_role(role: str | None) -> bool:
    return (role or "").strip().upper() in HIGH_PRIVILEGE_ROLES


def snowflake_status_readonly(role: str | None, stored: bool | None = None) -> bool | None:
    """Status-page privilege without a live grant inspection.

    High-privilege roles are never treated as read-only. A stored True/False is
    kept only when a prior probe confirmed it. Otherwise the status is unverified.
    """
    if is_high_privilege_role(role):
        return False
    if stored is True:
        return True
    if stored is False:
        return False
    return None


@dataclass
class SnowflakeSpec:
    account: str
    user: str
    warehouse: str = ""
    database: str = ""
    schema: str = ""
    role: str = ""
    auth_method: str = "key_pair"
    private_key_pem: str = ""
    private_key_passphrase: str = ""
    token: str = ""
    password: str = ""
    name: str = ""
    schemas: list[str] = field(default_factory=list)

    def secrets(self) -> list[str]:
        return [
            value
            for value in (
                self.private_key_pem,
                self.private_key_passphrase,
                self.token,
                self.password,
            )
            if value
        ]

    def masked(self) -> dict[str, Any]:
        return {
            "kind": "snowflake",
            "name": self.name or self.database or self.account,
            "account": self.account,
            "host": self.account,
            "port": 443,
            "user": self.user,
            "username": self.user,
            "role": self.role,
            "warehouse": self.warehouse,
            "database": self.database,
            "schema": self.schema,
            "auth_method": self.auth_method,
        }

    def to_secret_payload(self) -> dict[str, Any]:
        return {
            "kind": "snowflake",
            "account": self.account,
            "user": self.user,
            "warehouse": self.warehouse,
            "database": self.database,
            "schema": self.schema,
            "role": self.role,
            "auth_method": self.auth_method,
            "private_key_pem": self.private_key_pem,
            "private_key_passphrase": self.private_key_passphrase,
            "token": self.token,
            "password": self.password,
            "name": self.name,
        }

    def to_adapter(self, *, statement_timeout_s: int = 15, quoted_identifiers: bool = True) -> SnowflakeAdapter:
        return SnowflakeAdapter(
            account=self.account,
            user=self.user,
            warehouse=self.warehouse,
            database=self.database,
            schema=self.schema,
            role=self.role,
            auth_method=self.auth_method,
            private_key_pem=self.private_key_pem,
            private_key_passphrase=self.private_key_passphrase,
            token=self.token,
            password=self.password,
            statement_timeout_s=statement_timeout_s,
            quoted_identifiers=quoted_identifiers,
            catalog_database=self.database,
        )


def parse_snowflake_connection(payload: dict[str, Any]) -> SnowflakeSpec:
    account = str(payload.get("account") or payload.get("host") or "").strip()
    user = str(payload.get("user") or payload.get("username") or "").strip()
    warehouse = str(payload.get("warehouse") or "").strip()
    database = str(payload.get("database") or "").strip()
    schema = str(payload.get("schema") or payload.get("schema_name") or "").strip()
    role = str(payload.get("role") or "").strip()
    auth_method = str(payload.get("auth_method") or "key_pair").strip().lower()
    if auth_method in {"keypair", "rsa", "jwt", "key-pair"}:
        auth_method = "key_pair"
    if auth_method in {"pat", "token", "programmatic_access_token"}:
        auth_method = "pat"
    private_key_pem = str(payload.get("private_key_pem") or payload.get("private_key") or "")
    passphrase = str(payload.get("private_key_passphrase") or payload.get("passphrase") or "")
    token = str(payload.get("token") or payload.get("pat") or "")
    password = str(payload.get("password") or "")
    if not account or not user:
        raise GatewayError(
            "INVALID_CONNECTION",
            "Account identifier and user are required for a Snowflake connection.",
            http_status=400,
        )
    if not database:
        raise GatewayError("INVALID_CONNECTION", "Database is required for a Snowflake connection.", http_status=400)
    if auth_method == "key_pair" and not private_key_pem.strip():
        raise GatewayError(
            "INVALID_CONNECTION",
            "Paste a private key PEM for RSA key-pair authentication.",
            http_status=400,
        )
    if auth_method == "pat" and not token.strip():
        raise GatewayError(
            "INVALID_CONNECTION",
            "Paste a programmatic access token for PAT authentication.",
            http_status=400,
        )
    if auth_method == "password" and not password:
        raise GatewayError(
            "INVALID_CONNECTION",
            "Password auth is discouraged. Prefer RSA key-pair or a programmatic access token.",
            http_status=400,
        )
    if auth_method not in {"key_pair", "pat", "password"}:
        raise GatewayError(
            "INVALID_CONNECTION",
            "auth_method must be key_pair or pat.",
            http_status=400,
        )
    schemas = [str(item).strip() for item in (payload.get("schemas") or []) if str(item).strip()]
    if schema and schema not in schemas:
        schemas = [schema, *schemas]
    return SnowflakeSpec(
        account=account,
        user=user,
        warehouse=warehouse,
        database=database,
        schema=schema or (schemas[0] if schemas else ""),
        role=role,
        auth_method=auth_method,
        private_key_pem=private_key_pem,
        private_key_passphrase=passphrase,
        token=token,
        password=password,
        name=str(payload.get("name") or database or account).strip(),
        schemas=schemas,
    )


def spec_from_secret_payload(payload: dict[str, Any]) -> SnowflakeSpec:
    return parse_snowflake_connection(payload)


def scrub_snowflake_secrets(text: str | None, secrets: list[str] | None = None) -> str:
    if not text:
        return ""
    cleaned = str(text)
    for secret in secrets or []:
        if secret:
            cleaned = cleaned.replace(secret, "***")
    cleaned = _PEM_BLOCK.sub("***", cleaned)
    cleaned = _PAT_LIKE.sub("***", cleaned)
    return cleaned


def test_snowflake_connection(
    spec: SnowflakeSpec,
    *,
    statement_timeout_s: int = 15,
    connect_timeout: int = 8,
) -> dict[str, Any]:
    secrets = spec.secrets()
    adapter = spec.to_adapter(statement_timeout_s=bound_statement_timeout_s(statement_timeout_s))
    adapter.connect_timeout = connect_timeout
    try:
        conn = adapter._connect()
    except GatewayError as exc:
        hint = ""
        if isinstance(exc.details, dict):
            hint = str(exc.details.get("hint") or "")
        raise _friendly_error(RuntimeError(hint or exc.message), secrets) from None
    except Exception as exc:
        raise _friendly_error(exc, secrets) from None

    try:
        from snowflake.connector import DictCursor

        with conn.cursor(DictCursor) as cur:
            adapter._apply_session(cur)
            cur.execute(
                """
                SELECT CURRENT_VERSION() AS version,
                       CURRENT_USER() AS username,
                       CURRENT_ROLE() AS role,
                       CURRENT_WAREHOUSE() AS warehouse,
                       CURRENT_DATABASE() AS database,
                       CURRENT_SCHEMA() AS schema
                """
            )
            ident = _normalize_row(cur.fetchone() or {})
            grants = _grant_report(cur, ident.get("role") or spec.role)
            schemas = _schema_report(cur, ident.get("database") or spec.database)
    except GatewayError:
        raise
    except Exception as exc:
        raise _friendly_error(exc, secrets) from None
    finally:
        conn.close()

    warning = None
    advisory = (
        "Snowflake has no session-level read-only flag. Confirm this role holds USAGE and SELECT "
        "only. The gateway never pretends a session flag enforced read-only."
    )
    role_name = ident.get("role") or spec.role
    high_privilege = is_high_privilege_role(role_name)
    if high_privilege:
        is_readonly: bool | None = False
        warning = (
            f"Active role {role_name} is a high-privilege Snowflake role. "
            "Create a dedicated SELECT-only role and reconnect before querying PHI."
        )
    elif not grants["inspected"]:
        is_readonly = None
        warning = (
            "SHOW GRANTS TO ROLE was restricted for this user. Review grants with an administrator. "
            "Read-only status is unverified because grant inspection is unavailable."
        )
    elif not grants["is_readonly"]:
        is_readonly = False
        warning = (
            "SHOW GRANTS reported write or ownership privileges on this role. "
            "Create a dedicated SELECT-only role and reconnect before querying PHI."
        )
    else:
        is_readonly = True
    grants = {**grants, "high_privilege_role": high_privilege, "is_readonly": is_readonly}
    return {
        "ok": True,
        "kind": "snowflake",
        "snowflake_version": ident.get("version"),
        "version": ident.get("version"),
        "database": ident.get("database") or spec.database,
        "username": ident.get("username") or spec.user,
        "role": role_name,
        "warehouse": ident.get("warehouse") or spec.warehouse,
        "schema": ident.get("schema") or spec.schema,
        "session_read_only": False,
        "session_read_only_supported": False,
        "is_readonly": is_readonly,
        "privilege_warning": warning,
        "privilege_advisory": advisory,
        "privileges": grants,
        "schemas": schemas,
        "connection": spec.masked(),
    }


def _normalize_row(row: Any) -> dict[str, Any]:
    if not isinstance(row, dict):
        return {}
    return {str(key).lower(): value for key, value in row.items()}


def _grant_report(cur, role_name: str) -> dict[str, Any]:
    report = {
        "inspected": False,
        "is_readonly": None,
        "write_privileges": [],
        "grant_count": 0,
        "high_privilege_role": is_high_privilege_role(role_name),
    }
    if not role_name:
        return report
    try:
        ident = quote_ident(role_name)
        cur.execute(f"SHOW GRANTS TO ROLE {ident}")
        rows = cur.fetchall() or []
        report["inspected"] = True
        report["grant_count"] = len(rows)
        writes: list[str] = []
        for row in rows:
            mapping = _normalize_row(row if isinstance(row, dict) else {})
            privilege = str(mapping.get("privilege") or mapping.get("privileges") or "")
            granted_on = str(mapping.get("granted_on") or mapping.get("grantedon") or "")
            name = str(mapping.get("name") or "")
            if privilege_is_write(privilege):
                writes.append(f"{privilege} on {granted_on} {name}".strip())
        report["write_privileges"] = writes
        report["is_readonly"] = not writes
    except Exception:
        report["inspected"] = False
        report["is_readonly"] = None
    return report


def _schema_report(cur, database: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        catalog = quote_ident(database) if database else ""
        prefix = f"{catalog}." if catalog else ""
        cur.execute(
            f"""
            SELECT table_schema AS schema, COUNT(*) AS table_count
            FROM {prefix}INFORMATION_SCHEMA.TABLES
            WHERE table_schema <> 'INFORMATION_SCHEMA'
            GROUP BY table_schema
            ORDER BY table_schema
            """
        )
        for row in cur.fetchall() or []:
            mapping = _normalize_row(row if isinstance(row, dict) else {})
            rows.append(
                {
                    "schema": mapping.get("schema") or mapping.get("table_schema"),
                    "table_count": int(mapping.get("table_count") or 0),
                }
            )
    except Exception:
        return rows
    return rows


def _friendly_error(exc: Exception, secrets: list[str]) -> GatewayError:
    raw = scrub_snowflake_secrets(str(exc), secrets)
    lowered = raw.lower()
    if any(token in lowered for token in ("incorrect username or password", "authentication", "jwt", "pat", "private key")):
        message = "Authentication failed. Check the user, RSA key-pair or PAT, and role, then try again."
        code = "AUTH_FAILED"
    elif "timeout" in lowered or "timed out" in lowered:
        message = "The connection timed out. Check the account identifier, warehouse, and network path."
        code = "CONNECTION_TIMEOUT"
    elif any(token in lowered for token in ("404", "not found", "could not resolve", "name or service not known")):
        message = "Could not reach that Snowflake account. Check the account identifier and network path."
        code = "HOST_UNREACHABLE"
    else:
        message = "Could not connect to Snowflake. Check the account, user, warehouse, database, role, and auth settings."
        code = "CONNECTION_FAILED"
    return GatewayError(code, message, http_status=400, details={"hint": raw[:240]})
