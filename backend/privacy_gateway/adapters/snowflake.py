"""Snowflake warehouse adapter. SELECT-only role posture; no session read-only flag."""

from __future__ import annotations

import re
from typing import Any

from privacy_gateway.errors import GatewayError

_WRITE_PRIVILEGES = {
    "INSERT",
    "UPDATE",
    "DELETE",
    "TRUNCATE",
    "OWNERSHIP",
    "CREATE",
    "ALL",
    "ALL PRIVILEGES",
    "MODIFY",
    "OPERATE",
    "WRITE",
}


def _import_connector():
    try:
        import snowflake.connector
        from snowflake.connector import DictCursor
    except ImportError as exc:
        raise GatewayError(
            "CONFIG_ERROR",
            "snowflake-connector-python is required when DATABASE_ADAPTER=snowflake.",
            http_status=500,
        ) from exc
    return snowflake.connector, DictCursor


def bound_statement_timeout_s(value: int | float | None, default: int = 15) -> int:
    try:
        seconds = int(value) if value is not None else int(default)
    except (TypeError, ValueError):
        seconds = int(default)
    return max(1, min(seconds, 3600))


def timeout_seconds_from_ms(timeout_ms: int | None, default_s: int = 15) -> int:
    if timeout_ms is None:
        return bound_statement_timeout_s(default_s)
    return bound_statement_timeout_s(max(1, int(timeout_ms) // 1000) or default_s)


def pem_to_der(private_key_pem: str, passphrase: str | None = None) -> bytes:
    """Convert a PEM private key to unencrypted PKCS8 DER bytes. Never logs the key."""
    from cryptography.hazmat.primitives import serialization

    pem = (private_key_pem or "").strip()
    if not pem:
        raise GatewayError("CONFIG_ERROR", "A Snowflake private key PEM is required for key-pair auth.")
    password = passphrase.encode("utf-8") if passphrase else None
    try:
        key = serialization.load_pem_private_key(pem.encode("utf-8"), password=password)
    except Exception as exc:
        raise GatewayError(
            "CONFIG_ERROR",
            "The Snowflake private key could not be parsed. Check the PEM and optional passphrase.",
        ) from exc
    return key.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def quote_ident(name: str) -> str:
    return '"' + str(name).replace('"', '""') + '"'


def unquoted_ident(name: str) -> str:
    """Snowflake folds unquoted identifiers to uppercase."""
    return str(name).replace('"', "").strip().upper()


class SnowflakeAdapter:
    dialect = "snowflake"
    name = "snowflake"

    def __init__(
        self,
        *,
        account: str,
        user: str,
        warehouse: str = "",
        database: str = "",
        schema: str = "",
        role: str = "",
        auth_method: str = "key_pair",
        private_key_pem: str = "",
        private_key_passphrase: str = "",
        token: str = "",
        password: str = "",
        statement_timeout_s: int = 15,
        quoted_identifiers: bool = True,
        quoted_relations: list[tuple[str, str, str]] | None = None,
        catalog_database: str | None = None,
        connect_timeout: int = 10,
    ) -> None:
        if not account or not user:
            raise GatewayError(
                "CONFIG_ERROR",
                "SNOWFLAKE_ACCOUNT and SNOWFLAKE_USER are required for the snowflake adapter.",
            )
        method = (auth_method or "key_pair").strip().lower()
        if method in {"keypair", "rsa", "jwt", "key-pair"}:
            method = "key_pair"
        if method in {"pat", "token", "programmatic_access_token"}:
            method = "pat"
        if method not in {"key_pair", "pat", "password"}:
            raise GatewayError(
                "CONFIG_ERROR",
                "SNOWFLAKE_AUTH_METHOD must be key_pair or pat.",
            )
        if method == "key_pair" and not private_key_pem:
            raise GatewayError("CONFIG_ERROR", "SNOWFLAKE_PRIVATE_KEY_PEM is required for key-pair auth.")
        if method == "pat" and not token:
            raise GatewayError("CONFIG_ERROR", "SNOWFLAKE_PAT is required for programmatic access token auth.")
        if method == "password" and not password:
            raise GatewayError("CONFIG_ERROR", "A password is required for password auth.")

        self.account = account.strip()
        self.user = user.strip()
        self.warehouse = (warehouse or "").strip()
        self.database = (database or catalog_database or "").strip()
        self.schema = (schema or "").strip()
        self.role = (role or "").strip()
        self.auth_method = method
        self.private_key_pem = private_key_pem or ""
        self.private_key_passphrase = private_key_passphrase or ""
        self.token = token or ""
        self.password = password or ""
        self.statement_timeout_s = bound_statement_timeout_s(statement_timeout_s)
        self.quoted_identifiers = bool(quoted_identifiers)
        self.quoted_relations = quoted_relations or []
        self.catalog_database = catalog_database or self.database
        self.connect_timeout = int(connect_timeout)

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

    def connect_kwargs(self) -> dict[str, Any]:
        """Build connector kwargs. Callers must never log or return this payload."""
        kwargs: dict[str, Any] = {
            "account": self.account,
            "user": self.user,
            "paramstyle": "pyformat",
            "login_timeout": self.connect_timeout,
            "network_timeout": max(self.statement_timeout_s, 10),
            "session_parameters": {
                "STATEMENT_TIMEOUT_IN_SECONDS": int(self.statement_timeout_s),
            },
        }
        if self.warehouse:
            kwargs["warehouse"] = self.warehouse
        if self.database:
            kwargs["database"] = self.database
        if self.schema:
            kwargs["schema"] = self.schema
        if self.role:
            kwargs["role"] = self.role
        if self.auth_method == "key_pair":
            kwargs["authenticator"] = "SNOWFLAKE_JWT"
            kwargs["private_key"] = pem_to_der(self.private_key_pem, self.private_key_passphrase or None)
        elif self.auth_method == "pat":
            kwargs["authenticator"] = "PROGRAMMATIC_ACCESS_TOKEN"
            kwargs["token"] = self.token
        else:
            kwargs["password"] = self.password
        return kwargs

    def _connect(self):
        connector, _dict_cursor = _import_connector()
        try:
            return connector.connect(**self.connect_kwargs())
        except GatewayError:
            raise
        except Exception as exc:
            mapped = map_snowflake_exception(exc, self.secrets())
            if mapped is not None:
                raise mapped from None
            from privacy_gateway.datasource.snowflake import scrub_snowflake_secrets

            raise GatewayError(
                "UPSTREAM_UNAVAILABLE",
                "Could not connect to Snowflake. Check account, user, role, warehouse, and auth settings.",
                http_status=502,
                details={"hint": scrub_snowflake_secrets(str(exc), self.secrets())[:240]},
            ) from None

    def _prepare_sql(self, sql: str) -> str:
        rewritten = preserve_three_part_names(sql, self.catalog_database or self.database)
        return quote_policy_relations(
            rewritten,
            self.quoted_relations,
            quoted=self.quoted_identifiers,
            database=self.catalog_database or self.database,
        )

    def _rows(self, cursor) -> tuple[list[str], list[dict[str, Any]]]:
        raw_rows = cursor.fetchall() or []
        columns = [desc[0] for desc in cursor.description] if cursor.description else []
        json_rows: list[dict[str, Any]] = []
        for row in raw_rows:
            mapping = dict(row) if not isinstance(row, dict) else row
            converted = {}
            for key, value in mapping.items():
                converted[key] = value.isoformat() if hasattr(value, "isoformat") else value
            json_rows.append(converted)
        return columns, json_rows

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        rewritten = self._prepare_sql(sql)
        _connector, dict_cursor = _import_connector()
        conn = self._connect()
        try:
            with conn.cursor(dict_cursor) as cur:
                self._apply_session(cur)
                cur.execute(rewritten)
                return self._rows(cur)
        except GatewayError:
            raise
        except Exception as exc:
            mapped = map_snowflake_exception(exc, self.secrets())
            if mapped is not None:
                raise mapped from None
            raise
        finally:
            conn.close()

    def execute_params(self, sql: str, params: tuple | list) -> tuple[list[str], list[dict[str, Any]]]:
        """Run a parameterized read-only query. Used for human-only decode enrichment."""
        rewritten = self._prepare_sql(sql)
        _connector, dict_cursor = _import_connector()
        conn = self._connect()
        try:
            with conn.cursor(dict_cursor) as cur:
                self._apply_session(cur)
                cur.execute(rewritten, params)
                return self._rows(cur)
        except GatewayError:
            raise
        except Exception as exc:
            mapped = map_snowflake_exception(exc, self.secrets())
            if mapped is not None:
                raise mapped from None
            raise
        finally:
            conn.close()

    def _apply_session(self, cur) -> None:
        timeout_s = int(self.statement_timeout_s)
        cur.execute(f"ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = {timeout_s}")

    def close(self) -> None:
        return None

    def introspect_schema(self, schema_name: str) -> list[dict[str, Any]]:
        """Return tables/columns/types from INFORMATION_SCHEMA. No row values."""
        database = self.database or self.catalog_database
        if not database:
            raise GatewayError("CONFIG_ERROR", "SNOWFLAKE_DATABASE is required for schema introspection.")
        catalog = quote_ident(database) if self.quoted_identifiers or not database.isupper() else unquoted_ident(database)
        sql = f"""
            SELECT table_schema, table_name, column_name, data_type, ordinal_position
            FROM {catalog}.INFORMATION_SCHEMA.COLUMNS
            WHERE table_schema = %s
            ORDER BY table_name, ordinal_position
        """
        _columns, rows = self.execute_params(sql, (schema_name,))
        discovered: list[dict[str, Any]] = []
        for row in rows:
            schema = row.get("TABLE_SCHEMA") or row.get("table_schema")
            table = row.get("TABLE_NAME") or row.get("table_name")
            column = row.get("COLUMN_NAME") or row.get("column_name")
            data_type = row.get("DATA_TYPE") or row.get("data_type")
            ordinal = row.get("ORDINAL_POSITION") or row.get("ordinal_position")
            discovered.append(
                {
                    "schema": schema,
                    "table": table,
                    "column": column,
                    "data_type": data_type,
                    "udt_name": data_type,
                    "ordinal_position": ordinal,
                }
            )
        return discovered

    def sample_pattern_counts(
        self,
        schema_name: str,
        table_name: str,
        column_name: str,
        *,
        limit: int = 20,
    ) -> dict[str, int]:
        """Bounded in-process pattern scan. Returns match counts only, never values."""
        from privacy_gateway.classify.patterns import count_patterns

        database = self.database or self.catalog_database or ""
        parts = []
        if database:
            parts.append(self._ident(database))
        parts.append(self._ident(schema_name))
        parts.append(self._ident(table_name))
        column_ident = self._ident(column_name)
        relation = ".".join(parts)
        sql = (
            f"SELECT {column_ident} AS value FROM {relation} "
            f"WHERE {column_ident} IS NOT NULL LIMIT %s"
        )
        _columns, rows = self.execute_params(sql, (int(limit),))
        values = [row.get("VALUE", row.get("value")) for row in rows]
        counts = count_patterns(values)
        counts["sampled"] = len(values)
        return counts

    def _ident(self, name: str) -> str:
        if self.quoted_identifiers:
            return quote_ident(name)
        if name != name.upper() or not re.match(r"^[A-Z_][A-Z0-9_]*$", name.upper()):
            return quote_ident(name)
        return unquoted_ident(name)


def preserve_three_part_names(sql: str, catalog_database: str | None) -> str:
    """Keep DATABASE.SCHEMA.TABLE names. Snowflake queries need the catalog prefix."""
    return sql


def quote_policy_relations(
    sql: str,
    relations: list[tuple[str, str, str]] | list[tuple[str, str]],
    *,
    quoted: bool = True,
    database: str | None = None,
) -> str:
    """Quote catalog.schema.table so Snowflake preserves mixed-case policy identifiers."""
    rewritten = sql
    for item in relations:
        if len(item) == 3:
            catalog, schema, table = item
        else:
            schema, table = item
            catalog = database or ""
        if quoted:
            replacement_two = f"{quote_ident(schema)}.{quote_ident(table)}"
            replacement_three = (
                f"{quote_ident(catalog)}.{quote_ident(schema)}.{quote_ident(table)}" if catalog else replacement_two
            )
        else:
            replacement_two = f"{unquoted_ident(schema)}.{unquoted_ident(table)}"
            replacement_three = (
                f"{unquoted_ident(catalog)}.{unquoted_ident(schema)}.{unquoted_ident(table)}"
                if catalog
                else replacement_two
            )
        if catalog:
            pattern_three = re.compile(
                rf'(?<!")\b{re.escape(catalog)}\.{re.escape(schema)}\.{re.escape(table)}\b(?!")',
                re.IGNORECASE,
            )
            rewritten = pattern_three.sub(replacement_three, rewritten)
        pattern_two = re.compile(
            rf'(?<!")\b{re.escape(schema)}\.{re.escape(table)}\b(?!")',
            re.IGNORECASE,
        )
        rewritten = pattern_two.sub(replacement_two, rewritten)
    return rewritten


_TIMEOUT_TOKENS = (
    "timeout",
    "timed out",
    "statement reached its statement or warehouse timeout",
    "query timed out",
)
_PRIVILEGE_TOKENS = (
    "insufficient privileges",
    "not authorized",
    "access denied",
    "permission denied",
    "sql access control error",
    "does not exist or not authorized",
)
_SQL_TOKENS = (
    "invalid identifier",
    "syntax error",
    "compilation error",
    "sql compilation",
    "unexpected",
    "invalid expression",
    "object does not exist",
)
_CONNECT_TOKENS = (
    "could not connect",
    "connection",
    "network",
    "name or service not known",
    "failed to resolve",
    "404",
    "temporarily unavailable",
)


def map_snowflake_exception(exc: Exception, secrets: list[str] | None = None) -> GatewayError | None:
    """Map Snowflake connector failures to sanitized GatewayError responses."""
    try:
        from snowflake.connector import errors as sf_errors
    except ImportError:
        sf_errors = None

    snowflake_types: tuple[type, ...] = ()
    if sf_errors is not None:
        snowflake_types = (
            sf_errors.Error,
            sf_errors.DatabaseError,
            sf_errors.ProgrammingError,
            sf_errors.OperationalError,
            sf_errors.InterfaceError,
            sf_errors.IntegrityError,
            sf_errors.InternalError,
            sf_errors.DataError,
            sf_errors.NotSupportedError,
        )
    if snowflake_types and not isinstance(exc, snowflake_types):
        # Still map generic failures whose text is clearly a Snowflake SQL/connect error.
        text = str(exc).lower()
        if not any(token in text for token in _TIMEOUT_TOKENS + _PRIVILEGE_TOKENS + _SQL_TOKENS + _CONNECT_TOKENS):
            return None
    elif not snowflake_types:
        return None

    from privacy_gateway.datasource.snowflake import scrub_snowflake_secrets

    raw = scrub_snowflake_secrets(str(exc), secrets)
    lowered = raw.lower()
    errno = getattr(exc, "errno", None)
    sqlstate = getattr(exc, "sqlstate", None)
    details = {key: value for key, value in {"errno": errno, "sqlstate": sqlstate}.items() if value not in (None, "", -1)}

    if errno in {604, 630} or any(token in lowered for token in _TIMEOUT_TOKENS):
        return GatewayError(
            "QUERY_TIMEOUT",
            "The Snowflake statement timed out.",
            http_status=504,
            details=details,
        )
    if sqlstate in {"42501", "28000"} or any(token in lowered for token in _PRIVILEGE_TOKENS):
        return GatewayError(
            "FORBIDDEN",
            "The Snowflake role is not authorized to run this statement.",
            http_status=403,
            details=details,
        )
    programming = bool(sf_errors is not None and isinstance(exc, sf_errors.ProgrammingError))
    if programming or sqlstate in {"42000", "42601", "42703"} or any(token in lowered for token in _SQL_TOKENS):
        return GatewayError(
            "SQL_ERROR",
            "Snowflake rejected the SQL statement. Check identifiers, syntax, and approved columns.",
            http_status=422,
            details=details,
        )
    operational = bool(
        sf_errors is not None
        and isinstance(exc, (sf_errors.OperationalError, sf_errors.InterfaceError))
    )
    if operational or any(token in lowered for token in _CONNECT_TOKENS):
        return GatewayError(
            "UPSTREAM_UNAVAILABLE",
            "Could not complete the Snowflake request. Check the account, warehouse, and network path.",
            http_status=502,
            details=details,
        )
    if snowflake_types and isinstance(exc, snowflake_types):
        return GatewayError(
            "SQL_ERROR",
            "Snowflake rejected the SQL statement.",
            http_status=422,
            details=details,
        )
    return None


def privilege_is_write(privilege: str | None) -> bool:
    value = (privilege or "").strip().upper()
    if not value:
        return False
    if value in _WRITE_PRIVILEGES:
        return True
    return any(token in value for token in ("INSERT", "UPDATE", "DELETE", "TRUNCATE", "CREATE ", "OWNERSHIP"))
