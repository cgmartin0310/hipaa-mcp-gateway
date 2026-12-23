"""Snowflake adapter using GATEWAY_READONLY_SVC. Credentials come from the environment."""

from __future__ import annotations

from typing import Any

from privacy_gateway.errors import GatewayError
from privacy_gateway.settings import Settings


class SnowflakeAdapter:
    dialect = "snowflake"
    name = "snowflake"

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        if settings.snowflake_role != "GATEWAY_READONLY_SVC":
            raise GatewayError(
                "CONFIG_ERROR",
                "Snowflake adapter must use the dedicated GATEWAY_READONLY_SVC role.",
            )
        if not settings.snowflake_password and not settings.snowflake_private_key_path:
            raise GatewayError(
                "CONFIG_ERROR",
                "Set SNOWFLAKE_PASSWORD or SNOWFLAKE_PRIVATE_KEY_PATH. Credentials are never hardcoded.",
            )

    def _connect(self):
        import snowflake.connector

        kwargs: dict[str, Any] = {
            "account": self.settings.snowflake_account,
            "user": self.settings.snowflake_user,
            "role": self.settings.snowflake_role,
            "warehouse": self.settings.snowflake_warehouse,
            "database": self.settings.snowflake_database,
            "schema": self.settings.snowflake_schema,
            "client_session_keep_alive": False,
        }
        if self.settings.snowflake_private_key_path:
            kwargs["private_key_file"] = self.settings.snowflake_private_key_path
        else:
            kwargs["password"] = self.settings.snowflake_password
        return snowflake.connector.connect(**kwargs)

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        conn = self._connect()
        try:
            cur = conn.cursor()
            cur.execute("ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = 15")
            cur.execute(sql)
            columns = [col[0] for col in cur.description]
            rows = []
            for raw in cur.fetchall():
                item = {}
                for key, value in zip(columns, raw, strict=False):
                    item[key] = value.isoformat() if hasattr(value, "isoformat") else value
                rows.append(item)
            return columns, rows
        finally:
            conn.close()

    def close(self) -> None:
        return None
