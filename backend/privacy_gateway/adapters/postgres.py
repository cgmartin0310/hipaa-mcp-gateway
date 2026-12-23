"""PostgreSQL read-replica adapter. Read-only + statement timeout on every session."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.rows import dict_row

from privacy_gateway.errors import GatewayError


class PostgresAdapter:
    dialect = "postgres"
    name = "postgres"

    def __init__(self, dsn: str, *, statement_timeout_ms: int = 15000) -> None:
        if not dsn:
            raise GatewayError("CONFIG_ERROR", "POSTGRES_DSN is required for the postgres adapter")
        self.dsn = dsn
        self.statement_timeout_ms = statement_timeout_ms

    def _connect(self) -> psycopg.Connection:
        conn = psycopg.connect(self.dsn, row_factory=dict_row, autocommit=True)
        with conn.cursor() as cur:
            cur.execute("SET default_transaction_read_only = on")
            cur.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            timeout_ms = int(self.statement_timeout_ms)
            cur.execute(f"SET statement_timeout = {timeout_ms}")
            cur.execute(f"SET idle_in_transaction_session_timeout = {timeout_ms}")
        return conn

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        rewritten = rewrite_three_part_names(sql)
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute("SHOW default_transaction_read_only")
                flag = cur.fetchone()
                read_only = list(flag.values())[0] if isinstance(flag, dict) else flag[0]
                if str(read_only).lower() not in {"on", "true", "1"}:
                    raise GatewayError(
                        "ADAPTER_ERROR",
                        "PostgreSQL session is not read-only; refusing to query.",
                        http_status=500,
                    )
                cur.execute(rewritten)
                rows = cur.fetchall()
                columns = [desc.name for desc in cur.description] if cur.description else []
        json_rows = []
        for row in rows:
            converted = {}
            for key, value in row.items():
                converted[key] = value.isoformat() if hasattr(value, "isoformat") else value
            json_rows.append(converted)
        return columns, json_rows

    def close(self) -> None:
        return None


def rewrite_three_part_names(sql: str) -> str:
    """Map BOOMREPORTING.PREP.TABLE to PREP.TABLE for a boomreporting database."""
    return (
        sql.replace("BOOMREPORTING.PREP.", "PREP.")
        .replace("boomreporting.prep.", "prep.")
        .replace('"BOOMREPORTING"."PREP".', '"PREP".')
    )
