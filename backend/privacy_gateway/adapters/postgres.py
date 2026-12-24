"""PostgreSQL read-replica adapter. Read-only + statement timeout on every session."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.rows import dict_row

from privacy_gateway.datasource.dsn import parse_dsn
from privacy_gateway.errors import GatewayError


class PostgresAdapter:
    dialect = "postgres"
    name = "postgres"

    def __init__(
        self,
        dsn: str,
        *,
        statement_timeout_ms: int = 15000,
        catalog_database: str | None = None,
        quoted_relations: list[tuple[str, str]] | None = None,
    ) -> None:
        if not dsn:
            raise GatewayError("CONFIG_ERROR", "POSTGRES_DSN is required for the postgres adapter")
        self.dsn = dsn
        self.statement_timeout_ms = statement_timeout_ms
        self.catalog_database = catalog_database
        self.quoted_relations = quoted_relations or []
        try:
            self.database = parse_dsn(dsn).database
        except Exception:
            self.database = catalog_database or ""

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
        rewritten = rewrite_catalog_prefix(sql, self.catalog_database)
        rewritten = quote_policy_relations(rewritten, self.quoted_relations)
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

    def execute_params(self, sql: str, params: tuple | list) -> tuple[list[str], list[dict[str, Any]]]:
        """Run a parameterized read-only query. Used for human-only decode enrichment."""
        rewritten = rewrite_catalog_prefix(sql, self.catalog_database)
        rewritten = quote_policy_relations(rewritten, self.quoted_relations)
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
                cur.execute(rewritten, params)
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

    def introspect_schema(self, schema_name: str) -> list[dict[str, Any]]:
        """Return tables/columns/types from information_schema. No row values."""
        sql = """
            SELECT table_schema, table_name, column_name, data_type, udt_name, ordinal_position
            FROM information_schema.columns
            WHERE table_schema = %s
            ORDER BY table_name, ordinal_position
        """
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (schema_name,))
                rows = cur.fetchall()
        discovered: list[dict[str, Any]] = []
        for row in rows:
            discovered.append(
                {
                    "schema": row["table_schema"],
                    "table": row["table_name"],
                    "column": row["column_name"],
                    "data_type": row["data_type"],
                    "udt_name": row["udt_name"],
                    "ordinal_position": row["ordinal_position"],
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

        schema_ident = _quote_ident(schema_name)
        table_ident = _quote_ident(table_name)
        column_ident = _quote_ident(column_name)
        sql = (
            f"SELECT {column_ident} AS value FROM {schema_ident}.{table_ident} "
            f"WHERE {column_ident} IS NOT NULL LIMIT %s"
        )
        with self._connect() as conn:
            with conn.cursor() as cur:
                cur.execute(sql, (int(limit),))
                rows = cur.fetchall()
        values = [row["value"] for row in rows]
        counts = count_patterns(values)
        counts["sampled"] = len(values)
        return counts


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def quote_policy_relations(sql: str, relations: list[tuple[str, str]]) -> str:
    """Quote schema.table pairs so Postgres preserves policy identifier case."""
    import re

    rewritten = sql
    for schema, table in relations:
        pattern = re.compile(
            rf'(?<!")\b{re.escape(schema)}\.{re.escape(table)}\b(?!")',
            re.IGNORECASE,
        )
        rewritten = pattern.sub(f'"{schema}"."{table}"', rewritten)
    return rewritten


def rewrite_catalog_prefix(sql: str, catalog_database: str | None) -> str:
    """Drop the policy catalog database prefix so Postgres sees schema.table."""
    if not catalog_database:
        return sql
    names = {catalog_database, catalog_database.lower(), catalog_database.upper()}
    rewritten = sql
    for name in names:
        rewritten = rewritten.replace(f'"{name}".', "")
        rewritten = rewritten.replace(f"{name}.", "")
    return rewritten
