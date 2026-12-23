from __future__ import annotations

from privacy_gateway.adapters.duckdb_adapter import DuckDBAdapter
from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.adapters.snowflake import SnowflakeAdapter
from privacy_gateway.errors import GatewayError
from privacy_gateway.settings import Settings


def create_adapter(settings: Settings):
    kind = settings.database_adapter.lower()
    if kind == "duckdb":
        return DuckDBAdapter(str(settings.resolve_path(settings.duckdb_path)))
    if kind == "postgres":
        return PostgresAdapter(
            settings.postgres_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
        )
    if kind == "snowflake":
        return SnowflakeAdapter(settings)
    raise GatewayError("CONFIG_ERROR", f"Unknown DATABASE_ADAPTER '{settings.database_adapter}'")
