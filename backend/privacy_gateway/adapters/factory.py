from __future__ import annotations

from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.errors import GatewayError
from privacy_gateway.policy.loader import Policy
from privacy_gateway.settings import Settings


def create_adapter(settings: Settings, policy: Policy | None = None, dsn: str | None = None):
    kind = settings.database_adapter.lower()
    if kind == "postgres":
        catalog = policy.document.catalog.database if policy else None
        relations = []
        if policy:
            relations = [
                (table.schema_name, table.table) for table in policy.document.allowed_tables.values()
            ]
        return PostgresAdapter(
            dsn or settings.postgres_dsn,
            statement_timeout_ms=settings.postgres_statement_timeout_ms,
            catalog_database=catalog,
            quoted_relations=relations,
        )
    raise GatewayError(
        "CONFIG_ERROR",
        f"Unsupported DATABASE_ADAPTER '{settings.database_adapter}'. This build uses postgres.",
    )
