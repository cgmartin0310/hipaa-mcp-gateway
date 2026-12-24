from __future__ import annotations

from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.errors import GatewayError
from privacy_gateway.policy.loader import Policy
from privacy_gateway.settings import Settings


def create_adapter(
    settings: Settings,
    policy: Policy | None = None,
    dsn: str | None = None,
    *,
    kind: str | None = None,
    snowflake: dict | None = None,
):
    adapter_kind = (kind or settings.database_adapter or "postgres").lower()
    if adapter_kind == "postgres":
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
    if adapter_kind == "snowflake":
        from privacy_gateway.adapters.snowflake import (
            SnowflakeAdapter,
            bound_statement_timeout_s,
            timeout_seconds_from_ms,
        )

        spec = snowflake or {}
        timeout_s = spec.get("statement_timeout_s")
        if timeout_s is None:
            timeout_s = settings.snowflake_statement_timeout_s or timeout_seconds_from_ms(
                settings.postgres_statement_timeout_ms
            )
        relations = []
        catalog = policy.document.catalog.database if policy else None
        quoted = True if policy is None else bool(policy.document.quoted_identifiers)
        if policy:
            relations = [
                (table.database, table.schema_name, table.table)
                for table in policy.document.allowed_tables.values()
            ]
        return SnowflakeAdapter(
            account=str(spec.get("account") or settings.snowflake_account),
            user=str(spec.get("user") or spec.get("username") or settings.snowflake_user),
            warehouse=str(spec.get("warehouse") or settings.snowflake_warehouse),
            database=str(spec.get("database") or settings.snowflake_database or catalog or ""),
            schema=str(spec.get("schema") or settings.snowflake_schema),
            role=str(spec.get("role") or settings.snowflake_role),
            auth_method=str(spec.get("auth_method") or settings.snowflake_auth_method or "key_pair"),
            private_key_pem=str(spec.get("private_key_pem") or settings.snowflake_private_key_pem),
            private_key_passphrase=str(
                spec.get("private_key_passphrase") or settings.snowflake_private_key_passphrase
            ),
            token=str(spec.get("token") or spec.get("pat") or settings.snowflake_pat),
            password=str(spec.get("password") or ""),
            statement_timeout_s=bound_statement_timeout_s(timeout_s),
            quoted_identifiers=quoted,
            quoted_relations=relations,
            catalog_database=catalog,
        )
    raise GatewayError(
        "CONFIG_ERROR",
        f"Unsupported DATABASE_ADAPTER '{adapter_kind}'. Use postgres or snowflake.",
    )
