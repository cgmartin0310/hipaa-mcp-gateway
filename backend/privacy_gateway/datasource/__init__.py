"""PostgreSQL and Snowflake data-source onboarding helpers."""

from privacy_gateway.datasource.dsn import ConnectionSpec, parse_connection, scrub_secrets
from privacy_gateway.datasource.probe import test_connection
from privacy_gateway.datasource.snowflake import parse_snowflake_connection, test_snowflake_connection
from privacy_gateway.datasource.sqlgen import generate_readonly_sql, generate_snowflake_readonly_sql
from privacy_gateway.datasource.store import DatasourceStore

__all__ = [
    "ConnectionSpec",
    "DatasourceStore",
    "generate_readonly_sql",
    "generate_snowflake_readonly_sql",
    "parse_connection",
    "parse_snowflake_connection",
    "scrub_secrets",
    "test_connection",
    "test_snowflake_connection",
]
