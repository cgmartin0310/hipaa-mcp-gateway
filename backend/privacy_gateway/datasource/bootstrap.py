"""Fail-closed policy bootstrap for a newly connected database."""

from __future__ import annotations

from privacy_gateway.policy.loader import Policy, policy_from_document
from privacy_gateway.policy.models import Catalog, PolicyDocument


def bootstrap_policy(
    *,
    database: str,
    schema: str,
    default_k: int = 5,
    dialect: str = "postgres",
) -> Policy:
    dialect_name = (dialect or "postgres").strip().lower()
    if dialect_name in {"postgresql", "psql"}:
        dialect_name = "postgres"
    document = PolicyDocument(
        version=1,
        name=f"onboarded_{database}",
        example=False,
        dialect_default=dialect_name,
        default_k=default_k,
        quoted_identifiers=True,
        catalog=Catalog(database=database, schema_name=schema or ("PUBLIC" if dialect_name == "snowflake" else "public")),
        denied_objects=[],
        allowed_tables={},
    )
    return policy_from_document(document)


def catalog_matches_database(policy: Policy, database: str) -> bool:
    catalog = (policy.document.catalog.database or "").strip()
    return catalog.lower() == (database or "").strip().lower()
