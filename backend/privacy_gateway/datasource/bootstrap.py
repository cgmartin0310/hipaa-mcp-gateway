"""Fail-closed policy bootstrap for a newly connected database."""

from __future__ import annotations

from privacy_gateway.policy.loader import Policy, policy_from_document
from privacy_gateway.policy.models import Catalog, PolicyDocument


def bootstrap_policy(*, database: str, schema: str, default_k: int = 5) -> Policy:
    document = PolicyDocument(
        version=1,
        name=f"onboarded_{database}",
        example=False,
        dialect_default="postgres",
        default_k=default_k,
        quoted_identifiers=True,
        catalog=Catalog(database=database, schema_name=schema or "public"),
        denied_objects=[],
        allowed_tables={},
    )
    return policy_from_document(document)


def catalog_matches_database(policy: Policy, database: str) -> bool:
    catalog = (policy.document.catalog.database or "").strip()
    return catalog.lower() == (database or "").strip().lower()
