"""Fail-closed policy bootstrap for a newly connected database."""

from __future__ import annotations

from pathlib import Path

import yaml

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


def is_bundled_example_policy(policy: Policy) -> bool:
    document = policy.document
    name = (document.name or "").strip().lower()
    return bool(document.example) or name == "example_clinic"


def fail_closed_policy(
    *,
    database: str,
    schema: str,
    default_k: int = 5,
    dialect: str = "postgres",
) -> Policy:
    return bootstrap_policy(
        database=database or "UNCONFIGURED",
        schema=schema,
        default_k=default_k,
        dialect=dialect,
    )


def render_policy_yaml(policy: Policy) -> str:
    document = policy.document
    payload = {
        "version": document.version,
        "name": document.name,
        "example": document.example,
        "dialect_default": document.dialect_default,
        "default_k": document.default_k,
        "quoted_identifiers": document.quoted_identifiers,
        "catalog": {
            "database": document.catalog.database,
            "schema": document.catalog.schema_name,
        },
        "denied_objects": [],
        "allowed_tables": {},
    }
    return yaml.safe_dump(payload, sort_keys=False)


def write_fail_closed_policy(
    path: str | Path,
    *,
    database: str,
    schema: str,
    default_k: int = 5,
    dialect: str = "postgres",
) -> Policy:
    policy = fail_closed_policy(
        database=database,
        schema=schema,
        default_k=default_k,
        dialect=dialect,
    )
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(render_policy_yaml(policy), encoding="utf-8")
    return policy
