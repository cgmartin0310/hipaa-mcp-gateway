"""Prepare writable runtime files for policy and local data."""

from __future__ import annotations

import shutil
from pathlib import Path

from privacy_gateway.datasource.bootstrap import (
    catalog_matches_database,
    fail_closed_policy,
    is_bundled_example_policy,
    write_fail_closed_policy,
)
from privacy_gateway.datasource.dsn import parse_dsn
from privacy_gateway.policy.loader import Policy, load_policy
from privacy_gateway.settings import Settings


def _example_policy() -> Path:
    return Path(__file__).resolve().parents[2] / "config" / "example_policy.yaml"


def source_catalog_database(settings: Settings) -> str:
    adapter = (settings.database_adapter or "postgres").strip().lower()
    if adapter == "snowflake":
        return (settings.snowflake_database or "").strip()
    try:
        return parse_dsn(settings.postgres_dsn).database
    except Exception:
        return ""


def source_schema(settings: Settings) -> str:
    adapter = (settings.database_adapter or "postgres").strip().lower()
    if adapter == "snowflake":
        return (settings.snowflake_schema or "PUBLIC").strip() or "PUBLIC"
    return "public"


def uses_bundled_postgres_fixture(settings: Settings) -> bool:
    adapter = (settings.database_adapter or "postgres").strip().lower()
    if adapter != "postgres":
        return False
    database = source_catalog_database(settings)
    return database.strip().lower() == "clinic_dw"


def should_fail_closed_startup(settings: Settings, policy: Policy) -> bool:
    """Refuse to apply the bundled example policy to a real or mismatched warehouse."""
    adapter = (settings.database_adapter or "postgres").strip().lower()
    source = source_catalog_database(settings)
    if adapter == "snowflake" and is_bundled_example_policy(policy):
        return True
    if source and not catalog_matches_database(policy, source):
        return True
    if adapter == "snowflake" and not source:
        return True
    return False


def prepare_runtime(settings: Settings) -> Path:
    data_dir = settings.resolve_path(settings.data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    policy_path = settings.resolve_path(settings.policy_path)
    example = _example_policy()
    adapter = (settings.database_adapter or "postgres").strip().lower()
    bundled_fixture = uses_bundled_postgres_fixture(settings)

    # Never write Decode UI policy edits back onto the committed example file.
    if example.exists() and policy_path.resolve() == example.resolve():
        runtime_policy = data_dir / "policy.yaml"
        if bundled_fixture:
            if not runtime_policy.exists():
                shutil.copyfile(example, runtime_policy)
        elif not runtime_policy.exists():
            write_fail_closed_policy(
                runtime_policy,
                database=source_catalog_database(settings) or "UNCONFIGURED",
                schema=source_schema(settings),
                default_k=settings.default_k,
                dialect="snowflake" if adapter == "snowflake" else "postgres",
            )
        settings.policy_path = str(runtime_policy)
        policy_path = runtime_policy

    if not policy_path.exists():
        policy_path.parent.mkdir(parents=True, exist_ok=True)
        if bundled_fixture and example.exists():
            shutil.copyfile(example, policy_path)
        else:
            write_fail_closed_policy(
                policy_path,
                database=source_catalog_database(settings) or "UNCONFIGURED",
                schema=source_schema(settings),
                default_k=settings.default_k,
                dialect="snowflake" if adapter == "snowflake" else "postgres",
            )

    default_snapshot = data_dir / "policy.default.yaml"
    if policy_path.exists() and not default_snapshot.exists():
        shutil.copyfile(policy_path, default_snapshot)
    return policy_path


def apply_startup_policy(settings: Settings, policy: Policy, policy_path: Path) -> Policy:
    """Replace a mismatched or example policy with a deny-all policy at process start."""
    adapter = (settings.database_adapter or "postgres").strip().lower()
    source = source_catalog_database(settings)
    example = _example_policy()

    if uses_bundled_postgres_fixture(settings):
        if source and catalog_matches_database(policy, source):
            return policy
        # Restore the synthetic fixture policy when Compose comes back to clinic_dw
        # after a fail-closed Snowflake (or other mismatched) runtime wrote POLICY_PATH.
        if example.exists():
            if policy_path.exists() and policy_path.resolve() != example.resolve():
                shutil.copyfile(example, policy_path)
            return load_policy(example if policy_path.resolve() == example.resolve() else policy_path)
        return policy

    if should_fail_closed_startup(settings, policy):
        dialect = "snowflake" if adapter == "snowflake" else (policy.document.dialect_default or "postgres")
        closed = fail_closed_policy(
            database=source or "UNCONFIGURED",
            schema=source_schema(settings),
            default_k=settings.default_k,
            dialect=dialect,
        )
        try:
            if policy_path.parent.exists():
                write_fail_closed_policy(
                    policy_path,
                    database=source or "UNCONFIGURED",
                    schema=source_schema(settings),
                    default_k=settings.default_k,
                    dialect=dialect,
                )
        except OSError:
            pass
        return closed
    return policy
