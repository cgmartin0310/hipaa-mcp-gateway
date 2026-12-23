"""Diff a live PostgreSQL schema against the active policy."""

from __future__ import annotations

from typing import Any

from privacy_gateway.classify.heuristics import classify_column
from privacy_gateway.policy.classification import classification_for
from privacy_gateway.policy.loader import Policy
from privacy_gateway.policy.models import ColumnClassification, PolicyDocument, TablePolicy


def _denied_tables(document: PolicyDocument) -> set[tuple[str, str]]:
    denied: set[tuple[str, str]] = set()
    for item in document.denied_objects:
        if item.table != "*":
            denied.add((item.schema_name.lower(), item.table.lower()))
    return denied


def discover_and_merge(
    policy: Policy,
    adapter: Any,
    *,
    sample_patterns: bool = False,
    sample_limit: int = 20,
) -> dict[str, Any]:
    document = policy.document
    schema_name = document.catalog.schema_name
    rows = _introspect(adapter, schema_name)
    denied = _denied_tables(document)
    tables: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        tables.setdefault(row["table"], []).append(row)

    added_columns = 0
    refreshed = 0
    preserved = 0
    new_tables: list[str] = []
    sampled_columns = 0

    allowlisted = {table.table.lower(): (key, table) for key, table in document.allowed_tables.items()}

    for table_name, columns in tables.items():
        if (schema_name.lower(), table_name.lower()) in denied:
            continue
        match = allowlisted.get(table_name.lower())
        if match is None:
            new_tables.append(table_name)
            table = TablePolicy(
                database=document.catalog.database,
                schema_name=schema_name,
                table=table_name,
                phi=True,
                mode1=True,
                mode2=True,
                k=document.default_k,
                columns=[col["column"] for col in columns],
            )
            document.allowed_tables[table_name] = table
            match = (table_name, table)
        _, table = match
        existing_cols = {c.lower(): c for c in table.columns}
        for col in columns:
            column = col["column"]
            sql_type = col.get("data_type")
            current = classification_for(table, column)
            if current and (current.source == "human" or current.status == "approved"):
                if sql_type and not current.sql_type:
                    current.sql_type = sql_type
                preserved += 1
                if column.lower() not in existing_cols:
                    table.columns.append(column)
                continue

            pattern_counts = None
            if sample_patterns and hasattr(adapter, "sample_pattern_counts"):
                try:
                    pattern_counts = adapter.sample_pattern_counts(
                        table.schema_name,
                        table.table,
                        column,
                        limit=sample_limit,
                    )
                    sampled_columns += 1
                except Exception:
                    pattern_counts = None

            suggestion = classify_column(
                column,
                sql_type=sql_type,
                table_phi=table.phi,
                pattern_counts=pattern_counts,
            )
            item = ColumnClassification(
                hipaa=bool(suggestion["hipaa"]),
                safe_harbor=suggestion.get("safe_harbor"),
                action=suggestion["action"],
                status="needs_review",
                confidence=float(suggestion["confidence"]),
                source="auto",
                rationale=str(suggestion["rationale"]),
                risk_class=suggestion.get("risk_class") or "quasi_identifier",
                sql_type=sql_type,
            )
            canonical = existing_cols.get(column.lower(), column)
            table.column_classifications[canonical] = item
            if column.lower() not in existing_cols:
                table.columns.append(column)
                added_columns += 1
            else:
                refreshed += 1

    from privacy_gateway.policy.classification import sync_lists_from_classifications

    for table in document.allowed_tables.values():
        sync_lists_from_classifications(table)

    return {
        "schema": schema_name,
        "tables_seen": len(tables),
        "new_tables": new_tables,
        "added_columns": added_columns,
        "refreshed_suggestions": refreshed,
        "preserved_approved": preserved,
        "sample_patterns": sample_patterns,
        "sampled_columns": sampled_columns,
    }


def _introspect(adapter: Any, schema_name: str) -> list[dict[str, Any]]:
    if not hasattr(adapter, "introspect_schema"):
        raise RuntimeError("The configured adapter does not support schema introspection.")
    rows = adapter.introspect_schema(schema_name)
    if rows:
        return rows
    for candidate in {schema_name.lower(), schema_name.upper()}:
        if candidate == schema_name:
            continue
        rows = adapter.introspect_schema(candidate)
        if rows:
            return rows
    return []
