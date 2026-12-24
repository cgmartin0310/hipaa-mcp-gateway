"""Diff a live database schema against the active policy."""

from __future__ import annotations

from typing import Any

from privacy_gateway.classify.heuristics import classify_column
from privacy_gateway.policy.classification import classification_for
from privacy_gateway.policy.loader import Policy
from privacy_gateway.policy.models import ColumnClassification, PolicyDocument, TablePolicy


def discover_and_merge(
    policy: Policy,
    adapter: Any,
    *,
    sample_patterns: bool = False,
    sample_limit: int = 20,
    schemas: list[str] | None = None,
) -> dict[str, Any]:
    document = policy.document
    schema_names = _schema_names(document, schemas)
    added_columns = 0
    refreshed = 0
    preserved = 0
    new_tables: list[str] = []
    ignored_tables: list[dict[str, str]] = []
    sampled_columns = 0
    tables_seen = 0

    for schema_name in schema_names:
        rows = _introspect(adapter, schema_name)
        tables: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            tables.setdefault(row["table"], []).append(row)
        tables_seen += len(tables)
        allowlisted = {
            table.table.lower(): (key, table)
            for key, table in document.allowed_tables.items()
            if table.schema_name.lower() == schema_name.lower()
        }

        for table_name, columns in tables.items():
            database = document.catalog.database
            denied = policy.match_denied(database, schema_name, table_name)
            if denied:
                ignored_tables.append(
                    {
                        "database": database,
                        "schema": schema_name,
                        "table": table_name,
                        "reason": denied.reason,
                    }
                )
                continue
            match = allowlisted.get(table_name.lower())
            if match is None:
                key = _table_key(document, schema_name, table_name)
                new_tables.append(key)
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
                id_col = next(
                    (col["column"] for col in columns if col["column"].lower().endswith("id")),
                    columns[0]["column"] if columns else None,
                )
                table.entity_key = id_col
                table.token_prefix = (id_col or "ID")[:3].upper()
                table.row_id = id_col
                document.allowed_tables[key] = table
                match = (key, table)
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

    if schema_names and (
        not document.catalog.schema_name
        or document.catalog.schema_name.lower() not in {name.lower() for name in schema_names}
    ):
        document.catalog.schema_name = schema_names[0]

    return {
        "schema": schema_names[0] if schema_names else document.catalog.schema_name,
        "schemas": schema_names,
        "tables_seen": tables_seen,
        "new_tables": new_tables,
        "ignored_tables": ignored_tables,
        "added_columns": added_columns,
        "refreshed_suggestions": refreshed,
        "preserved_approved": preserved,
        "sample_patterns": sample_patterns,
        "sampled_columns": sampled_columns,
    }


def _schema_names(document: PolicyDocument, schemas: list[str] | None) -> list[str]:
    names: list[str] = []
    for item in schemas or []:
        value = str(item).strip()
        if value and value not in names:
            names.append(value)
    if names:
        return names
    for table in document.allowed_tables.values():
        if table.schema_name and table.schema_name not in names:
            names.append(table.schema_name)
    if document.catalog.schema_name and document.catalog.schema_name not in names:
        names.append(document.catalog.schema_name)
    return names or ["public"]


def _table_key(document: PolicyDocument, schema_name: str, table_name: str) -> str:
    existing = {key.lower(): key for key in document.allowed_tables}
    if table_name.lower() not in existing:
        return table_name
    qualified = f"{schema_name}.{table_name}"
    if qualified.lower() not in existing:
        return qualified
    return f"{schema_name}.{table_name}.{len(document.allowed_tables)}"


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
