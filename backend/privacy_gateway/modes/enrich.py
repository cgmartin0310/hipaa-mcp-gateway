"""Human-only decode enrichment. Re-fetch restricted columns inside the gateway."""

from __future__ import annotations

from typing import Any

from privacy_gateway.policy.classification import classification_for
from privacy_gateway.policy.loader import Policy
from privacy_gateway.policy.models import TablePolicy


def quote_ident(name: str, quoted: bool) -> str:
    if not quoted:
        return name
    return '"' + name.replace('"', '""') + '"'


def flagged_columns(table: TablePolicy) -> list[str]:
    names: list[str] = []
    for column in table.columns:
        item = classification_for(table, column)
        if item and item.status == "approved" and item.attach_on_human_decode:
            names.append(column)
    return names


def enrichment_plan(policy: Policy, table: TablePolicy) -> list[tuple[TablePolicy, list[str]]]:
    """Return (source_table, columns) fetches for human decode.

    Columns flagged on the queried table are fetched from that table by entity_key.
    When ``human_enrichment_source`` is set, flagged columns on the source table
    are also fetched by the same entity key. Source values win on name collisions.
    """
    plan: list[tuple[TablePolicy, list[str]]] = []
    local = flagged_columns(table)
    source_name = (table.human_enrichment_source or "").strip()
    source: TablePolicy | None = None
    if source_name:
        try:
            source = policy.get_table(source_name)
        except Exception:
            source = None
    source_cols = flagged_columns(source) if source is not None else []
    source_set = {c.lower() for c in source_cols}
    local_only = [c for c in local if c.lower() not in source_set]
    if local_only:
        plan.append((table, local_only))
    if source is not None and source_cols:
        plan.append((source, source_cols))
    elif source_name and source is None and local:
        # Source mapping is configured but unavailable; still try the queried table.
        if not local_only:
            plan.append((table, local))
    return plan


def human_only_column_names(policy: Policy, table: TablePolicy) -> list[str]:
    names: list[str] = []
    seen: set[str] = set()
    for _source, columns in enrichment_plan(policy, table):
        for column in columns:
            if column.lower() not in seen:
                names.append(column)
                seen.add(column.lower())
    return names


def _entity_from_row(
    row: dict[str, Any] | None,
    table: TablePolicy,
    payload: dict[str, Any],
) -> str | None:
    if not row:
        return None
    entity = table.entity_key
    if entity:
        match = next((row[k] for k in row if str(k).lower() == entity.lower()), None)
        if match is not None and str(match).strip() != "":
            text = str(match)
            reverse = payload.get("reverse") or {}
            if text in reverse:
                patient_id = reverse[text].get("patient_id") or reverse[text].get("value")
                return str(patient_id) if patient_id else None
            tokens = payload.get("tokens") or {}
            if text in tokens:
                return str(tokens[text])
            return text
    reverse = payload.get("reverse") or {}
    for value in row.values():
        if isinstance(value, str) and value in reverse:
            patient_id = reverse[value].get("patient_id")
            if patient_id:
                return str(patient_id)
    return None


def collect_entity_keys(
    *,
    table: TablePolicy,
    payload: dict[str, Any],
    decoded_rows: list[dict[str, Any]] | None,
    source_rows: list[dict[str, Any]] | None = None,
) -> tuple[list[str], int]:
    keys: list[str] = []
    seen: set[str] = set()
    null_keys = 0

    def add(value: Any) -> None:
        nonlocal null_keys
        if value is None or str(value).strip() == "":
            null_keys += 1
            return
        text = str(value)
        if text not in seen:
            keys.append(text)
            seen.add(text)

    rows = decoded_rows or []
    originals = source_rows or []
    for idx, row in enumerate(rows):
        original = originals[idx] if idx < len(originals) else None
        key = _entity_from_row(row, table, payload) or _entity_from_row(original, table, payload)
        add(key)
    if not keys:
        for key in payload.get("offsets") or {}:
            add(key)
        reverse = payload.get("reverse") or {}
        for meta in reverse.values():
            add(meta.get("patient_id"))
    return keys, null_keys


def _row_value(row: dict[str, Any], column: str) -> Any:
    if column in row:
        return row[column]
    lowered = column.lower()
    for key, value in row.items():
        if str(key).strip('"').lower() == lowered:
            return value
    return None


def fetch_source_rows(
    adapter: Any,
    source: TablePolicy,
    columns: list[str],
    entity_keys: list[str],
    *,
    quoted: bool,
    max_rows: int,
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    warnings: list[str] = []
    if not entity_keys or not columns:
        return {}, warnings
    entity = source.entity_key
    if not entity:
        warnings.append(f"Enrichment source {source.table} is missing entity_key.")
        return {}, warnings
    if not hasattr(adapter, "execute_params"):
        warnings.append("The active adapter cannot run parameterized enrichment queries.")
        return {}, warnings

    select_cols = [entity] + [c for c in columns if c.lower() != entity.lower()]
    select_sql = ", ".join(quote_ident(c, quoted) for c in select_cols)
    dialect = str(getattr(adapter, "dialect", "postgres") or "postgres").lower()
    entity_sql = quote_ident(entity, quoted)
    limit = max(1, min(int(max_rows), max(len(entity_keys) * 8, len(entity_keys))))
    if dialect == "snowflake":
        relation = ".".join(
            quote_ident(part, quoted)
            for part in (source.database, source.schema_name, source.table)
            if part
        )
        placeholders = ", ".join(["%s"] * len(entity_keys))
        sql = (
            f"SELECT {select_sql} "
            f"FROM {relation} "
            f"WHERE {entity_sql} IN ({placeholders}) "
            f"LIMIT %s"
        )
        params: tuple | list = tuple(entity_keys) + (limit,)
    else:
        relation = f"{quote_ident(source.schema_name, quoted)}.{quote_ident(source.table, quoted)}"
        sql = (
            f"SELECT DISTINCT ON ({entity_sql}) {select_sql} "
            f"FROM {relation} "
            f"WHERE {entity_sql} = ANY(%s) "
            f"ORDER BY {entity_sql} "
            f"LIMIT %s"
        )
        params = (list(entity_keys), limit)
    try:
        _cols, rows = adapter.execute_params(sql, params)
    except Exception:
        warnings.append(
            f"Human-only enrichment could not read {source.table}. "
            "Decoded tokens were still restored."
        )
        return {}, warnings

    by_key: dict[str, dict[str, Any]] = {}
    for row in rows:
        key = _row_value(row, entity)
        if key is None or str(key).strip() == "":
            continue
        by_key[str(key)] = {column: _row_value(row, column) for column in columns}
    missing = [key for key in entity_keys if key not in by_key]
    if missing:
        warnings.append(
            f"Enrichment source {source.table} had no row for {len(missing)} entity key(s)."
        )
    return by_key, warnings


def attach_human_only_columns(
    *,
    policy: Policy,
    adapter: Any,
    table: TablePolicy,
    payload: dict[str, Any],
    decoded_rows: list[dict[str, Any]] | None,
    quoted: bool,
    max_rows: int,
    source_rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    columns = human_only_column_names(policy, table)
    result: dict[str, Any] = {
        "decoded_rows": decoded_rows,
        "human_only_columns": columns,
        "enrichment": {
            "ran": False,
            "source_tables": [],
            "columns": columns,
            "row_count": 0,
            "warnings": [],
        },
    }
    if not decoded_rows or not columns:
        return result

    keys, null_keys = collect_entity_keys(
        table=table,
        payload=payload,
        decoded_rows=decoded_rows,
        source_rows=source_rows,
    )
    warnings: list[str] = []
    if null_keys:
        warnings.append(f"Skipped {null_keys} row(s) with a null entity key during human-only enrichment.")
    if not keys:
        warnings.append("Human-only enrichment found no entity keys on this session.")
        result["enrichment"]["ran"] = True
        result["enrichment"]["warnings"] = warnings
        for row in decoded_rows:
            for column in columns:
                row.setdefault(column, None)
        return result

    lookups: dict[str, dict[str, dict[str, Any]]] = {}
    sources_used: list[str] = []
    for source, source_columns in enrichment_plan(policy, table):
        fetched, fetch_warnings = fetch_source_rows(
            adapter,
            source,
            source_columns,
            keys,
            quoted=quoted,
            max_rows=max_rows,
        )
        warnings.extend(fetch_warnings)
        lookups[source.table] = fetched
        sources_used.append(source.table)

    attached_rows = 0
    originals = source_rows or []
    for idx, row in enumerate(decoded_rows):
        original = originals[idx] if idx < len(originals) else None
        entity_val = _entity_from_row(row, table, payload) or _entity_from_row(original, table, payload)
        attached = False
        for source, source_columns in enrichment_plan(policy, table):
            match = lookups.get(source.table, {}).get(str(entity_val) if entity_val is not None else "")
            for column in source_columns:
                if match is None:
                    row.setdefault(column, None)
                else:
                    row[column] = match.get(column)
                    attached = True
        if attached:
            attached_rows += 1

    result["decoded_rows"] = decoded_rows
    result["enrichment"] = {
        "ran": True,
        "source_tables": sources_used,
        "columns": columns,
        "row_count": attached_rows,
        "warnings": warnings,
    }
    return result
