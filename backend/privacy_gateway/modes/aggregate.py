"""Mode 1: execute rewritten aggregate SQL and suppress groups below k."""

from __future__ import annotations

from typing import Any

from privacy_gateway.policy.ast_guard import GuardResult


def suppress_small_groups(
    columns: list[str],
    rows: list[dict[str, Any]],
    *,
    k: int,
    hidden_alias: str | None,
) -> tuple[list[str], list[dict[str, Any]], int]:
    hidden_names = {hidden_alias, (hidden_alias or "").strip('"'), "_gateway_k_count", '"_gateway_k_count"'}
    hidden_names = {name for name in hidden_names if name}

    def k_value(row: dict[str, Any]) -> int | None:
        for key, value in row.items():
            if key.strip('"') == "_gateway_k_count" or key in hidden_names:
                try:
                    return int(value)
                except (TypeError, ValueError):
                    return 0
        return None

    kept: list[dict[str, Any]] = []
    dropped = 0
    for row in rows:
        count = k_value(row)
        if count is not None and count < k:
            dropped += 1
            continue
        cleaned = {
            key: value
            for key, value in row.items()
            if key.strip('"') != "_gateway_k_count"
        }
        kept.append(cleaned)

    visible_columns = [c for c in columns if c.strip('"') != "_gateway_k_count"]
    return visible_columns, kept, dropped


def strip_leaky_columns(
    columns: list[str],
    rows: list[dict[str, Any]],
    guard: GuardResult,
) -> tuple[list[str], list[dict[str, Any]]]:
    blocked = guard.table.identifier_set() | guard.table.date_set()
    safe_columns = [c for c in columns if c.strip('"').lower() not in blocked]
    safe_rows = [
        {key: value for key, value in row.items() if key.strip('"').lower() not in blocked}
        for row in rows
    ]
    return safe_columns, safe_rows
