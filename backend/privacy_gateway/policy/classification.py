"""Derive Mode 1 / Mode 2 lists from Safe Harbor column classifications."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from privacy_gateway.policy.models import ColumnClassification, TablePolicy
from privacy_gateway.policy.safe_harbor import (
    DATE_ACTIONS,
    GROUP_ACTIONS,
    MEASURE_ACTIONS,
    STRIP_ACTIONS,
    TOKEN_ACTIONS,
    VALID_ACTIONS,
    default_action_for,
)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _canonical_map(table: TablePolicy) -> dict[str, str]:
    names = list(table.columns)
    names.extend(table.column_classifications)
    lookup: dict[str, str] = {}
    for name in names:
        lookup.setdefault(name.lower(), name)
    return lookup


def classification_for(table: TablePolicy, column: str) -> ColumnClassification | None:
    if not table.column_classifications:
        return None
    direct = table.column_classifications.get(column)
    if direct:
        return direct
    lowered = column.lower()
    for name, item in table.column_classifications.items():
        if name.lower() == lowered:
            return item
    return None


def is_approved(table: TablePolicy, column: str) -> bool:
    item = classification_for(table, column)
    if item is None:
        # Legacy tables without classifications treat listed columns as approved.
        return column.lower() in table.column_set()
    return item.status == "approved"


def is_queryable(table: TablePolicy, column: str) -> bool:
    item = classification_for(table, column)
    if item is None:
        return column.lower() in table.column_set()
    if item.status != "approved":
        return False
    if item.attach_on_human_decode:
        return False
    return item.action != "block"


def query_block_reason(table: TablePolicy, column: str) -> str | None:
    item = classification_for(table, column)
    if item is None:
        if column.lower() not in table.column_set():
            return f"Column '{column}' is not allowlisted on {table.table}."
        return None
    if item.status != "approved":
        return (
            f"Column '{column}' on {table.table} is {item.status} and cannot be queried "
            "until a reviewer approves its Safe Harbor classification."
        )
    if item.action == "block":
        category = f"Safe Harbor {item.safe_harbor}" if item.safe_harbor else "high-risk field"
        return (
            f"Column '{column}' on {table.table} is blocked ({category}). "
            "Approve a safer handling action before querying it."
        )
    if item.attach_on_human_decode:
        return (
            f"Column '{column}' on {table.table} is human-only and cannot be queried by agents. "
            "It is attached during audited human decode."
        )
    return None


def derive_legacy_classification(table: TablePolicy, column: str) -> ColumnClassification:
    lowered = column.lower()
    identifiers = {c.lower() for c in table.direct_identifiers}
    dates = {c.lower() for c in table.date_columns}
    entities = {c.lower() for c in table.entity_id_columns}
    groups = {c.lower() for c in table.groupable_columns}
    measures = {c.lower() for c in table.measure_columns}

    hipaa = bool(table.phi)
    safe_harbor: int | None = None
    action = "allow"
    risk_class = "non_phi"
    rationale = "Derived from the existing allowlist handling lists."

    if lowered in entities:
        hipaa = True
        safe_harbor = 18
        action = "tokenize"
        risk_class = "direct_identifier"
        rationale = "Entity identifier derived from entity_id_columns; tokenized in Mode 2."
    elif lowered in identifiers:
        hipaa = True
        risk_class = "direct_identifier"
        action = "strip"
        if lowered in dates or any(token in lowered for token in ("date", "dob", "birth")):
            safe_harbor = 3
            rationale = "Direct identifier and date derived from the existing policy lists."
        elif any(token in lowered for token in ("name", "provider")):
            safe_harbor = 1
            rationale = "Name identifier derived from direct_identifiers."
        elif any(token in lowered for token in ("phone", "tel", "mobile")):
            safe_harbor = 4
            rationale = "Telephone identifier derived from direct_identifiers."
        elif "fax" in lowered:
            safe_harbor = 5
            rationale = "Fax identifier derived from direct_identifiers."
        elif "email" in lowered or "mail" in lowered:
            safe_harbor = 6
            rationale = "Email identifier derived from direct_identifiers."
        elif any(token in lowered for token in ("address", "city", "zip", "postal", "county")):
            safe_harbor = 2
            action = "strip"
            rationale = (
                "Sub-state geography derived from direct_identifiers; stripped from Mode 2 "
                "output and blocked in Mode 1. New scans recommend block until reviewed."
            )
        elif "ssn" in lowered or "social" in lowered:
            safe_harbor = 7
            rationale = "Social Security number derived from direct_identifiers."
        else:
            safe_harbor = 18
            rationale = "Direct identifier derived from direct_identifiers."
    elif lowered in dates:
        hipaa = True
        safe_harbor = 3
        action = "date_shift"
        risk_class = "direct_identifier"
        rationale = "Date column derived from date_columns; shifted in Mode 2."
    elif lowered in groups:
        action = "allow_state" if lowered in {"state", "st"} else "allow_group"
        risk_class = "quasi_identifier" if table.phi else "non_phi"
        hipaa = bool(table.phi)
        if action == "allow_state":
            safe_harbor = 2
            rationale = "State is Safe Harbor geography that may be grouped."
        else:
            rationale = "Grouping dimension derived from groupable_columns."
    elif lowered in measures:
        action = "allow_measure"
        risk_class = "non_phi"
        hipaa = False
        rationale = "Measure column derived from measure_columns."
    elif not table.phi:
        action = "allow"
        risk_class = "non_phi"
        hipaa = False
        rationale = "Non-PHI pass-through column derived from the existing allowlist."
    else:
        action = "allow"
        risk_class = "quasi_identifier"
        hipaa = True
        rationale = "Allowlisted operational column derived from the existing policy."

    return ColumnClassification(
        hipaa=hipaa,
        safe_harbor=safe_harbor,
        action=action,  # type: ignore[arg-type]
        status="approved",
        confidence=1.0,
        source="human",
        rationale=rationale,
        risk_class=risk_class,  # type: ignore[arg-type]
        reviewed_by="policy",
        reviewed_at=_now(),
    )


def ensure_classifications(table: TablePolicy) -> None:
    lookup = _canonical_map(table)
    if not table.columns:
        table.columns = list(lookup.values())
    if table.column_classifications:
        normalized: dict[str, ColumnClassification] = {}
        for name, item in table.column_classifications.items():
            canonical = lookup.get(name.lower(), name)
            if item.action not in VALID_ACTIONS:
                item.action = default_action_for(item.safe_harbor, column_name=canonical)  # type: ignore[assignment]
            normalized[canonical] = item
            if canonical not in table.columns and all(c.lower() != canonical.lower() for c in table.columns):
                table.columns.append(canonical)
        for column in table.columns:
            if column not in normalized and column.lower() not in {k.lower() for k in normalized}:
                pending = derive_legacy_classification(table, column)
                pending.status = "needs_review"
                pending.source = "auto"
                pending.confidence = 0.4
                pending.reviewed_by = None
                pending.reviewed_at = None
                pending.rationale = "Column is listed in the policy but has no Safe Harbor classification."
                normalized[column] = pending
        table.column_classifications = normalized
        sync_lists_from_classifications(table)
        return

    table.column_classifications = {
        column: derive_legacy_classification(table, column) for column in table.columns
    }


def sync_lists_from_classifications(table: TablePolicy) -> None:
    """Rebuild Mode 1 / Mode 2 handling lists from approved classifications."""
    direct: list[str] = []
    dates: list[str] = []
    groups: list[str] = []
    measures: list[str] = []
    entity_ids: dict[str, str] = {}
    existing_entities = {k.lower(): (k, v) for k, v in table.entity_id_columns.items()}

    for column in table.columns:
        item = classification_for(table, column)
        if item is None or item.status != "approved":
            continue
        action = item.action
        if action in STRIP_ACTIONS or (action == "block" and item.hipaa):
            direct.append(column)
        if action in DATE_ACTIONS or item.safe_harbor == 3:
            if column not in dates:
                dates.append(column)
        if action in GROUP_ACTIONS:
            groups.append(column)
        if action in MEASURE_ACTIONS:
            measures.append(column)
        if action in TOKEN_ACTIONS:
            previous = existing_entities.get(column.lower())
            prefix = previous[1] if previous else (table.token_prefix or column[:3].upper())
            entity_ids[column] = prefix
        if action == "zip3" and column not in groups:
            # 3-digit ZIP may be grouped after generalization, still treated as geography.
            pass

    table.direct_identifiers = direct
    table.date_columns = dates
    table.groupable_columns = groups
    table.measure_columns = measures
    if entity_ids:
        table.entity_id_columns = entity_ids
    if table.entity_key and table.entity_key not in table.entity_id_columns:
        # Keep the configured entity key tokenized even if a reviewer has not retagged it yet.
        key_item = classification_for(table, table.entity_key)
        if key_item is None or (key_item.status == "approved" and key_item.action == "tokenize"):
            prefix = existing_entities.get(table.entity_key.lower(), (table.entity_key, table.token_prefix or "ID"))[1]
            table.entity_id_columns[table.entity_key] = prefix


def classification_public(column: str, item: ColumnClassification) -> dict[str, Any]:
    return {
        "column": column,
        "hipaa": item.hipaa,
        "safe_harbor": item.safe_harbor,
        "action": item.action,
        "status": item.status,
        "confidence": item.confidence,
        "source": item.source,
        "rationale": item.rationale,
        "risk_class": item.risk_class,
        "reviewed_by": item.reviewed_by,
        "reviewed_at": item.reviewed_at,
        "notes": item.notes,
        "sql_type": item.sql_type,
        "attach_on_human_decode": bool(item.attach_on_human_decode),
    }
