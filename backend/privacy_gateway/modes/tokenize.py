"""Mode 2: tokenize entity IDs, strip direct identifiers, shift dates."""

from __future__ import annotations

from datetime import date, datetime, timedelta
from typing import Any
from uuid import uuid4

from privacy_gateway.policy.classification import classification_for, is_queryable
from privacy_gateway.policy.models import TablePolicy
from privacy_gateway.vault.crypto import derive_session_key, hmac_token, patient_date_offset
from privacy_gateway.vault.store import TokenVault


def new_session_id() -> str:
    return f"sess_{uuid4().hex}"


def _parse_date(value: Any) -> date | None:
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value)[:10]
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def _zip3(value: Any) -> Any:
    if value is None:
        return None
    digits = "".join(ch for ch in str(value) if ch.isdigit())
    if len(digits) < 3:
        return "000"
    return digits[:3]


def _age_90_plus(value: Any) -> Any:
    if value is None or value == "":
        return value
    try:
        age = int(float(value))
    except (TypeError, ValueError):
        return value
    return 90 if age > 89 else age


def _year_only(value: Any) -> Any:
    parsed = _parse_date(value)
    if parsed is None:
        text = str(value)
        return text[:4] if len(text) >= 4 and text[:4].isdigit() else None
    return f"{parsed.year:04d}"


def _shift(value: Any, offset: int) -> Any:
    parsed = _parse_date(value)
    if parsed is None:
        return value
    return (parsed + timedelta(days=offset)).isoformat()


def _days_between(start: Any, end: Any) -> int | None:
    a = _parse_date(start)
    b = _parse_date(end) if not isinstance(end, date) else end
    if isinstance(end, date) and not isinstance(end, datetime):
        b = end
    if a is None or b is None:
        return None
    return (b - a).days


def tokenize_rows(
    rows: list[dict[str, Any]],
    table: TablePolicy,
    vault: TokenVault,
    master_key: bytes,
    *,
    session_id: str | None,
    as_of: date | None = None,
    shift_min_days: int = 15,
    shift_max_days: int = 60,
) -> tuple[str, list[dict[str, Any]], dict[str, Any]]:
    session = session_id or new_session_id()
    session_key = derive_session_key(master_key, session)
    try:
        payload = vault.get(session)
    except Exception:
        payload = {"tokens": {}, "reverse": {}, "offsets": {}, "table": table.table}

    tokens: dict[str, str] = payload.setdefault("tokens", {})
    reverse: dict[str, dict[str, str]] = payload.setdefault("reverse", {})
    offsets: dict[str, int] = payload.setdefault("offsets", {})
    today = as_of or date.today()
    rules_min = shift_min_days
    rules_max = shift_max_days

    identifiers = {c.lower() for c in table.direct_identifiers}
    date_cols = {c.lower() for c in table.date_columns}
    entity_map = {k.lower(): v for k, v in table.entity_id_columns.items()}
    if not table.entity_key:
        raise ValueError(f"PHI table {table.table} is missing entity_key in the policy.")

    output: list[dict[str, Any]] = []
    for row in rows:
        normalized = {k.strip('"'): v for k, v in row.items()}
        patient_id = str(
            normalized.get(table.entity_key)
            or next((normalized[k] for k in normalized if k.lower() == table.entity_key.lower()), "")
            or ""
        )
        if patient_id and patient_id not in offsets:
            offsets[patient_id] = patient_date_offset(session_key, patient_id, rules_min, rules_max)
        offset = offsets.get(patient_id, 0)

        decoded_identity = {
            key: normalized.get(key)
            for key in list(table.direct_identifiers) + list(table.entity_id_columns) + list(table.date_columns)
            if key in normalized
        }

        out: dict[str, Any] = {}
        for key, value in normalized.items():
            lowered = key.lower()
            if not is_queryable(table, key):
                continue
            item = classification_for(table, key)
            action = item.action if item else None
            if lowered in identifiers or action == "strip":
                continue
            if action == "block":
                continue
            if item and item.attach_on_human_decode:
                continue
            if lowered in entity_map and value is not None:
                prefix = entity_map[lowered]
                token = hmac_token(session_key, prefix, str(value))
                tokens[token] = str(value)
                reverse[token] = {
                    "column": key,
                    "value": str(value),
                    "patient_id": patient_id,
                    "identity": decoded_identity,
                    "offset": offset,
                }
                out[key] = token
                continue
            if action == "zip3":
                out[key] = _zip3(value)
                continue
            if action == "age_90_plus":
                out[key] = _age_90_plus(value)
                continue
            if action == "truncate_year":
                out[key] = _year_only(value)
                continue
            if lowered in date_cols or action == "date_shift":
                out[key] = _shift(value, offset)
                continue
            out[key] = value

        for interval_name, spec in table.relative_intervals.items():
            start = normalized.get(spec.from_column)
            if spec.to_column == "today":
                end: Any = today
            else:
                end = normalized.get(spec.to_column)
            if spec.when_null and normalized.get(spec.when_null) not in (None, ""):
                continue
            out[interval_name] = _days_between(start, end)

        output.append(out)

    payload["tokens"] = tokens
    payload["reverse"] = reverse
    payload["offsets"] = offsets
    payload["table"] = table.table
    payload["schema"] = table.schema_name
    payload["entity_key"] = table.entity_key
    payload["date_columns"] = list(table.date_columns)
    payload["direct_identifiers"] = list(table.direct_identifiers)
    payload["last_rows"] = output
    vault.put(session, payload)
    return session, output, payload


def decode_payload(
    vault: TokenVault,
    session_id: str,
    text: str | None = None,
    rows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    payload = vault.get(session_id)
    reverse: dict[str, dict[str, Any]] = payload.get("reverse", {})
    offsets: dict[str, int] = payload.get("offsets", {})

    def decode_value(value: Any) -> Any:
        if isinstance(value, str) and value in reverse:
            return reverse[value]["value"]
        return value

    if not rows:
        rows = payload.get("last_rows") or None

    decoded_rows = None
    if rows:
        decoded_rows = []
        for row in rows:
            item = {}
            identity = None
            offset = 0
            for key, value in row.items():
                if isinstance(value, str) and value in reverse:
                    meta = reverse[value]
                    identity = meta.get("identity") or identity
                    offset = int(meta.get("offset") or 0)
                    item[key] = meta["value"]
                else:
                    item[key] = value
            # Unshift dates first, then restore original identity values.
            if offset:
                date_keys = {c.lower() for c in payload.get("date_columns", [])}
                for key, value in list(item.items()):
                    parsed = _parse_date(value)
                    if parsed and key.lower() in date_keys:
                        item[key] = (parsed - timedelta(days=offset)).isoformat()
            if identity:
                # Restore only stripped direct identifiers. Entity IDs and dates
                # must come from the row's own tokens, not the last row for that entity.
                allowed = {c.lower() for c in payload.get("direct_identifiers", [])}
                for ident_key, ident_val in identity.items():
                    if ident_key.lower() in allowed:
                        item[ident_key] = ident_val
            decoded_rows.append(item)

    decoded_text = text
    replacements = {}
    if text:
        decoded_text = text
        for token, meta in reverse.items():
            if token in decoded_text:
                real = meta["value"]
                decoded_text = decoded_text.replace(token, real)
                replacements[token] = {
                    "value": real,
                    "column": meta.get("column"),
                    "identity": meta.get("identity"),
                }

    return {
        "session_id": session_id,
        "decoded_text": decoded_text,
        "decoded_rows": decoded_rows,
        "replacements": replacements,
        "token_count": len(reverse),
        "patient_count": len(offsets),
    }
