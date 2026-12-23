"""HIPAA Safe Harbor identifier catalog (45 CFR §164.514(b)(2))."""

from __future__ import annotations

from typing import Any, Literal

HandlingAction = Literal[
    "strip",
    "tokenize",
    "date_shift",
    "truncate_year",
    "allow_state",
    "zip3",
    "age_90_plus",
    "allow_group",
    "allow_measure",
    "allow",
    "block",
]

ClassificationStatus = Literal["approved", "needs_review", "unclassified"]
ClassificationSource = Literal["auto", "human"]
RiskClass = Literal["direct_identifier", "quasi_identifier", "free_text", "non_phi"]

HANDLING_ACTIONS: dict[str, dict[str, str]] = {
    "strip": {
        "label": "Strip",
        "description": "Mode 2 removes the value after fetch; Mode 1 cannot project it.",
    },
    "tokenize": {
        "label": "Tokenize",
        "description": "Mode 2 replaces the value with a per-session token; Mode 1 blocks it.",
    },
    "date_shift": {
        "label": "Date-shift",
        "description": "Mode 2 shifts the date; Mode 1 allows DATE_TRUNC only and blocks raw MIN/MAX.",
    },
    "truncate_year": {
        "label": "Truncate to year",
        "description": "Keep the year only. Mode 1 grouping uses YEAR/DATE_TRUNC year.",
    },
    "allow_state": {
        "label": "Allow state",
        "description": "State-level geography may be grouped in Mode 1 and returned in Mode 2.",
    },
    "zip3": {
        "label": "3-digit ZIP",
        "description": "Optional Safe Harbor generalization: emit only the first three ZIP digits.",
    },
    "age_90_plus": {
        "label": "Age 90+ aggregate",
        "description": "Ages over 89 are aggregated to 90+ before leaving the gateway.",
    },
    "allow_group": {
        "label": "Allow group",
        "description": "Approved Mode 1 grouping dimension under k-anonymity.",
    },
    "allow_measure": {
        "label": "Allow measure",
        "description": "Approved numeric measure for SUM/AVG in Mode 1.",
    },
    "allow": {
        "label": "Allow",
        "description": "Non-PHI operational field that may pass through after approval.",
    },
    "block": {
        "label": "Block",
        "description": "Never expose. Queries that name this column fail closed.",
    },
}

SAFE_HARBOR_IDENTIFIERS: list[dict[str, Any]] = [
    {
        "id": 1,
        "code": "names",
        "label": "Names",
        "description": "Patient, relative, employer, or household member names.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 2,
        "code": "geography",
        "label": "Geographic subdivisions smaller than a state",
        "description": (
            "Street address, city, county, precinct, ZIP code, and equivalent geocodes. "
            "State is allowed. Optional 3-digit ZIP generalization is available when approved."
        ),
        "default_action": "block",
        "mode1_default": "block",
        "mode2_default": "block",
        "risk_class": "direct_identifier",
    },
    {
        "id": 3,
        "code": "dates",
        "label": "Dates and ages over 89",
        "description": (
            "All elements of dates (except year) related to an individual, including birth, "
            "admission, discharge, and death dates, plus ages over 89."
        ),
        "default_action": "date_shift",
        "mode1_default": "date_trunc",
        "mode2_default": "date_shift",
        "risk_class": "direct_identifier",
    },
    {
        "id": 4,
        "code": "telephone",
        "label": "Telephone numbers",
        "description": "Voice telephone numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 5,
        "code": "fax",
        "label": "Fax numbers",
        "description": "Facsimile numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 6,
        "code": "email",
        "label": "Electronic mail addresses",
        "description": "Email addresses.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 7,
        "code": "ssn",
        "label": "Social Security numbers",
        "description": "Social Security numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 8,
        "code": "mrn",
        "label": "Medical record numbers",
        "description": "Medical record numbers.",
        "default_action": "tokenize",
        "mode1_default": "block",
        "mode2_default": "tokenize",
        "risk_class": "direct_identifier",
    },
    {
        "id": 9,
        "code": "health_plan",
        "label": "Health plan beneficiary numbers",
        "description": "Health plan beneficiary numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 10,
        "code": "account",
        "label": "Account numbers",
        "description": "Account numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 11,
        "code": "certificate",
        "label": "Certificate or license numbers",
        "description": "Certificate and license numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 12,
        "code": "vehicle",
        "label": "Vehicle identifiers and serial numbers",
        "description": "Vehicle identifiers, serial numbers, and license plates.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 13,
        "code": "device",
        "label": "Device identifiers and serial numbers",
        "description": "Device identifiers and serial numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 14,
        "code": "url",
        "label": "Web URLs",
        "description": "Web Universal Resource Locators.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 15,
        "code": "ip",
        "label": "IP addresses",
        "description": "Internet Protocol address numbers.",
        "default_action": "strip",
        "mode1_default": "block",
        "mode2_default": "strip",
        "risk_class": "direct_identifier",
    },
    {
        "id": 16,
        "code": "biometric",
        "label": "Biometric identifiers",
        "description": "Fingerprints, voiceprints, and other biometric identifiers.",
        "default_action": "block",
        "mode1_default": "block",
        "mode2_default": "block",
        "risk_class": "direct_identifier",
    },
    {
        "id": 17,
        "code": "photo",
        "label": "Full-face photographs",
        "description": "Full-face photographic images and comparable images.",
        "default_action": "block",
        "mode1_default": "block",
        "mode2_default": "block",
        "risk_class": "direct_identifier",
    },
    {
        "id": 18,
        "code": "other_id",
        "label": "Any other unique identifying number, characteristic, or code",
        "description": "Any other unique identifying number, characteristic, or code, including entity keys.",
        "default_action": "tokenize",
        "mode1_default": "block",
        "mode2_default": "tokenize",
        "risk_class": "direct_identifier",
    },
]

IDENTIFIER_BY_ID = {item["id"]: item for item in SAFE_HARBOR_IDENTIFIERS}
IDENTIFIER_BY_CODE = {item["code"]: item for item in SAFE_HARBOR_IDENTIFIERS}

VALID_ACTIONS = set(HANDLING_ACTIONS)
VALID_STATUSES = {"approved", "needs_review", "unclassified"}
VALID_SOURCES = {"auto", "human"}
VALID_RISK_CLASSES = {"direct_identifier", "quasi_identifier", "free_text", "non_phi"}

STRIP_ACTIONS = {"strip"}
BLOCK_ACTIONS = {"block"}
DATE_ACTIONS = {"date_shift", "truncate_year"}
GROUP_ACTIONS = {"allow_group", "allow_state"}
TOKEN_ACTIONS = {"tokenize"}
MEASURE_ACTIONS = {"allow_measure"}
EXPOSE_IN_MODE2_QUERY = {
    "strip",
    "tokenize",
    "date_shift",
    "truncate_year",
    "allow_state",
    "zip3",
    "age_90_plus",
    "allow_group",
    "allow_measure",
    "allow",
}


def identifier_or_none(value: int | None) -> dict[str, Any] | None:
    if value is None:
        return None
    return IDENTIFIER_BY_ID.get(int(value))


def default_action_for(safe_harbor: int | None, *, column_name: str = "") -> str:
    if safe_harbor is None:
        return "allow"
    ident = IDENTIFIER_BY_ID.get(int(safe_harbor))
    if not ident:
        return "block"
    lowered = column_name.lower().replace("_", "")
    if safe_harbor == 2 and lowered in {"state", "st", "province", "region"}:
        return "allow_state"
    if safe_harbor == 3 and any(token in lowered for token in ("birth", "dob", "death", "deceased")):
        return "strip"
    return str(ident["default_action"])


def catalog_payload() -> dict[str, Any]:
    return {
        "regulation": "45 CFR §164.514(b)(2)",
        "method": "Safe Harbor",
        "identifiers": SAFE_HARBOR_IDENTIFIERS,
        "handling_actions": HANDLING_ACTIONS,
        "notes": [
            "Sub-state geography is blocked by default. State may be grouped.",
            "Full ZIP codes are blocked unless a reviewer explicitly approves 3-digit generalization.",
            "Dates are date-shifted in Mode 2 and cannot be exposed as raw MIN/MAX values in Mode 1.",
            "Free-text and unstructured fields are high-risk and blocked unless explicitly approved.",
            "Ages over 89 must be aggregated into a 90+ bucket.",
        ],
    }
