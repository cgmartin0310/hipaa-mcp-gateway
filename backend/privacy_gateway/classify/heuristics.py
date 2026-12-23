"""Deterministic Safe Harbor suggestions from column names and SQL types."""

from __future__ import annotations

import re
from typing import Any

from privacy_gateway.classify.patterns import strongest_pattern
from privacy_gateway.policy.safe_harbor import default_action_for

_NON_ALNUM = re.compile(r"[^a-z0-9]+")

_NAME_TOKENS = {
    "name",
    "firstname",
    "lastname",
    "fullname",
    "patientfirstname",
    "patientlastname",
    "membername",
    "givenname",
    "surname",
    "middlename",
}
_GEO_BLOCK = {"address", "street", "city", "county", "zip", "zipcode", "postal", "postalcode", "geocode"}
_STATE = {"state", "st", "province"}
_DATE_TOKENS = {"date", "dob", "birth", "datetime", "timestamp", "admitted", "discharged", "died"}
_PHONE = {"phone", "telephone", "mobile", "cellphone", "tel"}
_FAX = {"fax", "facsimile"}
_EMAIL = {"email", "mail", "e-mail"}
_SSN = {"ssn", "socialsecurity", "social"}
_MRN = {"mrn", "medicalrecord", "medicalrecordnumber", "chartnumber"}
_PLAN = {"beneficiary", "healthplan", "membernumber", "subscriber"}
_ACCOUNT = {"account", "accountnumber", "acct"}
_LICENSE = {"license", "licence", "certificate", "certificatenumber", "npi"}
_VEHICLE = {"vin", "vehicle", "licenseplate", "plate"}
_DEVICE = {"device", "deviceserial", "serialnumber", "udi"}
_URL = {"url", "uri", "website", "homepage"}
_IP = {"ip", "ipaddress", "ipv4", "ipv6"}
_BIOMETRIC = {"biometric", "fingerprint", "voiceprint", "retina", "iris"}
_PHOTO = {"photo", "photograph", "image", "face", "portrait", "headshot"}
_FREE_TEXT = {"note", "notes", "comment", "comments", "narrative", "freetext", "description", "remark", "remarks"}
_MEASURE = {"amount", "count", "minutes", "hours", "rate", "units", "qty", "quantity", "duration", "score", "total"}
_GROUP = {"status", "type", "gender", "sex", "priority", "specialty", "clinic", "clinicid", "payer", "servicetype"}
_ENTITY = {"id", "key", "patientid", "memberkey", "appointmentid", "referralid", "visitkey"}

_DATE_TYPES = {"date", "timestamp", "timestamptz", "timestamp without time zone", "timestamp with time zone"}
_NUMERIC_TYPES = {"integer", "bigint", "smallint", "numeric", "decimal", "real", "double precision", "double", "money"}
_TEXT_TYPES = {"text", "character varying", "varchar", "character", "char", "citext"}


def _norm(name: str) -> str:
    return _NON_ALNUM.sub("", name.lower())


def _tokens(name: str) -> set[str]:
    spaced = re.sub(r"([a-z])([A-Z])", r"\1 \2", name)
    parts = {part for part in _NON_ALNUM.split(spaced.lower()) if part}
    parts.add(_norm(name))
    return parts


def _hit(tokens: set[str], catalog: set[str]) -> bool:
    return bool(tokens & catalog) or any(token in catalog for token in tokens)


def classify_column(
    column: str,
    *,
    sql_type: str | None = None,
    table_phi: bool = True,
    pattern_counts: dict[str, int] | None = None,
) -> dict[str, Any]:
    tokens = _tokens(column)
    compact = _norm(column)
    dtype = (sql_type or "").lower()
    suggestion: dict[str, Any]

    if _hit(tokens, _FREE_TEXT) or compact.endswith("notes") or compact.endswith("comment"):
        suggestion = _result(
            hipaa=True,
            safe_harbor=18,
            action="block",
            confidence=0.9,
            risk_class="free_text",
            rationale="Free-text or unstructured field; high re-identification risk and blocked unless explicitly approved.",
        )
    elif _hit(tokens, _SSN) or compact.endswith("ssn"):
        suggestion = _ident(7, column, 0.97, "Column name matches a Social Security number field.")
    elif _hit(tokens, _EMAIL) or "email" in compact:
        suggestion = _ident(6, column, 0.96, "Column name matches an email address field.")
    elif _hit(tokens, _FAX):
        suggestion = _ident(5, column, 0.95, "Column name matches a fax number field.")
    elif _hit(tokens, _PHONE) or compact.endswith("phone"):
        suggestion = _ident(4, column, 0.95, "Column name matches a telephone number field.")
    elif _hit(tokens, _IP) or compact in {"ip", "ipaddress"}:
        suggestion = _ident(15, column, 0.94, "Column name matches an IP address field.")
    elif _hit(tokens, _URL):
        suggestion = _ident(14, column, 0.93, "Column name matches a URL field.")
    elif _hit(tokens, _BIOMETRIC):
        suggestion = _ident(16, column, 0.95, "Column name matches a biometric identifier.")
    elif _hit(tokens, _PHOTO):
        suggestion = _ident(17, column, 0.9, "Column name matches a photographic image field.")
    elif _hit(tokens, _VEHICLE):
        suggestion = _ident(12, column, 0.92, "Column name matches a vehicle identifier.")
    elif _hit(tokens, _DEVICE):
        suggestion = _ident(13, column, 0.9, "Column name matches a device identifier or serial number.")
    elif _hit(tokens, _MRN):
        suggestion = _ident(8, column, 0.93, "Column name matches a medical record number.")
    elif _hit(tokens, _PLAN):
        suggestion = _ident(9, column, 0.88, "Column name matches a health plan beneficiary number.")
    elif _hit(tokens, _ACCOUNT):
        suggestion = _ident(10, column, 0.86, "Column name matches an account number.")
    elif _hit(tokens, _LICENSE):
        suggestion = _ident(11, column, 0.86, "Column name matches a certificate or license number.")
    elif _hit(tokens, _STATE) or compact == "state":
        suggestion = _result(
            hipaa=True,
            safe_harbor=2,
            action="allow_state",
            confidence=0.9,
            risk_class="quasi_identifier",
            rationale="State-level geography is permitted under Safe Harbor and may be grouped.",
        )
    elif _hit(tokens, _GEO_BLOCK) or any(compact.endswith(item) for item in ("address", "city", "zip", "zipcode")):
        action = "block"
        rationale = "Sub-state geography (address, city, or full ZIP) is blocked by default under Safe Harbor."
        suggestion = _result(
            hipaa=True,
            safe_harbor=2,
            action=action,
            confidence=0.94,
            risk_class="direct_identifier",
            rationale=rationale,
        )
    elif _hit(tokens, _NAME_TOKENS) or compact.endswith("name") or "firstname" in compact or "lastname" in compact:
        suggestion = _ident(1, column, 0.96, "Column name matches a personal name field.")
    elif "age" == compact or compact.endswith("age"):
        suggestion = _result(
            hipaa=True,
            safe_harbor=3,
            action="age_90_plus",
            confidence=0.84,
            risk_class="direct_identifier",
            rationale="Age fields must aggregate values over 89 into a 90+ bucket.",
        )
    elif _hit(tokens, _DATE_TOKENS) or dtype in _DATE_TYPES or compact.endswith("date") or compact.endswith("day"):
        action = "strip" if any(token in compact for token in ("birth", "dob", "death")) else "date_shift"
        suggestion = _result(
            hipaa=True,
            safe_harbor=3,
            action=action,
            confidence=0.9 if dtype in _DATE_TYPES or compact.endswith("date") else 0.72,
            risk_class="direct_identifier",
            rationale="Date element related to an individual; Mode 2 shifts dates and Mode 1 blocks raw MIN/MAX.",
        )
    elif compact.endswith("id") or compact.endswith("key") or _hit(tokens, _ENTITY):
        suggestion = _ident(18, column, 0.88, "Column name looks like a unique identifying key or code.")
        suggestion["action"] = "tokenize"
    elif _hit(tokens, _MEASURE) or (dtype in _NUMERIC_TYPES and not table_phi):
        suggestion = _result(
            hipaa=False,
            safe_harbor=None,
            action="allow_measure",
            confidence=0.8 if dtype in _NUMERIC_TYPES else 0.68,
            risk_class="non_phi",
            rationale="Numeric operational measure; candidate for Mode 1 SUM/AVG after review.",
        )
    elif _hit(tokens, _GROUP):
        suggestion = _result(
            hipaa=bool(table_phi),
            safe_harbor=None,
            action="allow_group",
            confidence=0.78,
            risk_class="quasi_identifier" if table_phi else "non_phi",
            rationale="Low-cardinality operational attribute; candidate grouping dimension under k-anonymity.",
        )
    elif not table_phi:
        suggestion = _result(
            hipaa=False,
            safe_harbor=None,
            action="allow",
            confidence=0.7,
            risk_class="non_phi",
            rationale="Table is marked non-PHI; column still requires approval before exposure.",
        )
    else:
        suggestion = _result(
            hipaa=True,
            safe_harbor=None,
            action="block",
            confidence=0.35,
            risk_class="quasi_identifier",
            rationale="No strong Safe Harbor match. Fail closed until a reviewer classifies the column.",
        )

    if pattern_counts:
        suggestion = _apply_patterns(suggestion, pattern_counts)
    suggestion["sql_type"] = sql_type
    suggestion["source"] = "auto"
    suggestion["status"] = "needs_review"
    return suggestion


def _ident(safe_harbor: int, column: str, confidence: float, rationale: str) -> dict[str, Any]:
    return _result(
        hipaa=True,
        safe_harbor=safe_harbor,
        action=default_action_for(safe_harbor, column_name=column),
        confidence=confidence,
        risk_class="direct_identifier",
        rationale=rationale,
    )


def _result(
    *,
    hipaa: bool,
    safe_harbor: int | None,
    action: str,
    confidence: float,
    risk_class: str,
    rationale: str,
) -> dict[str, Any]:
    return {
        "hipaa": hipaa,
        "safe_harbor": safe_harbor,
        "action": action,
        "confidence": confidence,
        "risk_class": risk_class,
        "rationale": rationale,
    }


_PATTERN_MAP = {
    "ssn": (7, "strip", "Sampled values matched a Social Security number pattern."),
    "email": (6, "strip", "Sampled values matched an email address pattern."),
    "phone": (4, "strip", "Sampled values matched a telephone number pattern."),
    "ip": (15, "strip", "Sampled values matched an IP address pattern."),
    "url": (14, "strip", "Sampled values matched a URL pattern."),
    "zip": (2, "block", "Sampled values matched a ZIP code pattern; full ZIP is blocked by default."),
    "dob": (3, "strip", "Sampled values matched a date-of-birth pattern."),
}


def _apply_patterns(suggestion: dict[str, Any], counts: dict[str, int]) -> dict[str, Any]:
    sampled = int(counts.get("sampled") or 0)
    pattern = strongest_pattern(counts)
    if not pattern or sampled <= 0:
        suggestion["rationale"] += " Bounded in-VPC sampling found no identifier patterns."
        return suggestion
    hits = int(counts.get(pattern) or 0)
    safe_harbor, action, rationale = _PATTERN_MAP[pattern]
    updated = dict(suggestion)
    updated["hipaa"] = True
    updated["safe_harbor"] = safe_harbor
    updated["action"] = action
    updated["risk_class"] = "direct_identifier"
    updated["confidence"] = min(0.99, max(float(suggestion.get("confidence") or 0), 0.8 + (hits / sampled) * 0.19))
    updated["rationale"] = (
        f"{rationale} {hits} of {sampled} sampled values matched. "
        "Sample values stayed inside the gateway and were not returned or logged."
    )
    return updated
