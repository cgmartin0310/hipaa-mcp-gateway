"""In-process pattern detectors. Sample values never leave this module."""

from __future__ import annotations

import re
from typing import Any, Iterable

_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)
_PHONE = re.compile(r"\b(?:\+?1[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL = re.compile(r"\bhttps?://[^\s]+", re.I)
_ZIP = re.compile(r"\b\d{5}(?:-\d{4})?\b")
_DOB = re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b")

PATTERN_NAMES = ("ssn", "email", "phone", "ip", "url", "zip", "dob")


def count_patterns(values: Iterable[Any]) -> dict[str, int]:
    counts = {name: 0 for name in PATTERN_NAMES}
    for raw in values:
        if raw is None:
            continue
        text = str(raw).strip()
        if not text:
            continue
        if _SSN.search(text):
            counts["ssn"] += 1
        if _EMAIL.search(text):
            counts["email"] += 1
        if _PHONE.search(text):
            counts["phone"] += 1
        if _IP.search(text):
            counts["ip"] += 1
        if _URL.search(text):
            counts["url"] += 1
        if _ZIP.fullmatch(text) or _ZIP.search(text):
            counts["zip"] += 1
        if _DOB.search(text):
            counts["dob"] += 1
    return counts


def strongest_pattern(counts: dict[str, int]) -> str | None:
    sampled_hits = [(name, counts.get(name, 0)) for name in PATTERN_NAMES]
    sampled_hits.sort(key=lambda item: item[1], reverse=True)
    if not sampled_hits or sampled_hits[0][1] <= 0:
        return None
    return sampled_hits[0][0]
