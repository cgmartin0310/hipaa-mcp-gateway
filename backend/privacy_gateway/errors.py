"""Structured gateway errors."""

from __future__ import annotations

from typing import Any


class GatewayError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        *,
        http_status: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.details = details or {}

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "error": self.code,
            "message": self.message,
        }
        if self.details:
            payload["details"] = self.details
        return payload


class PolicyViolation(GatewayError):
    def __init__(self, reason: str, *, details: dict[str, Any] | None = None) -> None:
        super().__init__(
            "POLICY_VIOLATION",
            reason,
            http_status=403,
            details=details,
        )
        self.reason = reason


class AuthError(GatewayError):
    def __init__(self, message: str = "Authentication required") -> None:
        super().__init__("UNAUTHORIZED", message, http_status=401)


class NotFoundError(GatewayError):
    def __init__(self, message: str) -> None:
        super().__init__("NOT_FOUND", message, http_status=404)
