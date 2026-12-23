"""Database adapter protocol."""

from __future__ import annotations

from typing import Any, Protocol


class QueryAdapter(Protocol):
    dialect: str
    name: str

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        ...

    def execute_params(self, sql: str, params: tuple | list) -> tuple[list[str], list[dict[str, Any]]]:
        ...

    def close(self) -> None:
        ...
