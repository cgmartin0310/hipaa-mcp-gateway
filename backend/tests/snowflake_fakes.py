"""In-memory Snowflake connector doubles. Never opens a network connection."""

from __future__ import annotations

from typing import Any


class FakeSnowflakeCursor:
    def __init__(self, connection: "FakeSnowflakeConnection") -> None:
        self.connection = connection
        self.description = None
        self._rows: list[dict[str, Any]] = []

    def __enter__(self) -> "FakeSnowflakeCursor":
        return self

    def __exit__(self, *args: object) -> None:
        return None

    def execute(self, sql: str, params: tuple | list | None = None) -> None:
        self.connection.statements.append((sql, params))
        lowered = " ".join(sql.lower().split())
        if "current_version" in lowered:
            self.description = [("VERSION",), ("USERNAME",), ("ROLE",), ("WAREHOUSE",), ("DATABASE",), ("SCHEMA",)]
            self._rows = [
                {
                    "VERSION": "8.0.0",
                    "USERNAME": self.connection.user,
                    "ROLE": self.connection.role,
                    "WAREHOUSE": self.connection.warehouse,
                    "DATABASE": self.connection.database,
                    "SCHEMA": self.connection.schema,
                }
            ]
            return
        if lowered.startswith("show grants"):
            if self.connection.restrict_grants:
                raise RuntimeError("SHOW GRANTS is restricted")
            self.description = [("privilege",), ("granted_on",), ("name",)]
            self._rows = list(self.connection.grants)
            return
        if "information_schema.tables" in lowered:
            self.description = [("SCHEMA",), ("TABLE_COUNT",)]
            self._rows = [{"SCHEMA": "PREP", "TABLE_COUNT": 2}]
            return
        if "information_schema.columns" in lowered:
            self.description = [
                ("TABLE_SCHEMA",),
                ("TABLE_NAME",),
                ("COLUMN_NAME",),
                ("DATA_TYPE",),
                ("ORDINAL_POSITION",),
            ]
            self._rows = [
                {
                    "TABLE_SCHEMA": "PREP",
                    "TABLE_NAME": "APPOINTMENT",
                    "COLUMN_NAME": "Status",
                    "DATA_TYPE": "TEXT",
                    "ORDINAL_POSITION": 1,
                },
                {
                    "TABLE_SCHEMA": "PREP",
                    "TABLE_NAME": "APPOINTMENT",
                    "COLUMN_NAME": "PatientId",
                    "DATA_TYPE": "TEXT",
                    "ORDINAL_POSITION": 2,
                },
            ]
            return
        if "is not null" in lowered and "limit" in lowered:
            self.description = [("VALUE",)]
            self._rows = [{"VALUE": "secret-sample-value"}, {"VALUE": "another-secret"}]
            return
        if "alter session set statement_timeout_in_seconds" in lowered:
            self.description = [("status",)]
            self._rows = [{"status": "ok"}]
            return
        if self.connection.execute_error is not None and lowered.startswith("select"):
            raise self.connection.execute_error
        self.description = [("STATUS",)]
        self._rows = [{"STATUS": "ok"}]

    def fetchone(self) -> dict[str, Any] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[dict[str, Any]]:
        return list(self._rows)


class FakeSnowflakeConnection:
    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs
        self.user = str(kwargs.get("user") or "GATEWAY_SVC")
        self.role = str(kwargs.get("role") or "GATEWAY_READONLY_ROLE")
        self.warehouse = str(kwargs.get("warehouse") or "ANALYTICS_WH")
        self.database = str(kwargs.get("database") or "CLINIC_DW")
        self.schema = str(kwargs.get("schema") or "PREP")
        self.statements: list[tuple[str, Any]] = []
        self.closed = False
        self.restrict_grants = False
        self.execute_error: Exception | None = None
        self.grants = [
            {"privilege": "USAGE", "granted_on": "WAREHOUSE", "name": "ANALYTICS_WH"},
            {"privilege": "SELECT", "granted_on": "TABLE", "name": "CLINIC_DW.PREP.APPOINTMENT"},
        ]

    def cursor(self, cursor_class: Any = None) -> FakeSnowflakeCursor:
        return FakeSnowflakeCursor(self)

    def close(self) -> None:
        self.closed = True


class FakeSnowflakeConnector:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []
        self.connections: list[FakeSnowflakeConnection] = []
        self.restrict_grants = False
        self.fail_with: Exception | None = None
        self.execute_error: Exception | None = None
        self.role: str | None = None
        self.grants: list[dict[str, Any]] | None = None

    def connect(self, **kwargs: Any) -> FakeSnowflakeConnection:
        self.calls.append(dict(kwargs))
        if self.fail_with is not None:
            raise self.fail_with
        conn = FakeSnowflakeConnection(**kwargs)
        conn.restrict_grants = self.restrict_grants
        conn.execute_error = self.execute_error
        if self.role:
            conn.role = self.role
        if self.grants is not None:
            conn.grants = list(self.grants)
        self.connections.append(conn)
        return conn
