"""Synthetic DuckDB adapter using CLINIC_DW.PREP quoted identifiers."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import duckdb

from privacy_gateway.synthetic.seed import seed_duckdb


class DuckDBAdapter:
    dialect = "duckdb"
    name = "duckdb"

    def __init__(self, path: str, *, seed: bool = True) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        catalog_path = self.path.with_suffix(".catalog.duckdb")
        if seed and (not self.path.exists() or not catalog_path.exists()):
            seed_duckdb(self.path)
        self._con = duckdb.connect(str(self.path))
        attached = {
            row[0]
            for row in self._con.execute(
                "SELECT catalog_name FROM information_schema.schemata"
            ).fetchall()
        }
        if "CLINIC_DW" not in attached:
            self._con.execute(f"ATTACH '{catalog_path.as_posix()}' AS CLINIC_DW")
        external_records_path = self.path.with_suffix(".external_records.duckdb")
        if external_records_path.exists() and "EXTERNAL_RECORDS" not in attached:
            self._con.execute(f"ATTACH '{external_records_path.as_posix()}' AS EXTERNAL_RECORDS")
        # Keep attached synthetic catalogs readable; queries themselves cannot ATTACH
        # because the AST guard allows only a single SELECT.

    def execute(self, sql: str) -> tuple[list[str], list[dict[str, Any]]]:
        with self._lock:
            result = self._con.execute(sql)
            columns = [desc[0] for desc in result.description]
            rows = [dict(zip(columns, row, strict=False)) for row in result.fetchall()]
        return columns, _jsonable_rows(rows)

    def close(self) -> None:
        self._con.close()


def _jsonable_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out = []
    for row in rows:
        converted = {}
        for key, value in row.items():
            if hasattr(value, "isoformat"):
                converted[key] = value.isoformat()
            else:
                converted[key] = value
        out.append(converted)
    return out
