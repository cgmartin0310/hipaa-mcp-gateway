"""Typed policy models loaded from fail-closed YAML."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

from privacy_gateway.policy.safe_harbor import VALID_ACTIONS, VALID_RISK_CLASSES, VALID_SOURCES, VALID_STATUSES


class DeniedObject(BaseModel):
    database: str
    schema_name: str = Field(alias="schema")
    table: str
    reason: str

    model_config = {"populate_by_name": True}


class RelativeInterval(BaseModel):
    from_column: str = Field(alias="from")
    to_column: str = Field(alias="to")
    when_null: str | None = None

    model_config = {"populate_by_name": True}


class ColumnClassification(BaseModel):
    hipaa: bool = False
    safe_harbor: int | None = None
    action: str = "block"
    status: Literal["approved", "needs_review", "unclassified"] = "unclassified"
    confidence: float = 0.0
    source: Literal["auto", "human"] = "auto"
    rationale: str = ""
    risk_class: Literal["direct_identifier", "quasi_identifier", "free_text", "non_phi"] = "non_phi"
    reviewed_by: str | None = None
    reviewed_at: str | None = None
    notes: str | None = None
    sql_type: str | None = None
    attach_on_human_decode: bool = False

    @field_validator("safe_harbor")
    @classmethod
    def _safe_harbor_range(cls, value: int | None) -> int | None:
        if value is None:
            return None
        if int(value) < 1 or int(value) > 18:
            raise ValueError("safe_harbor must be an identifier category from 1 to 18, or null")
        return int(value)

    @field_validator("action")
    @classmethod
    def _action_allowed(cls, value: str) -> str:
        if value not in VALID_ACTIONS:
            raise ValueError(f"Unknown handling action '{value}'")
        return value

    @field_validator("status")
    @classmethod
    def _status_allowed(cls, value: str) -> str:
        if value not in VALID_STATUSES:
            raise ValueError(f"Unknown classification status '{value}'")
        return value

    @field_validator("source")
    @classmethod
    def _source_allowed(cls, value: str) -> str:
        if value not in VALID_SOURCES:
            raise ValueError(f"Unknown classification source '{value}'")
        return value

    @field_validator("risk_class")
    @classmethod
    def _risk_allowed(cls, value: str) -> str:
        if value not in VALID_RISK_CLASSES:
            raise ValueError(f"Unknown risk class '{value}'")
        return value

    @field_validator("confidence")
    @classmethod
    def _confidence_range(cls, value: float) -> float:
        return max(0.0, min(1.0, float(value)))


class TablePolicy(BaseModel):
    database: str
    schema_name: str = Field(alias="schema")
    table: str
    phi: bool
    mode1: bool = True
    mode2: bool = False
    passthrough: bool = False
    k: int = 5
    entity_key: str | None = None
    token_prefix: str | None = None
    row_id: str | None = None
    date_columns: list[str] = Field(default_factory=list)
    relative_intervals: dict[str, RelativeInterval] = Field(default_factory=dict)
    direct_identifiers: list[str] = Field(default_factory=list)
    entity_id_columns: dict[str, str] = Field(default_factory=dict)
    groupable_columns: list[str] = Field(default_factory=list)
    measure_columns: list[str] = Field(default_factory=list)
    columns: list[str] = Field(default_factory=list)
    column_classifications: dict[str, ColumnClassification] = Field(default_factory=dict)
    human_enrichment_source: str | None = None

    model_config = {"populate_by_name": True}

    def column_set(self) -> set[str]:
        return {c.lower() for c in self.columns}

    def identifier_set(self) -> set[str]:
        names = {c.lower() for c in self.direct_identifiers}
        if self.entity_key:
            names.add(self.entity_key.lower())
        names.update(k.lower() for k in self.entity_id_columns)
        return names

    def date_set(self) -> set[str]:
        return {c.lower() for c in self.date_columns}

    def canonical_column(self, name: str) -> str | None:
        lookup = {c.lower(): c for c in self.columns}
        return lookup.get(name.lower())


class Mode1Rules(BaseModel):
    allowed_aggregates: list[str] = Field(
        default_factory=lambda: ["COUNT", "SUM", "AVG", "MIN", "MAX"]
    )
    date_trunc_units: list[str] = Field(
        default_factory=lambda: ["year", "quarter", "month", "week"]
    )
    reject_select_star: bool = True
    reject_ungrouped_rows: bool = True
    reject_limit_on_ungrouped: bool = True
    reject_ctes: bool = True
    reject_subqueries: bool = True
    reject_unions: bool = True
    reject_windows: bool = True
    reject_entity_filters: bool = True
    reject_identifier_filters: bool = True
    single_table_only: bool = True


class Mode2Rules(BaseModel):
    max_rows: int = 200
    date_shift_min_days: int = 15
    date_shift_max_days: int = 60
    strip_direct_identifiers: bool = True


class Catalog(BaseModel):
    database: str
    schema_name: str = Field(alias="schema")

    model_config = {"populate_by_name": True}


class PolicyDocument(BaseModel):
    version: int
    name: str
    dialect_default: str = "postgres"
    example: bool = False
    default_k: int = 5
    quoted_identifiers: bool = True
    catalog: Catalog
    denied_objects: list[DeniedObject] = Field(default_factory=list)
    allowed_tables: dict[str, TablePolicy] = Field(default_factory=dict)
    mode1: Mode1Rules = Field(default_factory=Mode1Rules)
    mode2: Mode2Rules = Field(default_factory=Mode2Rules)

    model_config = {"populate_by_name": True}

    def public_schema(self) -> dict[str, Any]:
        tables = []
        for key, table in self.allowed_tables.items():
            tables.append(
                {
                    "name": key,
                    "database": table.database,
                    "schema": table.schema_name,
                    "table": table.table,
                    "phi": table.phi,
                    "mode1": table.mode1,
                    "mode2": table.mode2,
                    "passthrough": table.passthrough,
                    "k": table.k if table.phi else None,
                    "entity_key": table.entity_key,
                    "token_prefix": table.token_prefix,
                    "entity_id_columns": table.entity_id_columns,
                    "groupable_columns": table.groupable_columns,
                    "columns": table.columns,
                    "direct_identifiers": table.direct_identifiers,
                    "date_columns": table.date_columns,
                    "human_enrichment_source": table.human_enrichment_source,
                    "column_classifications": {
                        name: item.model_dump()
                        for name, item in table.column_classifications.items()
                    },
                }
            )
        prefixes = sorted(
            {
                prefix
                for table in self.allowed_tables.values()
                for prefix in table.entity_id_columns.values()
            }
        )
        return {
            "name": self.name,
            "example": self.example,
            "dialect_default": self.dialect_default,
            "quoted_identifiers": self.quoted_identifiers,
            "catalog": {
                "database": self.catalog.database,
                "schema": self.catalog.schema_name,
            },
            "token_prefixes": prefixes,
            "default_k": self.default_k,
            "tables": tables,
            "denied_objects": [
                {
                    "database": d.database,
                    "schema": d.schema_name,
                    "table": d.table,
                    "reason": d.reason,
                }
                for d in self.denied_objects
            ],
        }
