"""Load and index the fail-closed YAML policy."""

from __future__ import annotations

from pathlib import Path

import yaml

from privacy_gateway.errors import PolicyViolation
from privacy_gateway.policy.classification import ensure_classifications
from privacy_gateway.policy.models import DeniedObject, PolicyDocument, TablePolicy


def _norm(value: str | None) -> str:
    if not value:
        return ""
    return value.replace('"', "").replace("[", "").replace("]", "").strip().upper()


class Policy:
    def __init__(self, document: PolicyDocument) -> None:
        self.document = document
        self.reindex()

    def reindex(self) -> None:
        self._tables = {_norm(name): table for name, table in self.document.allowed_tables.items()}

    @property
    def default_k(self) -> int:
        return self.document.default_k

    def public_schema(self) -> dict:
        payload = self.document.public_schema()
        visible = []
        for table in payload.get("tables") or []:
            if self.match_denied(table.get("database"), table.get("schema"), table.get("table")):
                continue
            visible.append(table)
        payload["tables"] = visible
        prefixes = sorted(
            {
                prefix
                for table in visible
                for prefix in (table.get("entity_id_columns") or {}).values()
            }
        )
        payload["token_prefixes"] = prefixes
        return payload

    def match_denied(
        self, database: str | None, schema: str | None, table: str | None
    ) -> DeniedObject | None:
        db, sch, tbl = _norm(database), _norm(schema), _norm(table)
        for denied in self.document.denied_objects:
            db_ok = denied.database == "*" or _norm(denied.database) == db or not db
            sch_ok = denied.schema_name == "*" or _norm(denied.schema_name) == sch or not sch
            tbl_ok = denied.table == "*" or _norm(denied.table) == tbl
            # If the query omitted database/schema, still match on table name for
            # explicitly named blocked tables, and match EXTERNAL_RECORDS when database is EXTERNAL_RECORDS.
            if denied.table == "*" and denied.schema_name == "*":
                if db and _norm(denied.database) == db:
                    return denied
                continue
            if tbl and tbl_ok:
                if (not db or _norm(denied.database) in {db, "*"}) and (
                    not sch or denied.schema_name == "*" or _norm(denied.schema_name) == sch
                ):
                    return denied
        return None

    def resolve_table(
        self,
        database: str | None,
        schema: str | None,
        table: str | None,
        *,
        source_database: str | None = None,
    ) -> TablePolicy:
        effective_database = database or source_database
        denied = self.match_denied(effective_database, schema, table)
        if denied:
            raise PolicyViolation(
                denied.reason,
                details={
                    "object": {
                        "database": database,
                        "schema": schema,
                        "table": table,
                    }
                },
            )
        if not table:
            raise PolicyViolation("Query does not reference an allowlisted table.")
        if not self._tables:
            raise PolicyViolation(
                "No tables are approved for this data source yet. "
                "Scan the schema and approve Safe Harbor classifications before querying. "
                "Gateway fails closed.",
                details={"table": table, "database": effective_database, "schema": schema},
            )
        policy = self._tables.get(_norm(table))
        if policy is None:
            raise PolicyViolation(
                f"Table '{table}' is not on the allowlist. Gateway fails closed.",
                details={"table": table, "database": effective_database, "schema": schema},
            )
        catalog_mismatch = bool(
            source_database and _norm(source_database) != _norm(policy.database)
        )
        if catalog_mismatch and not database:
            raise PolicyViolation(
                "Unqualified table references are blocked when the active source database "
                f"'{source_database}' does not match the policy catalog '{policy.database}'. "
                "Use a fully qualified DATABASE.SCHEMA.TABLE name.",
                details={
                    "table": table,
                    "schema": schema,
                    "source_database": source_database,
                    "policy_database": policy.database,
                },
            )
        check_database = effective_database
        if check_database and _norm(check_database) != _norm(policy.database):
            raise PolicyViolation(
                f"Database '{check_database}' is not allowlisted for table '{table}'.",
            )
        if schema and _norm(schema) != _norm(policy.schema_name):
            raise PolicyViolation(
                f"Schema '{schema}' is not allowlisted for table '{table}'.",
            )
        return policy

    def get_table(self, name: str) -> TablePolicy:
        return self.resolve_table(None, None, name)


def _denied_table_names(document: PolicyDocument) -> set[str]:
    names: set[str] = set()
    for item in document.denied_objects:
        if item.table and item.table != "*":
            names.add(_norm(item.table))
    return names


def normalize_document(document: PolicyDocument) -> PolicyDocument:
    tables = {_norm(name): table for name, table in document.allowed_tables.items()}
    denied_names = _denied_table_names(document)
    for table in document.allowed_tables.values():
        ensure_classifications(table)
        source = (table.human_enrichment_source or "").strip()
        if source:
            if _norm(source) in tables:
                table.human_enrichment_source = tables[_norm(source)].table
            elif _norm(source) in denied_names:
                # Keep the lookup name when the source table is ignored/denied so
                # re-including it later can restore human-decode enrichment.
                table.human_enrichment_source = source
            else:
                raise ValueError(
                    f"Table {table.table} human_enrichment_source '{source}' is not an allowlisted table."
                )
        else:
            table.human_enrichment_source = None
    return document


def load_policy(path: str | Path) -> Policy:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    document = PolicyDocument.model_validate(raw)
    return Policy(normalize_document(document))


def policy_from_document(document: PolicyDocument) -> Policy:
    return Policy(normalize_document(document))
