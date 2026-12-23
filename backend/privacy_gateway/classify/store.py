"""Working classification inventory, YAML export, and optional policy apply."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from difflib import unified_diff
from pathlib import Path
from typing import Any

import yaml

from privacy_gateway.errors import GatewayError, PolicyViolation
from privacy_gateway.policy.classification import classification_public, sync_lists_from_classifications
from privacy_gateway.policy.loader import Policy, policy_from_document
from privacy_gateway.policy.models import ColumnClassification, PolicyDocument
from privacy_gateway.policy.safe_harbor import VALID_ACTIONS, catalog_payload


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ClassificationStore:
    def __init__(self, policy: Policy, policy_path: Path, data_dir: Path) -> None:
        self.policy = policy
        self.policy_path = policy_path
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.sidecar_path = self.data_dir / "classification_inventory.yaml"
        self.last_scan: dict[str, Any] | None = None

    def replace_policy(self, policy: Policy) -> None:
        self.policy = policy

    def identifiers(self) -> dict[str, Any]:
        return catalog_payload()

    def inventory(self) -> dict[str, Any]:
        columns = self._column_rows()
        total = len(columns)
        phi = sum(1 for row in columns if row["hipaa"])
        needs_review = sum(1 for row in columns if row["status"] == "needs_review")
        unclassified = sum(1 for row in columns if row["status"] == "unclassified")
        approved = sum(1 for row in columns if row["status"] == "approved")
        blocked = sum(
            1
            for row in columns
            if row["status"] != "approved" or row["action"] == "block"
        )
        return {
            "policy_name": self.policy.document.name,
            "policy_path": str(self.policy_path),
            "writable": self.policy_writable(),
            "last_scan": self.last_scan,
            "kpis": {
                "total_columns": total,
                "phi_flagged": phi,
                "needs_review": needs_review,
                "unclassified": unclassified,
                "approved": approved,
                "blocked": blocked,
                "approved_pct": round((approved / total) * 100, 1) if total else 0.0,
            },
            "columns": columns,
        }

    def update_column(
        self,
        table_name: str,
        column_name: str,
        patch: dict[str, Any],
        *,
        actor: str,
        approve: bool = False,
    ) -> dict[str, Any]:
        table = self.policy.get_table(table_name)
        canonical = table.canonical_column(column_name)
        if canonical is None:
            raise PolicyViolation(
                f"Column '{column_name}' is not on {table.table}.",
                details={"table": table.table, "column": column_name},
            )
        current = table.column_classifications.get(canonical) or ColumnClassification()
        data = current.model_dump()
        for key in ("hipaa", "action", "notes", "rationale", "risk_class"):
            if key in patch and patch[key] is not None:
                data[key] = patch[key]
        if "attach_on_human_decode" in patch and patch["attach_on_human_decode"] is not None:
            data["attach_on_human_decode"] = bool(patch["attach_on_human_decode"])
        if "safe_harbor" in patch:
            value = patch["safe_harbor"]
            if value in {None, "", "none", "null"}:
                data["safe_harbor"] = None
            else:
                data["safe_harbor"] = int(value)
        if data.get("action") not in VALID_ACTIONS:
            raise GatewayError("INVALID_ACTION", f"Unknown handling action '{data.get('action')}'.")
        data["source"] = "human"
        if approve or patch.get("status") == "approved":
            data["status"] = "approved"
            data["reviewed_by"] = actor
            data["reviewed_at"] = _now()
        elif patch.get("status") in {"needs_review", "unclassified"}:
            data["status"] = patch["status"]
        else:
            data["status"] = "needs_review"
        item = ColumnClassification.model_validate(data)
        table.column_classifications[canonical] = item
        sync_lists_from_classifications(table)
        self._write_sidecar()
        return classification_public(canonical, item) | {"table": table.table}

    def approve(
        self,
        items: list[dict[str, str]],
        *,
        actor: str,
    ) -> dict[str, Any]:
        approved = []
        for item in items:
            approved.append(
                self.update_column(
                    item["table"],
                    item["column"],
                    {"status": "approved"},
                    actor=actor,
                    approve=True,
                )
            )
        return {"approved": approved, "count": len(approved)}

    def approve_high_confidence(self, *, actor: str, threshold: float = 0.85) -> dict[str, Any]:
        items = []
        for row in self._column_rows():
            if row["status"] == "needs_review" and float(row["confidence"] or 0) >= threshold:
                items.append({"table": row["table"], "column": row["column"]})
        return self.approve(items, actor=actor) | {"threshold": threshold}

    def export_yaml(self) -> dict[str, Any]:
        rendered = self.render_yaml()
        original = self.policy_path.read_text(encoding="utf-8") if self.policy_path.exists() else ""
        diff = "".join(
            unified_diff(
                original.splitlines(keepends=True),
                rendered.splitlines(keepends=True),
                fromfile=str(self.policy_path),
                tofile="proposed_policy.yaml",
            )
        )
        return {
            "yaml": rendered,
            "diff": diff,
            "writable": self.policy_writable(),
            "policy_path": str(self.policy_path),
        }

    def apply(self, *, actor: str) -> dict[str, Any]:
        exported = self.export_yaml()
        if not exported["writable"]:
            raise GatewayError(
                "POLICY_READ_ONLY",
                "The mounted policy file is read-only. Download the YAML export and apply it through your change process.",
                http_status=409,
                details={"policy_path": str(self.policy_path), "actor": actor},
            )
        self.policy_path.write_text(exported["yaml"], encoding="utf-8")
        reloaded = policy_from_document(PolicyDocument.model_validate(yaml.safe_load(exported["yaml"])))
        self.policy = reloaded
        self._write_sidecar()
        return {
            "saved": True,
            "policy_path": str(self.policy_path),
            "writable": True,
            "yaml": exported["yaml"],
            "diff": exported["diff"],
        }

    def render_yaml(self) -> str:
        payload = self._document_dict()
        header = (
            "# Policy exported by the Privacy Gateway classification console.\n"
            "# column_classifications is the source of truth for Safe Harbor handling.\n"
            "# Derived Mode 1 / Mode 2 lists are kept in sync on load.\n"
        )
        return header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)

    def policy_writable(self) -> bool:
        path = self.policy_path
        if path.exists():
            return os.access(path, os.W_OK)
        return os.access(path.parent, os.W_OK)

    def mark_scan(self, summary: dict[str, Any]) -> None:
        self.last_scan = summary | {"scanned_at": _now()}
        self._write_sidecar()

    def _column_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for table in self.policy.document.allowed_tables.values():
            for column in table.columns:
                item = table.column_classifications.get(column)
                if item is None:
                    continue
                rows.append(
                    classification_public(column, item)
                    | {
                        "table": table.table,
                        "schema": table.schema_name,
                        "database": table.database,
                        "table_phi": table.phi,
                    }
                )
        rows.sort(key=lambda row: (row["status"] != "needs_review", row["table"], row["column"]))
        return rows

    def _document_dict(self) -> dict[str, Any]:
        document = self.policy.document
        tables: dict[str, Any] = {}
        for key, table in document.allowed_tables.items():
            sync_lists_from_classifications(table)
            tables[key] = {
                "database": table.database,
                "schema": table.schema_name,
                "table": table.table,
                "phi": table.phi,
                "mode1": table.mode1,
                "mode2": table.mode2,
                "passthrough": table.passthrough,
                "k": table.k,
                "entity_key": table.entity_key,
                "token_prefix": table.token_prefix,
                "row_id": table.row_id,
                "date_columns": table.date_columns,
                "relative_intervals": {
                    name: spec.model_dump(by_alias=True) for name, spec in table.relative_intervals.items()
                },
                "direct_identifiers": table.direct_identifiers,
                "entity_id_columns": table.entity_id_columns,
                "groupable_columns": table.groupable_columns,
                "measure_columns": table.measure_columns,
                "columns": table.columns,
                **(
                    {"human_enrichment_source": table.human_enrichment_source}
                    if table.human_enrichment_source
                    else {}
                ),
                "column_classifications": {
                    name: item.model_dump(exclude_none=True, exclude={"sql_type"})
                    for name, item in table.column_classifications.items()
                },
            }
        return {
            "version": document.version,
            "name": document.name,
            "example": document.example,
            "dialect_default": document.dialect_default,
            "default_k": document.default_k,
            "quoted_identifiers": document.quoted_identifiers,
            "catalog": {
                "database": document.catalog.database,
                "schema": document.catalog.schema_name,
            },
            "denied_objects": [
                {
                    "database": item.database,
                    "schema": item.schema_name,
                    "table": item.table,
                    "reason": item.reason,
                }
                for item in document.denied_objects
            ],
            "allowed_tables": tables,
            "mode1": document.mode1.model_dump(),
            "mode2": document.mode2.model_dump(),
        }

    def _write_sidecar(self) -> None:
        self.sidecar_path.write_text(self.render_yaml(), encoding="utf-8")
