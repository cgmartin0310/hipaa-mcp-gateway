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
from privacy_gateway.policy.loader import Policy, _norm, policy_from_document
from privacy_gateway.policy.models import ColumnClassification, DeniedObject, PolicyDocument, TablePolicy
from privacy_gateway.policy.safe_harbor import VALID_ACTIONS, catalog_payload


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _qualified(schema_name: str, table: str) -> str:
    return f"{schema_name}.{table}" if schema_name else table


class ClassificationStore:
    def __init__(self, policy: Policy, policy_path: Path, data_dir: Path) -> None:
        self.policy = policy
        self.policy_path = policy_path
        self.data_dir = data_dir
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.sidecar_path = self.data_dir / "classification_inventory.yaml"
        self.ignored_sidecar_path = self.data_dir / "ignored_tables.yaml"
        self.last_scan: dict[str, Any] | None = None
        self.ignored_tables: dict[str, dict[str, Any]] = {}
        self.discovered_ignored: list[dict[str, str]] = []
        self._dirty = False
        self._load_ignored_sidecar()

    def replace_policy(self, policy: Policy) -> None:
        self.policy = policy

    def identifiers(self) -> dict[str, Any]:
        return catalog_payload()

    def inventory(self) -> dict[str, Any]:
        columns = self._column_rows()
        included = [row for row in columns if row.get("table_status") != "ignored"]
        ignored_columns = [row for row in columns if row.get("table_status") == "ignored"]
        tables = self._table_rows()
        ignored_tables = [row for row in tables if row["status"] == "ignored"]
        total = len(included)
        phi = sum(1 for row in included if row["hipaa"])
        needs_review = sum(1 for row in included if row["status"] == "needs_review")
        unclassified = sum(1 for row in included if row["status"] == "unclassified")
        approved = sum(1 for row in included if row["status"] == "approved")
        blocked = sum(
            1
            for row in included
            if row["status"] != "approved" or row["action"] == "block"
        )
        return {
            "policy_name": self.policy.document.name,
            "policy_path": str(self.policy_path),
            "writable": self.policy_writable(),
            "unsaved_changes": self.has_unsaved_changes(),
            "last_scan": self.last_scan,
            "kpis": {
                "total_columns": total,
                "phi_flagged": phi,
                "needs_review": needs_review,
                "unclassified": unclassified,
                "approved": approved,
                "blocked": blocked,
                "approved_pct": round((approved / total) * 100, 1) if total else 0.0,
                "ignored_tables": len(ignored_tables),
                "ignored_columns": len(ignored_columns),
                "included_tables": sum(1 for row in tables if row["status"] == "included"),
            },
            "tables": tables,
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
        table = self._require_included_table(table_name)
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
        self._dirty = True
        self._write_sidecar()
        return classification_public(canonical, item) | {"table": table.table}

    def approve(
        self,
        items: list[dict[str, str]],
        *,
        actor: str,
    ) -> dict[str, Any]:
        approved = []
        skipped_ignored = 0
        for item in items:
            if self._is_ignored_table(item["table"]):
                skipped_ignored += 1
                continue
            approved.append(
                self.update_column(
                    item["table"],
                    item["column"],
                    {"status": "approved"},
                    actor=actor,
                    approve=True,
                )
            )
        return {"approved": approved, "count": len(approved), "skipped_ignored": skipped_ignored}

    def approve_high_confidence(self, *, actor: str, threshold: float = 0.85) -> dict[str, Any]:
        items = []
        skipped_ignored = 0
        for row in self._column_rows():
            if row.get("table_status") == "ignored":
                if row["status"] == "needs_review" and float(row["confidence"] or 0) >= threshold:
                    skipped_ignored += 1
                continue
            if row["status"] == "needs_review" and float(row["confidence"] or 0) >= threshold:
                items.append({"table": row["table"], "column": row["column"]})
        result = self.approve(items, actor=actor)
        result["threshold"] = threshold
        result["skipped_ignored"] = skipped_ignored + int(result.get("skipped_ignored") or 0)
        return result

    def block_columns(
        self,
        *,
        actor: str,
        items: list[dict[str, str]] | None = None,
        table_name: str | None = None,
        remaining_unapproved: bool = False,
    ) -> dict[str, Any]:
        targets: list[dict[str, str]] = []
        if items:
            targets.extend(items)
        if table_name:
            table = self._require_included_table(table_name)
            for column in table.columns:
                item = table.column_classifications.get(column)
                if remaining_unapproved and item is not None and item.status == "approved":
                    continue
                targets.append({"table": table.table, "column": column})
        if not targets:
            raise GatewayError("NO_COLUMNS", "Select at least one included column or table to block.")

        blocked = []
        previous = []
        seen: set[tuple[str, str]] = set()
        for item in targets:
            key = (_norm(item["table"]), _norm(item["column"]))
            if key in seen:
                continue
            seen.add(key)
            if self._is_ignored_table(item["table"]):
                continue
            table = self._require_included_table(item["table"])
            canonical = table.canonical_column(item["column"])
            if canonical is None:
                raise PolicyViolation(
                    f"Column '{item['column']}' is not on {table.table}.",
                    details={"table": table.table, "column": item["column"]},
                )
            current = table.column_classifications.get(canonical) or ColumnClassification()
            previous.append(
                {
                    "table": table.table,
                    "column": canonical,
                    "classification": current.model_dump(),
                }
            )
            blocked.append(
                self.update_column(
                    table.table,
                    canonical,
                    {
                        "action": "block",
                        "status": "approved",
                        "rationale": current.rationale
                        or "Blocked by a reviewer so the column stays fail-closed.",
                    },
                    actor=actor,
                    approve=True,
                )
            )
        return {
            "blocked": blocked,
            "count": len(blocked),
            "previous": previous,
        }

    def restore_columns(self, previous: list[dict[str, Any]], *, actor: str) -> dict[str, Any]:
        restored = []
        for item in previous:
            table = self._require_included_table(str(item["table"]))
            canonical = table.canonical_column(str(item["column"]))
            if canonical is None:
                continue
            payload = dict(item.get("classification") or {})
            restored_item = ColumnClassification.model_validate(payload)
            restored_item.source = "human"
            restored_item.reviewed_by = actor
            restored_item.reviewed_at = _now()
            table.column_classifications[canonical] = restored_item
            sync_lists_from_classifications(table)
            restored.append(classification_public(canonical, restored_item) | {"table": table.table})
        self._dirty = True
        self._write_sidecar()
        return {"restored": restored, "count": len(restored)}

    def set_table_status(
        self,
        table_name: str,
        status: str,
        *,
        actor: str,
        reason: str | None = None,
    ) -> dict[str, Any]:
        normalized = (status or "").strip().lower()
        if normalized in {"ignore", "ignored", "deny", "denied"}:
            return self.ignore_table(table_name, actor=actor, reason=reason)
        if normalized in {"include", "included", "allow", "allowed"}:
            return self.include_table(table_name, actor=actor, reason=reason)
        raise GatewayError("INVALID_STATUS", "Table status must be 'ignored' or 'included'.")

    def ignore_table(self, table_name: str, *, actor: str, reason: str | None = None) -> dict[str, Any]:
        key, table = self._find_allowed_table(table_name)
        if table is None:
            snapshot = self._find_ignored_snapshot(table_name)
            if snapshot is not None:
                return self._table_public_from_snapshot(snapshot, status="ignored")
            denied = self._denied_for_name(table_name)
            if denied is not None:
                return {
                    "table": denied.table,
                    "schema": denied.schema_name,
                    "database": denied.database,
                    "status": "ignored",
                    "reason": denied.reason,
                    "unsaved_changes": self.has_unsaved_changes(),
                }
            raise PolicyViolation(
                f"Table '{table_name}' is not in the classification inventory.",
                details={"table": table_name},
            )

        deny_reason = (reason or "").strip() or (
            f"Ignored from Schema & Classification; {table.schema_name}.{table.table} is hidden from agents."
        )
        snapshot = {
            "key": key,
            "reason": deny_reason,
            "ignored_by": actor,
            "ignored_at": _now(),
            "table": table.model_dump(by_alias=True),
        }
        self.ignored_tables[_norm(table.table)] = snapshot
        self.ignored_tables[_norm(key)] = snapshot
        self._remove_allowed_table(key, table)
        self._ensure_denied(table, deny_reason)
        self.policy.reindex()
        self._dirty = True
        self._write_sidecar()
        return {
            "table": table.table,
            "schema": table.schema_name,
            "database": table.database,
            "key": key,
            "status": "ignored",
            "reason": deny_reason,
            "unsaved_changes": True,
        }

    def include_table(self, table_name: str, *, actor: str, reason: str | None = None) -> dict[str, Any]:
        wildcard = self._wildcard_denied(table_name)
        if wildcard is not None:
            raise PolicyViolation(
                wildcard.reason,
                details={"table": table_name, "denied": True, "wildcard": True},
            )
        existing_key, existing = self._find_allowed_table(table_name)
        snapshot = self._find_ignored_snapshot(table_name)
        if existing is not None and snapshot is None and not self._is_ignored_table(table_name):
            return {
                "table": existing.table,
                "schema": existing.schema_name,
                "database": existing.database,
                "key": existing_key,
                "status": "included",
                "unsaved_changes": self.has_unsaved_changes(),
            }

        restored: TablePolicy | None = None
        key = existing_key
        if snapshot is not None:
            restored = TablePolicy.model_validate(snapshot["table"])
            key = str(snapshot.get("key") or restored.table)
        elif existing is not None:
            restored = existing
        else:
            denied = self._denied_for_name(table_name)
            raise PolicyViolation(
                (
                    denied.reason
                    if denied is not None
                    else f"Table '{table_name}' is not ignored and cannot be re-included."
                ),
                details={"table": table_name, "denied": denied is not None, "snapshot": False},
            )

        assert restored is not None
        self._remove_specific_denied(restored)
        remaining = self.policy.match_denied(restored.database, restored.schema_name, restored.table)
        if remaining is not None:
            raise PolicyViolation(
                remaining.reason,
                details={"table": restored.table, "denied": True},
            )
        self.policy.document.allowed_tables[key or restored.table] = restored
        self.policy.reindex()
        self._drop_ignored_snapshot(restored.table, key)
        self._dirty = True
        self._write_sidecar()
        return {
            "table": restored.table,
            "schema": restored.schema_name,
            "database": restored.database,
            "key": key or restored.table,
            "status": "included",
            "reason": reason,
            "included_by": actor,
            "unsaved_changes": True,
        }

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
            "unsaved_changes": self.has_unsaved_changes(),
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
        self._dirty = False
        self._write_sidecar()
        return {
            "saved": True,
            "policy_path": str(self.policy_path),
            "writable": True,
            "yaml": exported["yaml"],
            "diff": exported["diff"],
            "unsaved_changes": False,
        }

    def render_yaml(self) -> str:
        payload = self._document_dict()
        header = (
            "# Policy exported by the Privacy Gateway classification console.\n"
            "# column_classifications is the source of truth for Safe Harbor handling.\n"
            "# Derived Mode 1 / Mode 2 lists are kept in sync on load.\n"
            "# Ignored tables are listed in denied_objects and omitted from allowed_tables.\n"
        )
        return header + yaml.safe_dump(payload, sort_keys=False, allow_unicode=True)

    def policy_writable(self) -> bool:
        path = self.policy_path
        if path.exists():
            return os.access(path, os.W_OK)
        return os.access(path.parent, os.W_OK)

    def has_unsaved_changes(self) -> bool:
        return bool(self._dirty)

    def mark_scan(self, summary: dict[str, Any]) -> None:
        self.last_scan = summary | {"scanned_at": _now()}
        discovered = summary.get("ignored_tables") or []
        if isinstance(discovered, list):
            self.discovered_ignored = [
                {
                    "database": str(item.get("database") or ""),
                    "schema": str(item.get("schema") or ""),
                    "table": str(item.get("table") or ""),
                    "reason": str(item.get("reason") or ""),
                }
                for item in discovered
                if isinstance(item, dict) and item.get("table")
            ]
        self._dirty = True
        self._write_sidecar()

    def _column_rows(self) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for table in self.policy.document.allowed_tables.values():
            status = "ignored" if self.policy.match_denied(table.database, table.schema_name, table.table) else "included"
            rows.extend(self._rows_for_table(table, status))
        for snapshot in self._unique_ignored_snapshots():
            table = TablePolicy.model_validate(snapshot["table"])
            if self._find_allowed_table(table.table)[1] is not None:
                continue
            rows.extend(self._rows_for_table(table, "ignored"))
        rows.sort(key=lambda row: (row["status"] != "needs_review", row["table"], row["column"]))
        return rows

    def _rows_for_table(self, table: TablePolicy, table_status: str) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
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
                    "table_status": table_status,
                    "qualified_table": _qualified(table.schema_name, table.table),
                }
            )
        return rows

    def _table_rows(self) -> list[dict[str, Any]]:
        rows: dict[str, dict[str, Any]] = {}
        for key, table in self.policy.document.allowed_tables.items():
            denied = self.policy.match_denied(table.database, table.schema_name, table.table)
            status = "ignored" if denied else "included"
            rows[_norm(table.table)] = self._table_summary(key, table, status, denied.reason if denied else None)
        for snapshot in self._unique_ignored_snapshots():
            table = TablePolicy.model_validate(snapshot["table"])
            ident = _norm(table.table)
            if ident in rows and rows[ident]["status"] == "included":
                continue
            rows[ident] = self._table_summary(
                str(snapshot.get("key") or table.table),
                table,
                "ignored",
                str(snapshot.get("reason") or ""),
            )
        for item in self.policy.document.denied_objects:
            if item.table == "*":
                continue
            ident = _norm(item.table)
            if ident in rows:
                rows[ident]["status"] = "ignored"
                rows[ident]["reason"] = rows[ident].get("reason") or item.reason
                continue
            rows[ident] = {
                "key": item.table,
                "database": item.database,
                "schema": item.schema_name,
                "table": item.table,
                "qualified": _qualified(item.schema_name, item.table),
                "column_count": 0,
                "phi_flagged": 0,
                "needs_review": 0,
                "approved": 0,
                "status": "ignored",
                "reason": item.reason,
                "restorable": False,
            }
        for item in self.discovered_ignored:
            ident = _norm(item.get("table"))
            if not ident or ident in rows:
                continue
            rows[ident] = {
                "key": item.get("table"),
                "database": item.get("database"),
                "schema": item.get("schema"),
                "table": item.get("table"),
                "qualified": _qualified(str(item.get("schema") or ""), str(item.get("table") or "")),
                "column_count": 0,
                "phi_flagged": 0,
                "needs_review": 0,
                "approved": 0,
                "status": "ignored",
                "reason": item.get("reason"),
                "restorable": False,
            }
        ordered = list(rows.values())
        ordered.sort(key=lambda row: (row["status"] != "included", str(row.get("qualified") or row.get("table"))))
        return ordered

    def _table_summary(
        self,
        key: str,
        table: TablePolicy,
        status: str,
        reason: str | None,
    ) -> dict[str, Any]:
        classifications = table.column_classifications or {}
        phi = 0
        needs_review = 0
        approved = 0
        for column in table.columns:
            item = classifications.get(column)
            if item is None:
                continue
            if item.hipaa:
                phi += 1
            if item.status in {"needs_review", "unclassified"}:
                needs_review += 1
            if item.status == "approved":
                approved += 1
        return {
            "key": key,
            "database": table.database,
            "schema": table.schema_name,
            "table": table.table,
            "qualified": _qualified(table.schema_name, table.table),
            "column_count": len(table.columns),
            "phi_flagged": phi,
            "needs_review": needs_review,
            "approved": approved,
            "status": status,
            "reason": reason,
            "restorable": status == "ignored" and self._find_ignored_snapshot(table.table) is not None,
        }

    def _document_dict(self) -> dict[str, Any]:
        document = self.policy.document
        tables: dict[str, Any] = {}
        for key, table in document.allowed_tables.items():
            if self.policy.match_denied(table.database, table.schema_name, table.table):
                continue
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
        denied = []
        seen_denied: set[tuple[str, str, str]] = set()
        for item in document.denied_objects:
            marker = (_norm(item.database), _norm(item.schema_name), _norm(item.table))
            if marker in seen_denied:
                continue
            seen_denied.add(marker)
            denied.append(
                {
                    "database": item.database,
                    "schema": item.schema_name,
                    "table": item.table,
                    "reason": item.reason,
                }
            )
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
            "denied_objects": denied,
            "allowed_tables": tables,
            "mode1": document.mode1.model_dump(),
            "mode2": document.mode2.model_dump(),
        }

    def _write_sidecar(self) -> None:
        self.sidecar_path.write_text(self.render_yaml(), encoding="utf-8")
        payload = {
            "ignored_tables": {
                key: value
                for key, value in self.ignored_tables.items()
                if _norm(key) == _norm(str((value.get("table") or {}).get("table") or key))
            },
            "discovered_ignored": self.discovered_ignored,
            "last_scan": self.last_scan,
        }
        self.ignored_sidecar_path.write_text(
            yaml.safe_dump(payload, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )

    def _load_ignored_sidecar(self) -> None:
        if not self.ignored_sidecar_path.exists():
            return
        try:
            raw = yaml.safe_load(self.ignored_sidecar_path.read_text(encoding="utf-8")) or {}
        except Exception:
            return
        ignored = raw.get("ignored_tables") or {}
        if isinstance(ignored, dict):
            self.ignored_tables = {str(key): value for key, value in ignored.items() if isinstance(value, dict)}
        discovered = raw.get("discovered_ignored") or []
        if isinstance(discovered, list):
            self.discovered_ignored = [item for item in discovered if isinstance(item, dict)]
        if raw.get("last_scan"):
            self.last_scan = raw.get("last_scan")

    def _require_included_table(self, table_name: str) -> TablePolicy:
        if self._is_ignored_table(table_name):
            raise PolicyViolation(
                f"Table '{table_name}' is ignored and cannot be classified until it is included.",
                details={"table": table_name, "status": "ignored"},
            )
        key, table = self._find_allowed_table(table_name)
        if table is None:
            raise PolicyViolation(
                f"Table '{table_name}' is not on the allowlist. Gateway fails closed.",
                details={"table": table_name},
            )
        return table

    def _find_allowed_table(self, table_name: str) -> tuple[str | None, TablePolicy | None]:
        wanted = _norm(table_name)
        if not wanted:
            return None, None
        for key, table in self.policy.document.allowed_tables.items():
            candidates = {
                _norm(key),
                _norm(table.table),
                _norm(_qualified(table.schema_name, table.table)),
                _norm(f"{table.database}.{table.schema_name}.{table.table}"),
            }
            if wanted in candidates:
                return key, table
        return None, None

    def _find_ignored_snapshot(self, table_name: str) -> dict[str, Any] | None:
        wanted = _norm(table_name)
        for key, snapshot in self.ignored_tables.items():
            table = snapshot.get("table") or {}
            candidates = {
                _norm(key),
                _norm(str(snapshot.get("key") or "")),
                _norm(str(table.get("table") or "")),
                _norm(_qualified(str(table.get("schema") or ""), str(table.get("table") or ""))),
                _norm(
                    f"{table.get('database') or ''}.{table.get('schema') or ''}.{table.get('table') or ''}"
                ),
            }
            if wanted in candidates:
                return snapshot
        return None

    def _unique_ignored_snapshots(self) -> list[dict[str, Any]]:
        unique: dict[str, dict[str, Any]] = {}
        for snapshot in self.ignored_tables.values():
            table = snapshot.get("table") or {}
            ident = _norm(str(table.get("table") or snapshot.get("key") or ""))
            if ident:
                unique[ident] = snapshot
        return list(unique.values())

    def _is_ignored_table(self, table_name: str) -> bool:
        if self._find_ignored_snapshot(table_name) is not None:
            key, table = self._find_allowed_table(table_name)
            if table is None:
                return True
        key, table = self._find_allowed_table(table_name)
        if table is not None:
            return self.policy.match_denied(table.database, table.schema_name, table.table) is not None
        denied = self._denied_for_name(table_name)
        return denied is not None

    def _denied_for_name(self, table_name: str) -> DeniedObject | None:
        key, table = self._find_allowed_table(table_name)
        if table is not None:
            return self.policy.match_denied(table.database, table.schema_name, table.table)
        snapshot = self._find_ignored_snapshot(table_name)
        if snapshot is not None:
            payload = snapshot.get("table") or {}
            return self.policy.match_denied(
                str(payload.get("database") or ""),
                str(payload.get("schema") or ""),
                str(payload.get("table") or table_name),
            )
        parts = [part for part in table_name.replace('"', "").split(".") if part]
        table = parts[-1] if parts else table_name
        schema = parts[-2] if len(parts) >= 2 else None
        database = parts[-3] if len(parts) >= 3 else self.policy.document.catalog.database
        return self.policy.match_denied(database, schema, table)

    def _wildcard_denied(self, table_name: str) -> DeniedObject | None:
        denied = self._denied_for_name(table_name)
        if denied is None:
            return None
        if denied.table == "*" or denied.schema_name == "*":
            return denied
        return None

    def _remove_allowed_table(self, key: str | None, table: TablePolicy) -> None:
        to_delete = []
        for existing_key, existing in self.policy.document.allowed_tables.items():
            if existing_key == key or (
                _norm(existing.table) == _norm(table.table)
                and _norm(existing.schema_name) == _norm(table.schema_name)
            ):
                to_delete.append(existing_key)
        for existing_key in to_delete:
            self.policy.document.allowed_tables.pop(existing_key, None)

    def _ensure_denied(self, table: TablePolicy, reason: str) -> None:
        for item in self.policy.document.denied_objects:
            if (
                item.table != "*"
                and _norm(item.table) == _norm(table.table)
                and (item.schema_name == "*" or _norm(item.schema_name) == _norm(table.schema_name))
                and (item.database == "*" or _norm(item.database) == _norm(table.database))
            ):
                item.reason = reason or item.reason
                return
        self.policy.document.denied_objects.append(
            DeniedObject(
                database=table.database,
                schema=table.schema_name,
                table=table.table,
                reason=reason,
            )
        )

    def _remove_specific_denied(self, table: TablePolicy) -> None:
        remaining = []
        for item in self.policy.document.denied_objects:
            specific = (
                item.table != "*"
                and item.schema_name != "*"
                and _norm(item.table) == _norm(table.table)
                and _norm(item.schema_name) == _norm(table.schema_name)
                and (item.database == "*" or _norm(item.database) == _norm(table.database))
            )
            if specific:
                continue
            remaining.append(item)
        self.policy.document.denied_objects = remaining

    def _drop_ignored_snapshot(self, table_name: str, key: str | None) -> None:
        drop = {_norm(table_name)}
        if key:
            drop.add(_norm(key))
        self.ignored_tables = {
            existing: snapshot
            for existing, snapshot in self.ignored_tables.items()
            if _norm(existing) not in drop
            and _norm(str((snapshot.get("table") or {}).get("table") or "")) not in drop
        }

    def _table_public_from_snapshot(self, snapshot: dict[str, Any], *, status: str) -> dict[str, Any]:
        table = TablePolicy.model_validate(snapshot["table"])
        return {
            "table": table.table,
            "schema": table.schema_name,
            "database": table.database,
            "key": snapshot.get("key") or table.table,
            "status": status,
            "reason": snapshot.get("reason"),
            "unsaved_changes": self.has_unsaved_changes(),
        }


