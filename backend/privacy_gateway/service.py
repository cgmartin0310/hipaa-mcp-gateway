"""Shared Mode 1 / Mode 2 / decode orchestration."""

from __future__ import annotations

from typing import Any

import sqlglot

from privacy_gateway.audit.log import AuditLog
from privacy_gateway.errors import GatewayError, PolicyViolation
from privacy_gateway.modes.aggregate import strip_leaky_columns, suppress_small_groups
from privacy_gateway.modes.tokenize import decode_payload, tokenize_rows
from privacy_gateway.policy.ast_guard import SqlGuard, normalize_dialect
from privacy_gateway.policy.loader import Policy
from privacy_gateway.settings import Settings
from privacy_gateway.vault.crypto import decode_master_key
from privacy_gateway.vault.store import TokenVault


class GatewayService:
    def __init__(
        self,
        settings: Settings,
        policy: Policy,
        adapter: Any,
        vault: TokenVault,
        audit: AuditLog,
    ) -> None:
        self.settings = settings
        self.policy = policy
        self.adapter = adapter
        self.vault = vault
        self.audit = audit
        self.guard = SqlGuard(policy)
        self.master_key = decode_master_key(settings.vault_master_key)
        from privacy_gateway.classify.store import ClassificationStore

        self.classifications = ClassificationStore(
            policy,
            settings.resolve_path(settings.policy_path),
            settings.resolve_path(settings.data_dir),
        )

    def replace_policy(self, policy: Policy) -> None:
        self.policy = policy
        self.guard = SqlGuard(policy)
        self.classifications.replace_policy(policy)

    def list_schemas(self) -> dict[str, Any]:
        return self.policy.public_schema()

    def scan_schema(self, *, sample_patterns: bool = False, actor: str = "human") -> dict[str, Any]:
        from privacy_gateway.classify.discovery import discover_and_merge

        summary = discover_and_merge(
            self.policy,
            self.adapter,
            sample_patterns=sample_patterns,
        )
        self.policy.reindex()
        self.replace_policy(self.policy)
        self.classifications.mark_scan(summary)
        self.audit.append(
            event_type="classification_scan",
            actor=actor,
            decision="allowed",
            reason=(
                f"Schema scan completed; added {summary['added_columns']} columns, "
                f"preserved {summary['preserved_approved']} approved tags, "
                f"sampling={'on' if sample_patterns else 'off'}."
            ),
        )
        inventory = self.classifications.inventory()
        return {"scan": summary, "kpis": inventory["kpis"], "last_scan": inventory["last_scan"]}

    def query_aggregate(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        actor: str = "agent",
    ) -> dict[str, Any]:
        try:
            guard = self.guard.analyze(sql, mode="mode1", dialect=dialect)
        except PolicyViolation as exc:
            self.audit.append(
                event_type="query",
                actor=actor,
                dialect=dialect,
                mode="mode1",
                decision="blocked",
                reason=exc.reason,
                sql=sql,
            )
            raise
        exec_sql = self._transpile_for_adapter(guard.rewritten_sql, guard.dialect)
        columns, rows = self.adapter.execute(exec_sql)
        columns, rows = _canonicalize_columns(columns, rows, guard.table)
        dropped = 0
        if guard.phi and guard.k:
            columns, rows, dropped = suppress_small_groups(
                columns, rows, k=guard.k, hidden_alias=guard.hidden_k_alias
            )
            columns, rows = strip_leaky_columns(columns, rows, guard)
        self.audit.append(
            event_type="query",
            actor=actor,
            dialect=guard.dialect,
            mode="mode1",
            decision=guard.decision,
            reason=guard.reason,
            sql=sql,
        )
        return {
            "mode": "mode1",
            "decision": guard.decision,
            "reason": guard.reason,
            "k": guard.k,
            "suppressed_groups": dropped,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
            "rewritten_sql": guard.rewritten_sql,
        }

    def query_tokenized(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        session_id: str | None = None,
        actor: str = "agent",
    ) -> dict[str, Any]:
        try:
            guard = self.guard.analyze(sql, mode="mode2", dialect=dialect)
        except PolicyViolation as exc:
            self.audit.append(
                event_type="query",
                actor=actor,
                session_id=session_id,
                dialect=dialect,
                mode="mode2",
                decision="blocked",
                reason=exc.reason,
                sql=sql,
            )
            raise
        exec_sql = self._transpile_for_adapter(guard.rewritten_sql, guard.dialect)
        columns, rows = self.adapter.execute(exec_sql)
        columns, rows = _canonicalize_columns(columns, rows, guard.table)
        session = session_id
        if guard.phi:
            mode2 = self.policy.document.mode2
            session, rows, _payload = tokenize_rows(
                rows,
                guard.table,
                self.vault,
                self.master_key,
                session_id=session_id,
                shift_min_days=mode2.date_shift_min_days,
                shift_max_days=mode2.date_shift_max_days,
            )
            columns = list(rows[0].keys()) if rows else [
                c for c in columns if c.strip('"').lower() not in {x.lower() for x in guard.table.direct_identifiers}
            ]
        self.audit.append(
            event_type="query",
            actor=actor,
            session_id=session,
            dialect=guard.dialect,
            mode="mode2",
            decision=guard.decision,
            reason=guard.reason,
            sql=sql,
        )
        return {
            "mode": "mode2",
            "decision": guard.decision,
            "reason": guard.reason,
            "session_id": session,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
        }

    def decode(
        self,
        session_id: str,
        *,
        text: str | None = None,
        rows: list[dict[str, Any]] | None = None,
        actor: str = "human",
    ) -> dict[str, Any]:
        result = decode_payload(self.vault, session_id, text=text, rows=rows)
        self.audit.append(
            event_type="decode",
            actor=actor,
            session_id=session_id,
            decision="allowed",
            reason="Human decode of tokenized session",
        )
        return result

    def export_event(self, session_id: str, fmt: str, actor: str) -> None:
        self.audit.append(
            event_type="export",
            actor=actor,
            session_id=session_id,
            decision="allowed",
            reason=f"Decoded export as {fmt}",
        )

    def _transpile_for_adapter(self, sql: str, source_dialect: str) -> str:
        target = getattr(self.adapter, "dialect", "duckdb")
        source = normalize_dialect(source_dialect)
        if source == target:
            return sql
        try:
            return sqlglot.transpile(sql, read=source, write=target)[0]
        except Exception as exc:
            raise GatewayError(
                "TRANSPILE_ERROR",
                f"Could not transpile SQL from {source} to {target}.",
                http_status=400,
            ) from exc


def _canonicalize_columns(columns, rows, table):
    lookup = {c.lower(): c for c in table.columns}
    lookup["_gateway_k_count"] = "_gateway_k_count"

    def canon(name: str) -> str:
        raw = name.strip('"')
        return lookup.get(raw.lower(), raw)

    new_columns = [canon(c) for c in columns]
    new_rows = [{canon(k): v for k, v in row.items()} for row in rows]
    return new_columns, new_rows
