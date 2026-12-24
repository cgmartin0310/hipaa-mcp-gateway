"""Shared Mode 1 / Mode 2 / decode orchestration."""

from __future__ import annotations

import shutil
import threading
from pathlib import Path
from typing import Any

import sqlglot

from privacy_gateway.adapters.factory import create_adapter
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.datasource.bootstrap import bootstrap_policy, catalog_matches_database
from privacy_gateway.datasource.dsn import parse_connection, parse_dsn, scrub_secrets, spec_from_dsn_masked
from privacy_gateway.datasource.probe import test_connection
from privacy_gateway.datasource.snowflake import (
    parse_snowflake_connection,
    scrub_snowflake_secrets,
    snowflake_status_readonly,
    spec_from_secret_payload,
    test_snowflake_connection,
)
from privacy_gateway.datasource.sqlgen import generate_readonly_sql, generate_snowflake_readonly_sql
from privacy_gateway.datasource.store import DatasourceStore
from privacy_gateway.errors import GatewayError, PolicyViolation
from privacy_gateway.modes.aggregate import strip_leaky_columns, suppress_small_groups
from privacy_gateway.modes.enrich import attach_human_only_columns
from privacy_gateway.modes.tokenize import decode_payload, tokenize_rows
from privacy_gateway.policy.ast_guard import SqlGuard, normalize_dialect
from privacy_gateway.policy.loader import Policy, load_policy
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
        self.guard = SqlGuard(policy, source_database=self._source_database())
        self.master_key = decode_master_key(settings.vault_master_key)
        from privacy_gateway.classify.store import ClassificationStore

        self.classifications = ClassificationStore(
            policy,
            settings.resolve_path(settings.policy_path),
            settings.resolve_path(settings.data_dir),
        )
        self.datasources = DatasourceStore(
            settings.resolve_path(settings.data_dir) / "datasources.sqlite",
            self.master_key,
        )
        self._swap_lock = threading.Lock()
        self.default_dsn = settings.postgres_dsn
        self.default_kind = (settings.database_adapter or "postgres").lower()

    def replace_policy(self, policy: Policy) -> None:
        self.policy = policy
        self.guard = SqlGuard(policy, source_database=self._source_database())
        self.classifications.replace_policy(policy)
        self._refresh_adapter_policy()

    def _source_database(self) -> str | None:
        database = getattr(self.adapter, "database", None) or getattr(self.adapter, "catalog_database", None)
        if database:
            return str(database)
        if (self.settings.database_adapter or "").lower() == "snowflake":
            return self.settings.snowflake_database or None
        try:
            from privacy_gateway.datasource.dsn import parse_dsn

            return parse_dsn(self.settings.postgres_dsn).database
        except Exception:
            return None

    def list_schemas(self) -> dict[str, Any]:
        return self.policy.public_schema()

    def scan_schema(
        self,
        *,
        sample_patterns: bool = False,
        schemas: list[str] | None = None,
        actor: str = "human",
    ) -> dict[str, Any]:
        from privacy_gateway.classify.discovery import discover_and_merge

        summary = discover_and_merge(
            self.policy,
            self.adapter,
            sample_patterns=sample_patterns,
            schemas=schemas,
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
        self._refresh_adapter_policy()
        return {"scan": summary, "kpis": inventory["kpis"], "last_scan": inventory["last_scan"]}

    def datasource_status(self) -> dict[str, Any]:
        active = self.datasources.active_public()
        default_meta = self._default_source_meta()
        using_default = active is None
        current = (
            {
                **default_meta,
                "id": "default",
                "name": "Example / environment default",
                "status": "active",
                "is_default": True,
                "is_readonly": self._status_readonly(default_meta),
            }
            if using_default
            else {**active, "is_default": False, "is_readonly": self._status_readonly(active)}
        )
        saved = []
        for item in self.datasources.list_public():
            saved.append({**item, "is_readonly": self._status_readonly(item)})
        return {
            "active": current,
            "using_default": using_default,
            "saved": saved,
            "default": {
                "id": "default",
                "name": "Example / environment default",
                **default_meta,
                "is_readonly": self._status_readonly(default_meta),
            },
            "adapter": getattr(self.adapter, "name", self.default_kind),
            "dialect": getattr(self.adapter, "dialect", "postgres"),
        }

    def _default_source_meta(self) -> dict[str, Any]:
        if self.default_kind == "snowflake":
            return {
                "kind": "snowflake",
                "account": self.settings.snowflake_account,
                "host": self.settings.snowflake_account,
                "port": 443,
                "user": self.settings.snowflake_user,
                "username": self.settings.snowflake_user,
                "role": self.settings.snowflake_role,
                "warehouse": self.settings.snowflake_warehouse,
                "database": self.settings.snowflake_database,
                "schema": self.settings.snowflake_schema,
                "auth_method": self.settings.snowflake_auth_method,
            }
        meta = spec_from_dsn_masked(self.default_dsn)
        meta["kind"] = "postgres"
        return meta

    def _status_readonly(self, meta: dict[str, Any] | None) -> bool | None:
        payload = meta or {}
        kind = str(payload.get("kind") or self.default_kind or "postgres").strip().lower()
        if kind == "snowflake":
            stored = payload.get("is_readonly")
            stored_flag = stored if isinstance(stored, bool) else None
            return snowflake_status_readonly(str(payload.get("role") or ""), stored_flag)
        # Postgres adapters enforce session read-only; keep the historical default.
        if "is_readonly" in payload:
            return bool(payload.get("is_readonly"))
        return True

    def _payload_kind(self, payload: dict[str, Any]) -> str:
        kind = str(payload.get("kind") or "").strip().lower()
        if kind in {"snowflake", "postgres"}:
            return kind
        if payload.get("account") or payload.get("auth_method") or payload.get("private_key_pem") or payload.get("token"):
            return "snowflake"
        return "postgres"

    def test_datasource(self, payload: dict[str, Any], *, actor: str) -> dict[str, Any]:
        if self._payload_kind(payload) == "snowflake":
            return self._test_snowflake_datasource(payload, actor=actor)
        spec = parse_connection(payload)
        try:
            result = test_connection(
                spec,
                statement_timeout_ms=self.settings.postgres_statement_timeout_ms,
            )
        except GatewayError as exc:
            self.audit.append(
                event_type="datasource_test",
                actor=actor,
                decision="blocked",
                reason=scrub_secrets(
                    f"Connection test failed for {spec.username}@{spec.host}:{spec.port}/{spec.database}: {exc.message}",
                    [spec.password, spec.to_dsn()],
                ),
            )
            raise
        result["kind"] = "postgres"
        self.audit.append(
            event_type="datasource_test",
            actor=actor,
            decision="allowed",
            reason=(
                f"Connection test succeeded for {spec.username}@{spec.host}:{spec.port}/{spec.database}; "
                f"readonly={result['is_readonly']}; schemas={len(result['schemas'])}."
            ),
        )
        return result

    def _test_snowflake_datasource(self, payload: dict[str, Any], *, actor: str) -> dict[str, Any]:
        spec = parse_snowflake_connection(payload)
        try:
            result = test_snowflake_connection(
                spec,
                statement_timeout_s=self.settings.snowflake_statement_timeout_s,
            )
        except GatewayError as exc:
            self.audit.append(
                event_type="datasource_test",
                actor=actor,
                decision="blocked",
                reason=scrub_snowflake_secrets(
                    f"Snowflake connection test failed for {spec.user}@{spec.account}/{spec.database}: {exc.message}",
                    spec.secrets(),
                ),
            )
            raise
        self.audit.append(
            event_type="datasource_test",
            actor=actor,
            decision="allowed",
            reason=(
                f"Snowflake connection test succeeded for {spec.user}@{spec.account}/{spec.database} "
                f"role={spec.role or result.get('role')} warehouse={spec.warehouse or result.get('warehouse')} "
                f"auth={spec.auth_method}; readonly={result['is_readonly']}; schemas={len(result['schemas'])}."
            ),
        )
        return result

    def test_active_datasource(self, *, actor: str) -> dict[str, Any]:
        """Probe the currently active adapter using server-side credentials only."""
        secret = self.datasources.active_secret()
        if secret:
            if secret.get("kind") == "snowflake":
                spec = spec_from_secret_payload(secret)
                return self._probe_active_snowflake(spec, actor=actor, source="saved")
            spec = parse_dsn(str(secret.get("dsn") or ""))
            return self._probe_active_postgres(spec, actor=actor, source="saved")
        if self.default_kind == "snowflake":
            spec = parse_snowflake_connection(self._default_snowflake_payload())
            return self._probe_active_snowflake(spec, actor=actor, source="environment")
        spec = parse_dsn(self.default_dsn)
        return self._probe_active_postgres(spec, actor=actor, source="environment")

    def _default_snowflake_payload(self) -> dict[str, Any]:
        return {
            "kind": "snowflake",
            "account": self.settings.snowflake_account,
            "user": self.settings.snowflake_user,
            "username": self.settings.snowflake_user,
            "role": self.settings.snowflake_role,
            "warehouse": self.settings.snowflake_warehouse,
            "database": self.settings.snowflake_database,
            "schema": self.settings.snowflake_schema,
            "auth_method": self.settings.snowflake_auth_method,
            "private_key_pem": self.settings.snowflake_private_key_pem,
            "private_key_passphrase": self.settings.snowflake_private_key_passphrase,
            "token": self.settings.snowflake_pat,
        }

    def _probe_active_postgres(self, spec, *, actor: str, source: str) -> dict[str, Any]:
        try:
            result = test_connection(
                spec,
                statement_timeout_ms=self.settings.postgres_statement_timeout_ms,
            )
        except GatewayError as exc:
            self.audit.append(
                event_type="datasource_test_active",
                actor=actor,
                decision="blocked",
                reason=scrub_secrets(
                    f"Active {source} connection test failed for {spec.username}@{spec.host}:{spec.port}/{spec.database}: {exc.message}",
                    [spec.password, spec.to_dsn()],
                ),
            )
            raise
        result["kind"] = "postgres"
        result["source"] = source
        self.audit.append(
            event_type="datasource_test_active",
            actor=actor,
            decision="allowed",
            reason=(
                f"Active {source} connection test succeeded for {spec.username}@{spec.host}:{spec.port}/{spec.database}; "
                f"readonly={result['is_readonly']}; schemas={len(result['schemas'])}."
            ),
        )
        return result

    def _probe_active_snowflake(self, spec, *, actor: str, source: str) -> dict[str, Any]:
        try:
            result = test_snowflake_connection(
                spec,
                statement_timeout_s=self.settings.snowflake_statement_timeout_s,
            )
        except GatewayError as exc:
            self.audit.append(
                event_type="datasource_test_active",
                actor=actor,
                decision="blocked",
                reason=scrub_snowflake_secrets(
                    f"Active {source} Snowflake connection test failed for {spec.user}@{spec.account}/{spec.database}: {exc.message}",
                    spec.secrets(),
                ),
            )
            raise
        result["source"] = source
        self.audit.append(
            event_type="datasource_test_active",
            actor=actor,
            decision="allowed",
            reason=(
                f"Active {source} Snowflake connection test succeeded for {spec.user}@{spec.account}/{spec.database} "
                f"role={spec.role or result.get('role')} warehouse={spec.warehouse or result.get('warehouse')} "
                f"auth={spec.auth_method}; readonly={result['is_readonly']}; schemas={len(result['schemas'])}."
            ),
        )
        return result

    def generate_datasource_sql(self, payload: dict[str, Any], *, actor: str) -> dict[str, Any]:
        if self._payload_kind(payload) == "snowflake" or str(payload.get("kind") or "").lower() == "snowflake":
            generated = generate_snowflake_readonly_sql(
                database=str(payload.get("database") or ""),
                schemas=[str(item) for item in (payload.get("schemas") or [])],
                role_name=str(payload.get("role_name") or "GATEWAY_READONLY_ROLE"),
                warehouse=str(payload.get("warehouse") or "ANALYTICS_WH"),
                svc_user=str(payload.get("svc_user") or payload.get("user") or "GATEWAY_SVC"),
                tables=[str(item) for item in (payload.get("tables") or [])],
                rsa_public_key=str(payload.get("rsa_public_key") or "<RSA_PUBLIC_KEY>"),
            )
            self.audit.append(
                event_type="datasource_sql",
                actor=actor,
                decision="allowed",
                reason=(
                    f"Generated Snowflake read-only role SQL for database {generated['database']} "
                    f"role {generated['role_name']} with RSA public key placeholder only."
                ),
            )
            return generated
        generated = generate_readonly_sql(
            database=str(payload.get("database") or ""),
            schemas=[str(item) for item in (payload.get("schemas") or [])],
            role_name=str(payload.get("role_name") or "gateway_reader"),
            tables=[str(item) for item in (payload.get("tables") or [])],
        )
        generated["kind"] = "postgres"
        self.audit.append(
            event_type="datasource_sql",
            actor=actor,
            decision="allowed",
            reason=(
                f"Generated read-only role SQL for database {generated['database']} "
                f"role {generated['role_name']} with password placeholder only."
            ),
        )
        return generated

    def activate_datasource(self, payload: dict[str, Any], *, actor: str) -> dict[str, Any]:
        if self._payload_kind(payload) == "snowflake":
            return self._activate_snowflake_datasource(payload, actor=actor)
        spec = parse_connection(payload)
        probe = self.test_datasource(payload, actor=actor)
        schemas = [str(item).strip() for item in (payload.get("schemas") or []) if str(item).strip()]
        if not schemas:
            schemas = [row["schema"] for row in probe["schemas"] if row.get("table_count")]
        if not schemas and probe["schemas"]:
            schemas = [probe["schemas"][0]["schema"]]
        sample_patterns = bool(payload.get("sample_patterns"))
        scan = bool(payload.get("scan", True))

        with self._swap_lock:
            self._snapshot_default_policy()
            saved = self.datasources.save(
                spec,
                is_readonly=probe["is_readonly"] if isinstance(probe.get("is_readonly"), bool) else False,
                activate=True,
            )
            database = str(probe.get("database") or spec.database)
            if not catalog_matches_database(self.policy, database) or self.policy.document.dialect_default != "postgres":
                policy = bootstrap_policy(
                    database=database,
                    schema=schemas[0] if schemas else "public",
                    default_k=self.settings.default_k,
                    dialect="postgres",
                )
                self._write_policy(policy)
                self.replace_policy(policy)
            self._swap_adapter(kind="postgres", dsn=spec.to_dsn())

        scan_result = None
        if scan:
            scan_result = self.scan_schema(
                sample_patterns=sample_patterns,
                schemas=schemas,
                actor=actor,
            )
            self._write_policy(self.policy)

        self.audit.append(
            event_type="datasource_activate",
            actor=actor,
            decision="allowed",
            reason=(
                f"Activated data source {spec.username}@{spec.host}:{spec.port}/{spec.database}; "
                f"readonly={probe['is_readonly']}; scanned={scan}."
            ),
        )
        return {
            "connection": saved,
            "probe": {k: v for k, v in probe.items() if k != "connection"},
            "scan": scan_result,
            "active": self.datasource_status()["active"],
            "needs_review": (scan_result or {}).get("kpis", {}).get("needs_review"),
        }

    def _activate_snowflake_datasource(self, payload: dict[str, Any], *, actor: str) -> dict[str, Any]:
        spec = parse_snowflake_connection(payload)
        probe = self._test_snowflake_datasource(payload, actor=actor)
        schemas = [str(item).strip() for item in (payload.get("schemas") or []) if str(item).strip()]
        if not schemas:
            schemas = [row["schema"] for row in probe["schemas"] if row.get("table_count")]
        if not schemas and probe["schemas"]:
            schemas = [probe["schemas"][0]["schema"]]
        if not schemas and spec.schema:
            schemas = [spec.schema]
        sample_patterns = bool(payload.get("sample_patterns"))
        scan = bool(payload.get("scan", True))

        with self._swap_lock:
            self._snapshot_default_policy()
            saved = self.datasources.save_snowflake(
                spec,
                is_readonly=probe.get("is_readonly"),
                activate=True,
            )
            database = str(probe.get("database") or spec.database)
            if not catalog_matches_database(self.policy, database) or self.policy.document.dialect_default != "snowflake":
                policy = bootstrap_policy(
                    database=database,
                    schema=schemas[0] if schemas else (spec.schema or "PUBLIC"),
                    default_k=self.settings.default_k,
                    dialect="snowflake",
                )
                self._write_policy(policy)
                self.replace_policy(policy)
            self._swap_adapter(kind="snowflake", snowflake=spec.to_secret_payload())

        scan_result = None
        if scan:
            scan_result = self.scan_schema(
                sample_patterns=sample_patterns,
                schemas=schemas,
                actor=actor,
            )
            self._write_policy(self.policy)

        self.audit.append(
            event_type="datasource_activate",
            actor=actor,
            decision="allowed",
            reason=(
                f"Activated Snowflake data source {spec.user}@{spec.account}/{spec.database} "
                f"role={spec.role} warehouse={spec.warehouse} auth={spec.auth_method}; "
                f"readonly={probe['is_readonly']}; scanned={scan}."
            ),
        )
        return {
            "connection": saved,
            "probe": {k: v for k, v in probe.items() if k != "connection"},
            "scan": scan_result,
            "active": self.datasource_status()["active"],
            "needs_review": (scan_result or {}).get("kpis", {}).get("needs_review"),
        }

    def activate_saved_datasource(self, connection_id: str, *, actor: str) -> dict[str, Any]:
        kind = self.datasources.kind_for(connection_id)
        if kind == "snowflake":
            spec = self.datasources.snowflake_spec_for(connection_id)
            probe = test_snowflake_connection(
                spec, statement_timeout_s=self.settings.snowflake_statement_timeout_s
            )
            with self._swap_lock:
                self._snapshot_default_policy()
                saved = self.datasources.activate(connection_id)
                database = str(probe.get("database") or spec.database)
                if not catalog_matches_database(self.policy, database) or self.policy.document.dialect_default != "snowflake":
                    policy = bootstrap_policy(
                        database=database,
                        schema=self.policy.document.catalog.schema_name or spec.schema or "PUBLIC",
                        default_k=self.settings.default_k,
                        dialect="snowflake",
                    )
                    self._write_policy(policy)
                    self.replace_policy(policy)
                self._swap_adapter(kind="snowflake", snowflake=spec.to_secret_payload())
            self.audit.append(
                event_type="datasource_activate",
                actor=actor,
                decision="allowed",
                reason=f"Activated saved Snowflake data source {spec.user}@{spec.account}/{spec.database}.",
            )
            return {"connection": saved, "active": self.datasource_status()["active"], "probe": probe}

        spec = self.datasources.spec_for(connection_id)
        probe = test_connection(spec, statement_timeout_ms=self.settings.postgres_statement_timeout_ms)
        with self._swap_lock:
            self._snapshot_default_policy()
            saved = self.datasources.activate(connection_id)
            database = str(probe.get("database") or spec.database)
            if not catalog_matches_database(self.policy, database) or self.policy.document.dialect_default != "postgres":
                policy = bootstrap_policy(
                    database=database,
                    schema=self.policy.document.catalog.schema_name or "public",
                    default_k=self.settings.default_k,
                    dialect="postgres",
                )
                self._write_policy(policy)
                self.replace_policy(policy)
            self._swap_adapter(kind="postgres", dsn=spec.to_dsn())
        self.audit.append(
            event_type="datasource_activate",
            actor=actor,
            decision="allowed",
            reason=f"Activated saved data source {spec.username}@{spec.host}:{spec.port}/{spec.database}.",
        )
        return {"connection": saved, "active": self.datasource_status()["active"], "probe": probe}

    def use_default_datasource(self, *, actor: str) -> dict[str, Any]:
        with self._swap_lock:
            self.datasources.deactivate_all()
            self._restore_default_policy()
            self._swap_adapter(kind=self.default_kind, dsn=self.default_dsn if self.default_kind == "postgres" else None)
        self.audit.append(
            event_type="datasource_default",
            actor=actor,
            decision="allowed",
            reason="Switched back to the example / environment default data source.",
        )
        return self.datasource_status()

    def delete_datasource(self, connection_id: str, *, actor: str) -> dict[str, Any]:
        public = self.datasources.get_public(connection_id)
        was_active = bool(public.get("is_active"))
        self.datasources.delete(connection_id)
        if was_active:
            self.use_default_datasource(actor=actor)
        target = (
            f"{public.get('username')}@{public.get('account') or public.get('host')}/{public.get('database')}"
        )
        self.audit.append(
            event_type="datasource_delete",
            actor=actor,
            decision="allowed",
            reason=f"Removed saved data source {target}.",
        )
        return {"deleted": public, "active": self.datasource_status()["active"]}

    def restore_active_datasource(self) -> None:
        secret = self.datasources.active_secret()
        if not secret:
            return
        if secret.get("kind") == "snowflake":
            spec_db = str(secret.get("database") or "")
            if not catalog_matches_database(self.policy, spec_db) or self.policy.document.dialect_default != "snowflake":
                policy = bootstrap_policy(
                    database=spec_db,
                    schema=str(secret.get("schema") or self.policy.document.catalog.schema_name or "PUBLIC"),
                    default_k=self.settings.default_k,
                    dialect="snowflake",
                )
                sidecar = self.classifications.sidecar_path
                if sidecar.exists():
                    try:
                        policy = load_policy(sidecar)
                    except Exception:
                        pass
                self.replace_policy(policy)
            self._swap_adapter(kind="snowflake", snowflake=secret)
            return
        dsn = str(secret.get("dsn") or "")
        if not dsn:
            return
        spec = parse_dsn(dsn)
        if not catalog_matches_database(self.policy, spec.database):
            policy = bootstrap_policy(
                database=spec.database,
                schema=self.policy.document.catalog.schema_name or "public",
                default_k=self.settings.default_k,
            )
            sidecar = self.classifications.sidecar_path
            if sidecar.exists():
                try:
                    policy = load_policy(sidecar)
                except Exception:
                    pass
            self.replace_policy(policy)
        self._swap_adapter(kind="postgres", dsn=dsn)

    def _swap_adapter(
        self,
        dsn: str | None = None,
        *,
        kind: str | None = None,
        snowflake: dict[str, Any] | None = None,
    ) -> None:
        adapter = create_adapter(self.settings, self.policy, dsn=dsn, kind=kind, snowflake=snowflake)
        previous = self.adapter
        self.adapter = adapter
        self.guard = SqlGuard(self.policy, source_database=self._source_database())
        dialect = getattr(adapter, "dialect", None)
        if dialect and self.policy.document.dialect_default != dialect:
            self.policy.document.dialect_default = dialect
        try:
            previous.close()
        except Exception:
            pass

    def _refresh_adapter_policy(self) -> None:
        if not hasattr(self.adapter, "catalog_database"):
            return
        self.adapter.catalog_database = self.policy.document.catalog.database
        if getattr(self.adapter, "dialect", "") == "snowflake":
            self.adapter.quoted_relations = [
                (table.database, table.schema_name, table.table)
                for table in self.policy.document.allowed_tables.values()
            ]
            if hasattr(self.adapter, "quoted_identifiers"):
                self.adapter.quoted_identifiers = bool(self.policy.document.quoted_identifiers)
            return
        self.adapter.quoted_relations = [
            (table.schema_name, table.table) for table in self.policy.document.allowed_tables.values()
        ]

    def _policy_path(self) -> Path:
        return self.settings.resolve_path(self.settings.policy_path)

    def _default_policy_path(self) -> Path:
        return self.settings.resolve_path(self.settings.data_dir) / "policy.default.yaml"

    def _snapshot_default_policy(self) -> None:
        if self.datasources.active_public() is not None:
            return
        target = self._default_policy_path()
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(self.classifications.render_yaml(), encoding="utf-8")

    def _restore_default_policy(self) -> None:
        snapshot = self._default_policy_path()
        target = self._policy_path()
        if snapshot.exists():
            if target.parent.exists() and os_access_write(target):
                shutil.copyfile(snapshot, target)
            policy = load_policy(snapshot)
        else:
            policy = load_policy(target)
        self.replace_policy(policy)

    def _write_policy(self, policy: Policy) -> None:
        path = self._policy_path()
        self.classifications.replace_policy(policy)
        rendered = self.classifications.render_yaml()
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(rendered, encoding="utf-8")
        except OSError:
            self.classifications._write_sidecar()

    def query_aggregate(
        self,
        sql: str,
        *,
        dialect: str | None = None,
        actor: str = "agent",
    ) -> dict[str, Any]:
        dialect = dialect or getattr(self.adapter, "dialect", None)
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
        try:
            columns, rows = self.adapter.execute(exec_sql)
        except GatewayError as exc:
            self.audit.append(
                event_type="query",
                actor=actor,
                dialect=dialect,
                mode="mode1",
                decision="blocked",
                reason=exc.message,
                sql=sql,
            )
            raise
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
        dialect = dialect or getattr(self.adapter, "dialect", None)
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
        try:
            columns, rows = self.adapter.execute(exec_sql)
        except GatewayError as exc:
            self.audit.append(
                event_type="query",
                actor=actor,
                session_id=session_id,
                dialect=dialect,
                mode="mode2",
                decision="blocked",
                reason=exc.message,
                sql=sql,
            )
            raise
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
            if guard.hidden_entity_key:
                hidden = guard.hidden_entity_key.lower()
                columns = [c for c in columns if c.strip('"').lower() != hidden]
                rows = [
                    {k: v for k, v in row.items() if k.strip('"').lower() != hidden}
                    for row in rows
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
        payload = {
            "mode": "mode2",
            "decision": guard.decision,
            "reason": guard.reason,
            "session_id": session,
            "columns": columns,
            "rows": rows,
            "row_count": len(rows),
        }
        if session:
            payload["decode_session_id"] = session
            payload["decode_url"] = self.decode_url_for(session)
        return payload

    def decode_url_for(self, session_id: str) -> str:
        base = (self.settings.decode_ui_base_url or "http://localhost:8080").rstrip("/")
        return f"{base}/decode?session={session_id}"

    def connect_info(self) -> dict[str, Any]:
        gateway = (self.settings.gateway_public_url or "http://localhost:8000").rstrip("/")
        decode_ui = (self.settings.decode_ui_base_url or "http://localhost:8080").rstrip("/")
        return {
            "gateway_public_url": gateway,
            "decode_ui_base_url": decode_ui,
            "token_placeholder": "${env:GATEWAY_API_TOKEN}",
            "endpoints": {
                "mcp_streamable_http": f"{gateway}/mcp",
                "mcp_sse": f"{gateway}/mcp-sse/sse",
                "rest_aggregate": f"{gateway}/api/v1/query/aggregate",
                "rest_tokenized": f"{gateway}/api/v1/query/tokenized",
            },
        }

    def decode(
        self,
        session_id: str,
        *,
        text: str | None = None,
        rows: list[dict[str, Any]] | None = None,
        actor: str = "human",
    ) -> dict[str, Any]:
        vault_payload = self.vault.get(session_id)
        source_rows = rows or vault_payload.get("last_rows")
        result = decode_payload(self.vault, session_id, text=text, rows=rows)
        table_name = vault_payload.get("table")
        table = None
        if table_name:
            try:
                table = self.policy.get_table(str(table_name))
            except Exception:
                table = None
        if table is not None:
            enriched = attach_human_only_columns(
                policy=self.policy,
                adapter=self.adapter,
                table=table,
                payload=vault_payload,
                decoded_rows=result.get("decoded_rows"),
                quoted=bool(self.policy.document.quoted_identifiers),
                max_rows=int(self.policy.document.mode2.max_rows),
                source_rows=source_rows if isinstance(source_rows, list) else None,
            )
            result["decoded_rows"] = enriched["decoded_rows"]
            result["human_only_columns"] = enriched["human_only_columns"]
            result["enrichment"] = enriched["enrichment"]
            if enriched["enrichment"].get("ran"):
                columns = enriched["enrichment"].get("columns") or []
                sources = enriched["enrichment"].get("source_tables") or []
                self.audit.append(
                    event_type="human_enrichment",
                    actor=actor,
                    session_id=session_id,
                    decision="allowed",
                    reason=(
                        "Human-only decode enrichment attached "
                        f"{', '.join(columns) or 'no columns'} "
                        f"from {', '.join(sources) or table.table} "
                        f"for {int(enriched['enrichment'].get('row_count') or 0)} row(s)."
                    ),
                )
        else:
            result["human_only_columns"] = []
            result["enrichment"] = {
                "ran": False,
                "source_tables": [],
                "columns": [],
                "row_count": 0,
                "warnings": ["Session table is no longer on the allowlist; human-only enrichment was skipped."],
            }
        result["decode_session_id"] = session_id
        result["decode_url"] = self.decode_url_for(session_id)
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


def os_access_write(path: Path) -> bool:
    import os

    if path.exists():
        return os.access(path, os.W_OK)
    return os.access(path.parent, os.W_OK)
