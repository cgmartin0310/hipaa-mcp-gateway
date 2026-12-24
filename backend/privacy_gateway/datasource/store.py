"""AES-256-GCM persistence for saved PostgreSQL and Snowflake connections."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from privacy_gateway.datasource.dsn import ConnectionSpec, parse_dsn
from privacy_gateway.datasource.snowflake import SnowflakeSpec, spec_from_secret_payload
from privacy_gateway.errors import GatewayError, NotFoundError
from privacy_gateway.vault.crypto import decrypt_json, derive_session_key, encrypt_json

_STORE_KEY_INFO = "datasource-store-v1"


def _encode_readonly(value: bool | None) -> int | None:
    if value is True:
        return 1
    if value is False:
        return 0
    return None


def _decode_readonly(value: Any, kind: str) -> bool | None:
    if (kind or "postgres") != "snowflake":
        return bool(value)
    if value is None:
        return None
    number = int(value)
    if number == 1:
        return True
    if number == 0:
        return False
    return None


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class DatasourceStore:
    def __init__(self, path: Path, master_key: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._key = derive_session_key(master_key, _STORE_KEY_INFO)
        self._lock = threading.Lock()
        self._con = sqlite3.connect(str(path), check_same_thread=False)
        self._con.execute(
            """
            CREATE TABLE IF NOT EXISTS datasource_connections (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                database TEXT NOT NULL,
                username TEXT NOT NULL,
                sslmode TEXT,
                status TEXT NOT NULL,
                is_readonly INTEGER,
                is_active INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        self._con.execute(
            """
            CREATE TABLE IF NOT EXISTS datasource_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        self._ensure_columns()
        self._con.commit()

    def _ensure_columns(self) -> None:
        existing = {
            row[1] for row in self._con.execute("PRAGMA table_info(datasource_connections)").fetchall()
        }
        extras = {
            "kind": "TEXT NOT NULL DEFAULT 'postgres'",
            "account": "TEXT",
            "warehouse": "TEXT",
            "role": "TEXT",
            "auth_method": "TEXT",
            "schema_name": "TEXT",
        }
        for name, decl in extras.items():
            if name not in existing:
                self._con.execute(f"ALTER TABLE datasource_connections ADD COLUMN {name} {decl}")
        self._relax_readonly_nullability()

    def _relax_readonly_nullability(self) -> None:
        info = {
            row[1]: row for row in self._con.execute("PRAGMA table_info(datasource_connections)").fetchall()
        }
        readonly = info.get("is_readonly")
        if not readonly or int(readonly[3] or 0) == 0:
            return
        self._con.execute("ALTER TABLE datasource_connections RENAME TO datasource_connections_legacy")
        self._con.execute(
            """
            CREATE TABLE datasource_connections (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                database TEXT NOT NULL,
                username TEXT NOT NULL,
                sslmode TEXT,
                status TEXT NOT NULL,
                is_readonly INTEGER,
                is_active INTEGER NOT NULL,
                nonce BLOB NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                kind TEXT NOT NULL DEFAULT 'postgres',
                account TEXT,
                warehouse TEXT,
                role TEXT,
                auth_method TEXT,
                schema_name TEXT
            )
            """
        )
        self._con.execute(
            """
            INSERT INTO datasource_connections(
                id, name, host, port, database, username, sslmode, status,
                is_readonly, is_active, nonce, ciphertext, created_at, updated_at,
                kind, account, warehouse, role, auth_method, schema_name
            )
            SELECT id, name, host, port, database, username, sslmode, status,
                   is_readonly, is_active, nonce, ciphertext, created_at, updated_at,
                   COALESCE(kind, 'postgres'), account, warehouse, role, auth_method, schema_name
            FROM datasource_connections_legacy
            """
        )
        self._con.execute("DROP TABLE datasource_connections_legacy")

    def list_public(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._con.execute(
                """
                SELECT id, name, host, port, database, username, sslmode, status,
                       is_readonly, is_active, created_at, updated_at,
                       kind, account, warehouse, role, auth_method, schema_name
                FROM datasource_connections
                ORDER BY updated_at DESC
                """
            ).fetchall()
        return [self._public_list_row(row) for row in rows]

    def get_public(self, connection_id: str) -> dict[str, Any]:
        row = self._fetch(connection_id)
        return self._public_fetch_row(row)

    def active_public(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._con.execute(
                """
                SELECT id, name, host, port, database, username, sslmode, status,
                       is_readonly, is_active, created_at, updated_at,
                       kind, account, warehouse, role, auth_method, schema_name
                FROM datasource_connections
                WHERE is_active = 1
                LIMIT 1
                """
            ).fetchone()
        return self._public_list_row(row) if row else None

    def active_dsn(self) -> str | None:
        payload = self.active_secret()
        if not payload:
            return None
        if payload.get("kind") == "snowflake":
            return None
        dsn = payload.get("dsn")
        return str(dsn) if dsn else None

    def active_secret(self) -> dict[str, Any] | None:
        with self._lock:
            row = self._con.execute(
                "SELECT nonce, ciphertext FROM datasource_connections WHERE is_active = 1 LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return self._decrypt_payload(row[0], row[1])

    def save(
        self,
        spec: ConnectionSpec,
        *,
        is_readonly: bool | None,
        status: str = "saved",
        activate: bool = False,
        connection_id: str | None = None,
    ) -> dict[str, Any]:
        return self._save_record(
            kind="postgres",
            name=spec.name or spec.database,
            host=spec.host,
            port=spec.port,
            database=spec.database,
            username=spec.username,
            sslmode=spec.sslmode,
            account=None,
            warehouse=None,
            role=None,
            auth_method=None,
            schema_name=None,
            secret={"kind": "postgres", "dsn": spec.to_dsn()},
            is_readonly=is_readonly,
            status=status,
            activate=activate,
            connection_id=connection_id,
            match=("postgres", spec.host, spec.port, spec.database, spec.username),
        )

    def save_snowflake(
        self,
        spec: SnowflakeSpec,
        *,
        is_readonly: bool | None,
        status: str = "saved",
        activate: bool = False,
        connection_id: str | None = None,
    ) -> dict[str, Any]:
        return self._save_record(
            kind="snowflake",
            name=spec.name or spec.database or spec.account,
            host=spec.account,
            port=443,
            database=spec.database,
            username=spec.user,
            sslmode=None,
            account=spec.account,
            warehouse=spec.warehouse,
            role=spec.role,
            auth_method=spec.auth_method,
            schema_name=spec.schema,
            secret=spec.to_secret_payload(),
            is_readonly=is_readonly,
            status=status,
            activate=activate,
            connection_id=connection_id,
            match=("snowflake", spec.account, 443, spec.database, spec.user),
        )

    def _save_record(
        self,
        *,
        kind: str,
        name: str,
        host: str,
        port: int,
        database: str,
        username: str,
        sslmode: str | None,
        account: str | None,
        warehouse: str | None,
        role: str | None,
        auth_method: str | None,
        schema_name: str | None,
        secret: dict[str, Any],
        is_readonly: bool | None,
        status: str,
        activate: bool,
        connection_id: str | None,
        match: tuple,
    ) -> dict[str, Any]:
        now = _now()
        nonce, ciphertext = self._encrypt_payload(secret)
        with self._lock:
            existing = None
            if connection_id:
                existing = self._con.execute(
                    "SELECT id FROM datasource_connections WHERE id = ?",
                    (connection_id,),
                ).fetchone()
            if existing is None:
                existing = self._con.execute(
                    """
                    SELECT id FROM datasource_connections
                    WHERE COALESCE(kind, 'postgres') = ? AND host = ? AND port = ? AND database = ? AND username = ?
                    """,
                    match,
                ).fetchone()
            conn_id = existing[0] if existing else (connection_id or uuid.uuid4().hex)
            if activate:
                self._con.execute("UPDATE datasource_connections SET is_active = 0")
            values = (
                name,
                host,
                port,
                database,
                username,
                sslmode,
                "active" if activate else status,
                _encode_readonly(is_readonly),
                1 if activate else 0,
                nonce,
                ciphertext,
                now,
                kind,
                account,
                warehouse,
                role,
                auth_method,
                schema_name,
            )
            if existing:
                self._con.execute(
                    """
                    UPDATE datasource_connections
                    SET name = ?, host = ?, port = ?, database = ?, username = ?, sslmode = ?,
                        status = ?, is_readonly = ?, is_active = ?, nonce = ?, ciphertext = ?,
                        updated_at = ?, kind = ?, account = ?, warehouse = ?, role = ?,
                        auth_method = ?, schema_name = ?
                    WHERE id = ?
                    """,
                    (*values, conn_id),
                )
            else:
                self._con.execute(
                    """
                    INSERT INTO datasource_connections(
                        id, name, host, port, database, username, sslmode, status,
                        is_readonly, is_active, nonce, ciphertext, created_at, updated_at,
                        kind, account, warehouse, role, auth_method, schema_name
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        conn_id,
                        name,
                        host,
                        port,
                        database,
                        username,
                        sslmode,
                        "active" if activate else status,
                        _encode_readonly(is_readonly),
                        1 if activate else 0,
                        nonce,
                        ciphertext,
                        now,
                        now,
                        kind,
                        account,
                        warehouse,
                        role,
                        auth_method,
                        schema_name,
                    ),
                )
            self._con.commit()
        return self.get_public(conn_id)

    def activate(self, connection_id: str) -> dict[str, Any]:
        self._fetch(connection_id)
        with self._lock:
            self._con.execute("UPDATE datasource_connections SET is_active = 0, status = CASE WHEN status = 'active' THEN 'saved' ELSE status END")
            self._con.execute(
                "UPDATE datasource_connections SET is_active = 1, status = 'active', updated_at = ? WHERE id = ?",
                (_now(), connection_id),
            )
            self._con.commit()
        return self.get_public(connection_id)

    def deactivate_all(self) -> None:
        with self._lock:
            self._con.execute(
                "UPDATE datasource_connections SET is_active = 0, status = CASE WHEN status = 'active' THEN 'saved' ELSE status END"
            )
            self._con.commit()

    def delete(self, connection_id: str) -> dict[str, Any]:
        public = self.get_public(connection_id)
        with self._lock:
            self._con.execute("DELETE FROM datasource_connections WHERE id = ?", (connection_id,))
            self._con.commit()
        return public

    def decrypt_dsn(self, connection_id: str) -> str:
        payload = self.decrypt_secret(connection_id)
        dsn = payload.get("dsn")
        if not dsn:
            raise GatewayError(
                "DATASOURCE_DECRYPT_FAILED",
                "Saved connection credentials could not be decrypted.",
                http_status=500,
            )
        return str(dsn)

    def decrypt_secret(self, connection_id: str) -> dict[str, Any]:
        row = self._fetch(connection_id)
        return self._decrypt_payload(row[10], row[11])

    def spec_for(self, connection_id: str) -> ConnectionSpec:
        payload = self.decrypt_secret(connection_id)
        if payload.get("kind") == "snowflake":
            raise GatewayError(
                "INVALID_CONNECTION",
                "That saved connection is Snowflake, not PostgreSQL.",
                http_status=400,
            )
        return parse_dsn(str(payload.get("dsn") or ""))

    def snowflake_spec_for(self, connection_id: str) -> SnowflakeSpec:
        payload = self.decrypt_secret(connection_id)
        if payload.get("kind") != "snowflake":
            raise GatewayError(
                "INVALID_CONNECTION",
                "That saved connection is not Snowflake.",
                http_status=400,
            )
        return spec_from_secret_payload(payload)

    def kind_for(self, connection_id: str) -> str:
        public = self.get_public(connection_id)
        return str(public.get("kind") or "postgres")

    def _fetch(self, connection_id: str) -> tuple:
        with self._lock:
            row = self._con.execute(
                """
                SELECT id, name, host, port, database, username, sslmode, status,
                       is_readonly, is_active, nonce, ciphertext, created_at, updated_at,
                       kind, account, warehouse, role, auth_method, schema_name
                FROM datasource_connections
                WHERE id = ?
                """,
                (connection_id,),
            ).fetchone()
        if not row:
            raise NotFoundError("Saved connection was not found.")
        return row

    def _encrypt_payload(self, payload: dict[str, Any]) -> tuple[bytes, bytes]:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        return encrypt_json(self._key, raw)

    def _encrypt(self, dsn: str) -> tuple[bytes, bytes]:
        return self._encrypt_payload({"kind": "postgres", "dsn": dsn})

    def _decrypt_payload(self, nonce: bytes, ciphertext: bytes) -> dict[str, Any]:
        try:
            raw = decrypt_json(self._key, nonce, ciphertext)
            payload = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise GatewayError(
                "DATASOURCE_DECRYPT_FAILED",
                "Saved connection credentials could not be decrypted.",
                http_status=500,
            ) from exc
        if not isinstance(payload, dict):
            raise GatewayError(
                "DATASOURCE_DECRYPT_FAILED",
                "Saved connection credentials could not be decrypted.",
                http_status=500,
            )
        if payload.get("dsn") and not payload.get("kind"):
            payload["kind"] = "postgres"
        if payload.get("kind") == "snowflake":
            return payload
        if not payload.get("dsn"):
            raise GatewayError(
                "DATASOURCE_DECRYPT_FAILED",
                "Saved connection credentials could not be decrypted.",
                http_status=500,
            )
        return payload

    def _decrypt(self, nonce: bytes, ciphertext: bytes) -> str:
        payload = self._decrypt_payload(nonce, ciphertext)
        return str(payload.get("dsn") or "")

    @staticmethod
    def _decorate_public(payload: dict[str, Any]) -> dict[str, Any]:
        kind = payload.get("kind") or "postgres"
        payload["kind"] = kind
        if kind == "snowflake":
            payload["account"] = payload.get("account") or payload.get("host")
            payload["user"] = payload.get("username")
        return payload

    @classmethod
    def _public_list_row(cls, row: tuple) -> dict[str, Any]:
        return cls._decorate_public(
            {
                "id": row[0],
                "name": row[1],
                "host": row[2],
                "port": row[3],
                "database": row[4],
                "username": row[5],
                "sslmode": row[6],
                "status": row[7],
                "is_readonly": _decode_readonly(row[8], row[12] if len(row) > 12 and row[12] else "postgres"),
                "is_active": bool(row[9]),
                "created_at": row[10],
                "updated_at": row[11],
                "kind": row[12] if len(row) > 12 and row[12] else "postgres",
                "account": row[13] if len(row) > 13 else None,
                "warehouse": row[14] if len(row) > 14 else None,
                "role": row[15] if len(row) > 15 else None,
                "auth_method": row[16] if len(row) > 16 else None,
                "schema": row[17] if len(row) > 17 else None,
            }
        )

    @classmethod
    def _public_fetch_row(cls, row: tuple) -> dict[str, Any]:
        return cls._decorate_public(
            {
                "id": row[0],
                "name": row[1],
                "host": row[2],
                "port": row[3],
                "database": row[4],
                "username": row[5],
                "sslmode": row[6],
                "status": row[7],
                "is_readonly": _decode_readonly(row[8], row[14] if len(row) > 14 and row[14] else "postgres"),
                "is_active": bool(row[9]),
                "created_at": row[12],
                "updated_at": row[13],
                "kind": row[14] if len(row) > 14 and row[14] else "postgres",
                "account": row[15] if len(row) > 15 else None,
                "warehouse": row[16] if len(row) > 16 else None,
                "role": row[17] if len(row) > 17 else None,
                "auth_method": row[18] if len(row) > 18 else None,
                "schema": row[19] if len(row) > 19 else None,
            }
        )
