"""AES-256-GCM persistence for saved PostgreSQL connections."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from privacy_gateway.datasource.dsn import ConnectionSpec, parse_dsn
from privacy_gateway.errors import GatewayError, NotFoundError
from privacy_gateway.vault.crypto import decrypt_json, derive_session_key, encrypt_json

_STORE_KEY_INFO = "datasource-store-v1"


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
                is_readonly INTEGER NOT NULL,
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
        self._con.commit()

    def list_public(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._con.execute(
                """
                SELECT id, name, host, port, database, username, sslmode, status,
                       is_readonly, is_active, created_at, updated_at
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
                       is_readonly, is_active, created_at, updated_at
                FROM datasource_connections
                WHERE is_active = 1
                LIMIT 1
                """
            ).fetchone()
        return self._public_list_row(row) if row else None

    def active_dsn(self) -> str | None:
        with self._lock:
            row = self._con.execute(
                "SELECT nonce, ciphertext FROM datasource_connections WHERE is_active = 1 LIMIT 1"
            ).fetchone()
        if not row:
            return None
        return self._decrypt(row[0], row[1])

    def save(
        self,
        spec: ConnectionSpec,
        *,
        is_readonly: bool,
        status: str = "saved",
        activate: bool = False,
        connection_id: str | None = None,
    ) -> dict[str, Any]:
        now = _now()
        nonce, ciphertext = self._encrypt(spec.to_dsn())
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
                    WHERE host = ? AND port = ? AND database = ? AND username = ?
                    """,
                    (spec.host, spec.port, spec.database, spec.username),
                ).fetchone()
            conn_id = existing[0] if existing else (connection_id or uuid.uuid4().hex)
            if activate:
                self._con.execute("UPDATE datasource_connections SET is_active = 0")
            if existing:
                self._con.execute(
                    """
                    UPDATE datasource_connections
                    SET name = ?, host = ?, port = ?, database = ?, username = ?, sslmode = ?,
                        status = ?, is_readonly = ?, is_active = ?, nonce = ?, ciphertext = ?,
                        updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        spec.name or spec.database,
                        spec.host,
                        spec.port,
                        spec.database,
                        spec.username,
                        spec.sslmode,
                        "active" if activate else status,
                        1 if is_readonly else 0,
                        1 if activate else 0,
                        nonce,
                        ciphertext,
                        now,
                        conn_id,
                    ),
                )
            else:
                self._con.execute(
                    """
                    INSERT INTO datasource_connections(
                        id, name, host, port, database, username, sslmode, status,
                        is_readonly, is_active, nonce, ciphertext, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        conn_id,
                        spec.name or spec.database,
                        spec.host,
                        spec.port,
                        spec.database,
                        spec.username,
                        spec.sslmode,
                        "active" if activate else status,
                        1 if is_readonly else 0,
                        1 if activate else 0,
                        nonce,
                        ciphertext,
                        now,
                        now,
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
        row = self._fetch(connection_id)
        return self._decrypt(row[10], row[11])

    def spec_for(self, connection_id: str) -> ConnectionSpec:
        return parse_dsn(self.decrypt_dsn(connection_id))

    def _fetch(self, connection_id: str) -> tuple:
        with self._lock:
            row = self._con.execute(
                """
                SELECT id, name, host, port, database, username, sslmode, status,
                       is_readonly, is_active, nonce, ciphertext, created_at, updated_at
                FROM datasource_connections
                WHERE id = ?
                """,
                (connection_id,),
            ).fetchone()
        if not row:
            raise NotFoundError("Saved connection was not found.")
        return row

    def _encrypt(self, dsn: str) -> tuple[bytes, bytes]:
        payload = json.dumps({"dsn": dsn}, separators=(",", ":")).encode("utf-8")
        return encrypt_json(self._key, payload)

    def _decrypt(self, nonce: bytes, ciphertext: bytes) -> str:
        try:
            raw = decrypt_json(self._key, nonce, ciphertext)
            payload = json.loads(raw.decode("utf-8"))
            dsn = payload.get("dsn")
        except Exception as exc:
            raise GatewayError(
                "DATASOURCE_DECRYPT_FAILED",
                "Saved connection credentials could not be decrypted.",
                http_status=500,
            ) from exc
        if not dsn:
            raise GatewayError(
                "DATASOURCE_DECRYPT_FAILED",
                "Saved connection credentials could not be decrypted.",
                http_status=500,
            )
        return str(dsn)

    @staticmethod
    def _public_list_row(row: tuple) -> dict[str, Any]:
        return {
            "id": row[0],
            "name": row[1],
            "host": row[2],
            "port": row[3],
            "database": row[4],
            "username": row[5],
            "sslmode": row[6],
            "status": row[7],
            "is_readonly": bool(row[8]),
            "is_active": bool(row[9]),
            "created_at": row[10],
            "updated_at": row[11],
        }

    @staticmethod
    def _public_fetch_row(row: tuple) -> dict[str, Any]:
        return {
            "id": row[0],
            "name": row[1],
            "host": row[2],
            "port": row[3],
            "database": row[4],
            "username": row[5],
            "sslmode": row[6],
            "status": row[7],
            "is_readonly": bool(row[8]),
            "is_active": bool(row[9]),
            "created_at": row[12],
            "updated_at": row[13],
        }
