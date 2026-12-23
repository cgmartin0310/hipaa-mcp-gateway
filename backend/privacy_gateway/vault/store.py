"""Ephemeral encrypted token vault with TTL purge. SQLite, Postgres, or Redis."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from privacy_gateway.errors import NotFoundError
from privacy_gateway.settings import Settings
from privacy_gateway.vault.crypto import (
    decode_master_key,
    decrypt_json,
    derive_session_key,
    encrypt_json,
)


class TokenVault:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.master_key = decode_master_key(settings.vault_master_key)
        self.ttl = timedelta(hours=settings.vault_ttl_hours)
        self.backend = settings.vault_backend.lower()
        self._lock = threading.Lock()
        if self.backend == "sqlite":
            path = settings.resolve_path(settings.vault_sqlite_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            self._sqlite = sqlite3.connect(str(path), check_same_thread=False)
            self._sqlite.execute(
                """
                CREATE TABLE IF NOT EXISTS vault_sessions (
                    session_id TEXT PRIMARY KEY,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL
                )
                """
            )
            self._sqlite.commit()
        elif self.backend == "postgres":
            import psycopg

            self._pg_dsn = settings.vault_postgres_dsn
            with psycopg.connect(self._pg_dsn, autocommit=True) as conn:
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS vault_sessions (
                        session_id TEXT PRIMARY KEY,
                        nonce BYTEA NOT NULL,
                        ciphertext BYTEA NOT NULL,
                        created_at TIMESTAMPTZ NOT NULL,
                        expires_at TIMESTAMPTZ NOT NULL
                    )
                    """
                )
        elif self.backend == "redis":
            import redis

            self._redis = redis.Redis.from_url(settings.vault_redis_url)
        else:
            raise ValueError(f"Unknown VAULT_BACKEND '{settings.vault_backend}'")

    def purge_expired(self) -> int:
        now = datetime.now(timezone.utc)
        if self.backend == "sqlite":
            with self._lock:
                cur = self._sqlite.execute(
                    "DELETE FROM vault_sessions WHERE expires_at < ?", (now.isoformat(),)
                )
                self._sqlite.commit()
                return cur.rowcount
        if self.backend == "postgres":
            import psycopg

            with psycopg.connect(self._pg_dsn, autocommit=True) as conn:
                cur = conn.execute("DELETE FROM vault_sessions WHERE expires_at < NOW()")
                return cur.rowcount or 0
        # Redis keys expire automatically.
        return 0

    def put(self, session_id: str, payload: dict[str, Any]) -> None:
        self.purge_expired()
        key = derive_session_key(self.master_key, session_id)
        nonce, ciphertext = encrypt_json(key, json.dumps(payload, default=str).encode("utf-8"))
        now = datetime.now(timezone.utc)
        expires = now + self.ttl
        if self.backend == "sqlite":
            with self._lock:
                self._sqlite.execute(
                    """
                    INSERT INTO vault_sessions(session_id, nonce, ciphertext, created_at, expires_at)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(session_id) DO UPDATE SET
                        nonce=excluded.nonce,
                        ciphertext=excluded.ciphertext,
                        expires_at=excluded.expires_at
                    """,
                    (session_id, nonce, ciphertext, now.isoformat(), expires.isoformat()),
                )
                self._sqlite.commit()
            return
        if self.backend == "postgres":
            import psycopg

            with psycopg.connect(self._pg_dsn, autocommit=True) as conn:
                conn.execute(
                    """
                    INSERT INTO vault_sessions(session_id, nonce, ciphertext, created_at, expires_at)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (session_id) DO UPDATE SET
                        nonce = EXCLUDED.nonce,
                        ciphertext = EXCLUDED.ciphertext,
                        expires_at = EXCLUDED.expires_at
                    """,
                    (session_id, nonce, ciphertext, now, expires),
                )
            return
        ttl_seconds = int(self.ttl.total_seconds())
        blob = json.dumps(
            {
                "nonce": nonce.hex(),
                "ciphertext": ciphertext.hex(),
                "created_at": now.isoformat(),
                "expires_at": expires.isoformat(),
            }
        )
        self._redis.setex(f"vault:{session_id}", ttl_seconds, blob)
        self._redis.sadd("vault:sessions", session_id)

    def get(self, session_id: str) -> dict[str, Any]:
        self.purge_expired()
        record = self._load(session_id)
        if record is None:
            raise NotFoundError(f"Session '{session_id}' was not found or has expired.")
        nonce, ciphertext, expires_at = record
        if expires_at < datetime.now(timezone.utc):
            raise NotFoundError(f"Session '{session_id}' was not found or has expired.")
        key = derive_session_key(self.master_key, session_id)
        payload = json.loads(decrypt_json(key, nonce, ciphertext).decode("utf-8"))
        return payload

    def list_sessions(self) -> list[dict[str, Any]]:
        self.purge_expired()
        items: list[dict[str, Any]] = []
        if self.backend == "sqlite":
            with self._lock:
                rows = self._sqlite.execute(
                    "SELECT session_id, created_at, expires_at FROM vault_sessions ORDER BY created_at DESC"
                ).fetchall()
            for session_id, created_at, expires_at in rows:
                items.append(self._session_summary(session_id, created_at, expires_at))
            return items
        if self.backend == "postgres":
            import psycopg

            with psycopg.connect(self._pg_dsn) as conn:
                rows = conn.execute(
                    "SELECT session_id, created_at, expires_at FROM vault_sessions ORDER BY created_at DESC"
                ).fetchall()
            for session_id, created_at, expires_at in rows:
                items.append(
                    self._session_summary(
                        session_id,
                        created_at.isoformat() if hasattr(created_at, "isoformat") else str(created_at),
                        expires_at.isoformat() if hasattr(expires_at, "isoformat") else str(expires_at),
                    )
                )
            return items
        for raw in self._redis.smembers("vault:sessions"):
            session_id = raw.decode() if isinstance(raw, bytes) else str(raw)
            blob = self._redis.get(f"vault:{session_id}")
            if not blob:
                self._redis.srem("vault:sessions", session_id)
                continue
            meta = json.loads(blob)
            items.append(self._session_summary(session_id, meta["created_at"], meta["expires_at"]))
        return items

    def _session_summary(self, session_id: str, created_at: str, expires_at: str) -> dict[str, Any]:
        try:
            payload = self.get(session_id)
            token_count = len(payload.get("tokens", {}))
            patient_count = len(payload.get("offsets", {}))
        except Exception:
            token_count = 0
            patient_count = 0
        return {
            "session_id": session_id,
            "created_at": created_at,
            "expires_at": expires_at,
            "token_count": token_count,
            "patient_count": patient_count,
        }

    def _load(self, session_id: str) -> tuple[bytes, bytes, datetime] | None:
        if self.backend == "sqlite":
            with self._lock:
                row = self._sqlite.execute(
                    "SELECT nonce, ciphertext, expires_at FROM vault_sessions WHERE session_id = ?",
                    (session_id,),
                ).fetchone()
            if not row:
                return None
            expires = datetime.fromisoformat(row[2])
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            return row[0], row[1], expires
        if self.backend == "postgres":
            import psycopg

            with psycopg.connect(self._pg_dsn) as conn:
                row = conn.execute(
                    "SELECT nonce, ciphertext, expires_at FROM vault_sessions WHERE session_id = %s",
                    (session_id,),
                ).fetchone()
            if not row:
                return None
            expires = row[2]
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            return bytes(row[0]), bytes(row[1]), expires
        blob = self._redis.get(f"vault:{session_id}")
        if not blob:
            return None
        meta = json.loads(blob)
        expires = datetime.fromisoformat(meta["expires_at"])
        return bytes.fromhex(meta["nonce"]), bytes.fromhex(meta["ciphertext"]), expires
