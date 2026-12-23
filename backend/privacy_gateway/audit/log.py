"""Immutable append-only audit log with a SHA-256 hash chain. No raw PHI."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any

from privacy_gateway.settings import Settings

_LITERAL = re.compile(r"('([^']|'')*'|\b\d+(\.\d+)?\b)")


def redact_sql(sql: str) -> str:
    return _LITERAL.sub("?", sql)


def _canonical(event: dict[str, Any]) -> str:
    return json.dumps(event, sort_keys=True, separators=(",", ":"), default=str)


class AuditLog:
    def __init__(self, settings: Settings) -> None:
        path = settings.resolve_path(settings.audit_sqlite_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self._con = sqlite3.connect(str(path), check_same_thread=False)
        self._lock = threading.Lock()
        self._con.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                event_type TEXT NOT NULL,
                actor TEXT,
                session_id TEXT,
                dialect TEXT,
                mode TEXT,
                decision TEXT,
                reason TEXT,
                sql_redacted TEXT,
                sql_sha256 TEXT,
                prev_hash TEXT NOT NULL,
                event_hash TEXT NOT NULL
            )
            """
        )
        self._con.commit()

    def append(
        self,
        *,
        event_type: str,
        actor: str | None = None,
        session_id: str | None = None,
        dialect: str | None = None,
        mode: str | None = None,
        decision: str | None = None,
        reason: str | None = None,
        sql: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = datetime.now(timezone.utc).isoformat()
        sql_redacted = redact_sql(sql) if sql else None
        sql_sha256 = hashlib.sha256(sql.encode("utf-8")).hexdigest() if sql else None
        with self._lock:
            prev = self._last_hash()
            body = {
                "ts": ts,
                "event_type": event_type,
                "actor": actor,
                "session_id": session_id,
                "dialect": dialect,
                "mode": mode,
                "decision": decision,
                "reason": reason,
                "sql_redacted": sql_redacted,
                "sql_sha256": sql_sha256,
                "prev_hash": prev,
            }
            event_hash = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            self._con.execute(
                """
                INSERT INTO audit_events(
                    ts, event_type, actor, session_id, dialect, mode, decision, reason,
                    sql_redacted, sql_sha256, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    event_type,
                    actor,
                    session_id,
                    dialect,
                    mode,
                    decision,
                    reason,
                    sql_redacted,
                    sql_sha256,
                    prev,
                    event_hash,
                ),
            )
            self._con.commit()
        body["event_hash"] = event_hash
        return body

    def list_events(self, limit: int = 200) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._con.execute(
                """
                SELECT id, ts, event_type, actor, session_id, dialect, mode, decision, reason,
                       sql_redacted, sql_sha256, prev_hash, event_hash
                FROM audit_events
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        keys = [
            "id",
            "ts",
            "event_type",
            "actor",
            "session_id",
            "dialect",
            "mode",
            "decision",
            "reason",
            "sql_redacted",
            "sql_sha256",
            "prev_hash",
            "event_hash",
        ]
        return [dict(zip(keys, row, strict=False)) for row in rows]

    def verify_chain(self) -> bool:
        with self._lock:
            rows = self._con.execute(
                """
                SELECT ts, event_type, actor, session_id, dialect, mode, decision, reason,
                       sql_redacted, sql_sha256, prev_hash, event_hash
                FROM audit_events
                ORDER BY id ASC
                """
            ).fetchall()
        prev = "genesis"
        for row in rows:
            body = {
                "ts": row[0],
                "event_type": row[1],
                "actor": row[2],
                "session_id": row[3],
                "dialect": row[4],
                "mode": row[5],
                "decision": row[6],
                "reason": row[7],
                "sql_redacted": row[8],
                "sql_sha256": row[9],
                "prev_hash": row[10],
            }
            expected = hashlib.sha256(_canonical(body).encode("utf-8")).hexdigest()
            if row[10] != prev or row[11] != expected:
                return False
            prev = row[11]
        return True

    def _last_hash(self) -> str:
        row = self._con.execute(
            "SELECT event_hash FROM audit_events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        return row[0] if row else "genesis"
