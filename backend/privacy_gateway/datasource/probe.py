"""Live PostgreSQL connection diagnostics with secret scrubbing."""

from __future__ import annotations

from typing import Any

import psycopg
from psycopg.rows import dict_row

from privacy_gateway.datasource.dsn import ConnectionSpec, scrub_secrets
from privacy_gateway.errors import GatewayError

_SYSTEM_SCHEMAS = {"pg_catalog", "information_schema", "pg_toast"}


def test_connection(
    spec: ConnectionSpec,
    *,
    statement_timeout_ms: int = 15000,
    connect_timeout: int = 5,
) -> dict[str, Any]:
    secrets = [spec.password, spec.to_dsn()]
    try:
        conn = psycopg.connect(
            spec.to_dsn(),
            row_factory=dict_row,
            autocommit=True,
            connect_timeout=connect_timeout,
        )
    except Exception as exc:
        raise _friendly_error(exc, secrets) from None

    try:
        with conn.cursor() as cur:
            timeout_ms = int(statement_timeout_ms)
            cur.execute("SET default_transaction_read_only = on")
            cur.execute("SET SESSION CHARACTERISTICS AS TRANSACTION READ ONLY")
            cur.execute(f"SET statement_timeout = {timeout_ms}")
            cur.execute(f"SET idle_in_transaction_session_timeout = {timeout_ms}")
            cur.execute("SELECT version() AS version, current_user AS username, current_database() AS database")
            ident = cur.fetchone() or {}
            privileges = _privilege_report(cur)
            schemas = _schema_report(cur)
            cur.execute("SHOW default_transaction_read_only")
            read_only_row = cur.fetchone() or {}
            session_read_only = str(next(iter(read_only_row.values()), "")).lower() in {"on", "true", "1"}
    except GatewayError:
        raise
    except Exception as exc:
        raise _friendly_error(exc, secrets) from None
    finally:
        conn.close()

    warning = None
    if not privileges["is_readonly"]:
        warning = (
            "This role can write or change schema objects. Create a dedicated read-only "
            "role and reconnect with that account before querying PHI."
        )
    return {
        "ok": True,
        "postgres_version": ident.get("version"),
        "database": ident.get("database") or spec.database,
        "username": ident.get("username") or spec.username,
        "session_read_only": session_read_only,
        "is_readonly": privileges["is_readonly"],
        "privilege_warning": warning,
        "privileges": privileges,
        "schemas": schemas,
        "connection": spec.masked(),
    }


def _privilege_report(cur) -> dict[str, Any]:
    cur.execute(
        """
        SELECT rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls
        FROM pg_roles
        WHERE rolname = current_user
        """
    )
    role = cur.fetchone() or {}
    cur.execute("SELECT has_database_privilege(current_user, current_database(), 'CREATE') AS can_create")
    can_create = bool((cur.fetchone() or {}).get("can_create"))
    cur.execute(
        """
        SELECT EXISTS (
            SELECT 1
            FROM information_schema.role_table_grants
            WHERE grantee = current_user
              AND privilege_type IN ('INSERT', 'UPDATE', 'DELETE', 'TRUNCATE', 'REFERENCES', 'TRIGGER')
        ) AS has_write
        """
    )
    has_write = bool((cur.fetchone() or {}).get("has_write"))
    cur.execute(
        """
        SELECT EXISTS (
            SELECT 1
            FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE c.relowner = (SELECT oid FROM pg_roles WHERE rolname = current_user)
              AND n.nspname NOT IN ('pg_catalog', 'information_schema')
              AND c.relkind IN ('r', 'p', 'v', 'm')
        ) AS owns_relations
        """
    )
    owns_relations = bool((cur.fetchone() or {}).get("owns_relations"))
    flags = {
        "superuser": bool(role.get("rolsuper")),
        "createdb": bool(role.get("rolcreatedb")),
        "createrole": bool(role.get("rolcreaterole")),
        "replication": bool(role.get("rolreplication")),
        "bypassrls": bool(role.get("rolbypassrls")),
        "database_create": can_create,
        "table_write": has_write,
        "owns_relations": owns_relations,
    }
    is_readonly = not any(flags.values())
    return {"is_readonly": is_readonly, **flags}


def _schema_report(cur) -> list[dict[str, Any]]:
    cur.execute(
        """
        SELECT n.nspname AS schema,
               COUNT(c.oid) FILTER (WHERE c.relkind IN ('r', 'p', 'v', 'm')) AS table_count
        FROM pg_namespace n
        LEFT JOIN pg_class c ON c.relnamespace = n.oid
        WHERE n.nspname <> ALL(%s)
          AND n.nspname NOT LIKE 'pg_temp%%'
          AND n.nspname NOT LIKE 'pg_toast%%'
        GROUP BY n.nspname
        ORDER BY n.nspname
        """,
        (list(_SYSTEM_SCHEMAS),),
    )
    rows = []
    for row in cur.fetchall():
        rows.append({"schema": row["schema"], "table_count": int(row["table_count"] or 0)})
    return rows


def _friendly_error(exc: Exception, secrets: list[str]) -> GatewayError:
    raw = scrub_secrets(str(exc), secrets)
    lowered = raw.lower()
    if "password authentication failed" in lowered or "authentication failed" in lowered:
        message = "Authentication failed. Check the username and password, then try again."
        code = "AUTH_FAILED"
    elif "does not exist" in lowered and "database" in lowered:
        message = "That database name was not found on the server. Check the database field."
        code = "DATABASE_NOT_FOUND"
    elif "timeout" in lowered or "timed out" in lowered:
        message = "The connection timed out. Check the host, port, firewall, and SSL settings."
        code = "CONNECTION_TIMEOUT"
    elif "ssl" in lowered or "certificate" in lowered:
        message = "SSL negotiation failed. Try sslmode=require, or verify the server certificate settings."
        code = "SSL_ERROR"
    elif any(
        token in lowered
        for token in (
            "could not translate host",
            "name or service not known",
            "nodename nor servname",
            "temporary failure in name resolution",
            "connection refused",
            "network is unreachable",
            "no route to host",
        )
    ):
        message = "Could not reach that host. Check the hostname, port, and network path from the gateway."
        code = "HOST_UNREACHABLE"
    else:
        message = "Could not connect to PostgreSQL. Check the host, port, database, SSL mode, and credentials."
        code = "CONNECTION_FAILED"
    return GatewayError(
        code,
        message,
        http_status=400,
        details={"hint": raw[:240]},
    )
