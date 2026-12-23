from datetime import date, timedelta

import psycopg

from privacy_gateway.adapters.postgres import PostgresAdapter
from privacy_gateway.audit.log import AuditLog
from privacy_gateway.policy.ast_guard import SqlGuard
from privacy_gateway.policy.loader import load_policy
from privacy_gateway.service import GatewayService
from privacy_gateway.settings import Settings
from privacy_gateway.vault.store import TokenVault
from tests.pg_fixture import APP_DSN, VAULT_DSN

ROOT_POLICY = __file__.replace("test_custom_policy.py", "fixtures/custom_policy.yaml")


def _seed_custom_schema() -> None:
    with psycopg.connect(
        "postgresql://postgres:postgres@127.0.0.1:5432/clinic_dw",
        autocommit=True,
    ) as conn:
        conn.execute('CREATE SCHEMA IF NOT EXISTS "CareOps"')
        conn.execute('DROP TABLE IF EXISTS "CareOps"."VisitLedger"')
        conn.execute('DROP TABLE IF EXISTS "CareOps"."SecretLedger"')
        conn.execute(
            '''
            CREATE TABLE "CareOps"."VisitLedger" (
                "VisitKey" TEXT,
                "MemberKey" TEXT,
                "MemberName" TEXT,
                "ServiceDay" DATE,
                "VisitStatus" TEXT,
                "Units" INTEGER
            )
            '''
        )
        conn.execute(
            'CREATE TABLE "CareOps"."SecretLedger" ("MemberKey" TEXT, "Secret" TEXT)'
        )
        start = date(2026, 10, 1)
        rows = []
        for i in range(1, 13):
            for v in range(2):
                rows.append(
                    (
                        f"VIS-{i:03d}-{v}",
                        f"MEM-{i:03d}",
                        f"Member {i}",
                        start + timedelta(days=i + v),
                        "Complete" if v == 0 else "Open",
                        2,
                    )
                )
        with conn.cursor() as cur:
            cur.executemany(
                '''
                INSERT INTO "CareOps"."VisitLedger"
                ("VisitKey", "MemberKey", "MemberName", "ServiceDay", "VisitStatus", "Units")
                VALUES (%s, %s, %s, %s, %s, %s)
                ''',
                rows,
            )
        conn.execute('GRANT USAGE ON SCHEMA "CareOps" TO gateway')
        conn.execute('GRANT SELECT ON ALL TABLES IN SCHEMA "CareOps" TO gateway')


def test_custom_policy_mode1_and_mode2(tmp_path):
    _seed_custom_schema()
    policy = load_policy(ROOT_POLICY)
    guard = SqlGuard(policy)
    allowed = guard.analyze(
        'SELECT "VisitStatus", COUNT(*) AS n FROM clinic_dw."CareOps"."VisitLedger" GROUP BY "VisitStatus"',
        mode="mode1",
        dialect="postgres",
    )
    assert allowed.k == 3
    assert "MemberKey" in allowed.rewritten_sql

    settings = Settings(
        policy_path=ROOT_POLICY,
        database_adapter="postgres",
        postgres_dsn=APP_DSN,
        vault_backend="postgres",
        vault_postgres_dsn=VAULT_DSN,
        audit_sqlite_path=str(tmp_path / "audit.sqlite"),
        vault_master_key="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        data_dir=str(tmp_path),
    )
    adapter = PostgresAdapter(
        APP_DSN,
        catalog_database=policy.document.catalog.database,
        quoted_relations=[
            (table.schema_name, table.table) for table in policy.document.allowed_tables.values()
        ],
    )
    service = GatewayService(settings, policy, adapter, TokenVault(settings), AuditLog(settings))

    mode1 = service.query_aggregate(
        'SELECT "VisitStatus", COUNT(*) AS n FROM clinic_dw."CareOps"."VisitLedger" GROUP BY "VisitStatus"',
        dialect="postgres",
    )
    assert mode1["row_count"] >= 1
    assert all("MemberKey" not in row and "MemberName" not in row for row in mode1["rows"])

    mode2 = service.query_tokenized(
        'SELECT "VisitKey", "MemberKey", "MemberName", "ServiceDay", "VisitStatus" FROM clinic_dw."CareOps"."VisitLedger"',
        dialect="postgres",
    )
    assert mode2["session_id"]
    row = mode2["rows"][0]
    assert "MemberName" not in row
    assert str(row["MemberKey"]).startswith("MEM_")
    assert str(row["VisitKey"]).startswith("VIS_")
    assert "days_since_service" in row

    decoded = service.decode(mode2["session_id"], rows=mode2["rows"])
    assert decoded["decoded_rows"][0]["MemberName"].startswith("Member ")
    assert decoded["decoded_rows"][0]["MemberKey"].startswith("MEM-")
