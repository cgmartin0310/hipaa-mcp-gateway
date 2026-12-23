from privacy_gateway.errors import PolicyViolation
import pytest


ALLOWED = '''
SELECT "Status", COUNT(*) AS n
FROM CLINIC_DW.PREP.APPOINTMENT
GROUP BY "Status"
'''


def test_mode1_allows_grouped_aggregate(guard):
    result = guard.analyze(ALLOWED, mode="mode1", dialect="snowflake")
    assert result.decision == "rewritten"
    assert result.injected_k
    assert "COUNT(DISTINCT" in result.rewritten_sql.upper() or "COUNT(DISTINCT" in result.rewritten_sql
    assert result.k == 5


def test_mode1_passthrough_utilization(guard):
    result = guard.analyze(
        'SELECT "ClinicId", "UtilizationRate" FROM CLINIC_DW.PREP.UTILIZATION',
        mode="mode1",
        dialect="snowflake",
    )
    assert result.passthrough
    assert result.decision == "allowed"


@pytest.mark.parametrize(
    "sql,fragment",
    [
        ('SELECT * FROM CLINIC_DW.PREP.PATIENT', "SELECT *"),
        ('SELECT "PatientId" FROM CLINIC_DW.PREP.APPOINTMENT', "row-level"),
        ('SELECT "PatientId" FROM CLINIC_DW.PREP.APPOINTMENT LIMIT 1', "row-level"),
        (
            'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT WHERE "PatientId" = \'SYN-P0001\' GROUP BY "Status"',
            "entity key",
        ),
        (
            'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.PATIENT WHERE "PatientFirstName" = \'Avery\' GROUP BY "Status"',
            "identifier",
        ),
        ("DELETE FROM CLINIC_DW.PREP.APPOINTMENT", "DDL/DML"),
        ("DROP TABLE CLINIC_DW.PREP.PATIENT", "DDL/DML"),
        ('SELECT "SSN" FROM CLINIC_DW.HR.EMPLOYEES', "SSN"),
        ('SELECT * FROM EXTERNAL_RECORDS.PREP.EVENTS', "EXTERNAL_RECORDS"),
        ('SELECT * FROM CLINIC_DW.PREP.LEGACY_APPOINTMENTS', "Legacy"),
        ('SELECT * FROM CLINIC_DW.PREP.SECRET_TABLE', "allowlist"),
        (
            'WITH x AS (SELECT "PatientId" FROM CLINIC_DW.PREP.PATIENT) SELECT COUNT(*) FROM x',
            "CTE",
        ),
        (
            'SELECT COUNT(*) FROM (SELECT "PatientId" FROM CLINIC_DW.PREP.PATIENT) s',
            "Subquer",
        ),
        (
            'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status" UNION SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
            "UNION",
        ),
        (
            'SELECT "Status", COUNT(*) OVER (PARTITION BY "PatientId") FROM CLINIC_DW.PREP.APPOINTMENT',
            "Window",
        ),
        (
            'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "PatientId"',
            "identifier",
        ),
        (
            'SELECT "ApptDate", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "ApptDate"',
            "date",
        ),
        (
            'SELECT MIN("DateOfService") FROM CLINIC_DW.PREP.APPOINTMENT',
            "individual date",
        ),
    ],
)
def test_mode1_rejects(guard, sql, fragment):
    with pytest.raises(PolicyViolation) as exc:
        guard.analyze(sql, mode="mode1", dialect="snowflake")
    assert exc.value.http_status == 403
    assert exc.value.code == "POLICY_VIOLATION"


def test_comment_obfuscation_still_parsed(guard):
    sql = 'SELECT/*hide*/ "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"'
    result = guard.analyze(sql, mode="mode1", dialect="snowflake")
    assert result.allowed


def test_postgres_and_tsql_dialects(guard):
    pg = guard.analyze(
        'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
        mode="mode1",
        dialect="postgres",
    )
    tsql = guard.analyze(
        'SELECT [Status], COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY [Status]',
        mode="mode1",
        dialect="tsql",
    )
    assert pg.allowed and tsql.allowed
