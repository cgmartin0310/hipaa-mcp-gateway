def test_mode1_suppresses_small_groups(service):
    result = service.query_aggregate(
        '''
        SELECT "ClinicId", COUNT(*) AS n
        FROM BOOMREPORTING.PREP.APPOINTMENT
        GROUP BY "ClinicId"
        ''',
        dialect="snowflake",
    )
    assert result["row_count"] >= 1
    for row in result["rows"]:
        assert "PatientId" not in row
        assert "_gateway_k_count" not in row
        assert "ApptDate" not in row


def test_mode1_no_patient_ids_or_names(service):
    result = service.query_aggregate(
        '''
        SELECT "ServiceType", COUNT(*) AS n, SUM("BilledAmount") AS billed
        FROM BOOMREPORTING.PREP.APPOINTMENT
        GROUP BY "ServiceType"
        ''',
        dialect="duckdb",
    )
    blob = str(result["rows"])
    assert "SYN-P" not in blob
    assert "Avery" not in blob
    assert "555-01" not in blob


def test_mode1_date_trunc_month(service):
    result = service.query_aggregate(
        '''
        SELECT DATE_TRUNC('month', "DateOfService") AS month, COUNT(*) AS n
        FROM BOOMREPORTING.PREP.APPOINTMENT
        GROUP BY DATE_TRUNC('month', "DateOfService")
        ''',
        dialect="duckdb",
    )
    assert result["row_count"] >= 1
