def test_mode2_tokenizes_and_strips_identifiers(service):
    result = service.query_tokenized(
        '''
        SELECT "AppointmentId", "PatientId", "PatientFirstName", "PatientLastName",
               "DateOfService", "Status", "PaidDate", "DenialReason"
        FROM CLINIC_DW.PREP.APPOINTMENT
        WHERE "Status" = 'Completed'
        ''',
        dialect="postgres",
    )
    assert result["session_id"]
    assert result["row_count"] > 0
    blob = str(result["rows"])
    assert "Avery" not in blob
    assert "SYN-P" not in blob
    assert "555-01" not in blob
    row = result["rows"][0]
    assert "PatientFirstName" not in row
    assert str(row["PatientId"]).startswith("PAT_")
    assert str(row["AppointmentId"]).startswith("APT_")
    assert "days_since_dos" in row


def test_mode2_consistent_tokens_within_session(service):
    sql = 'SELECT "PatientId", "DateOfService" FROM CLINIC_DW.PREP.APPOINTMENT'
    first = service.query_tokenized(sql, dialect="postgres")
    second = service.query_tokenized(sql, dialect="postgres", session_id=first["session_id"])
    map1 = {(r["PatientId"], r["DateOfService"]) for r in first["rows"]}
    map2 = {(r["PatientId"], r["DateOfService"]) for r in second["rows"]}
    assert map1 == map2


def test_mode2_decode_restores_identity(service):
    result = service.query_tokenized(
        'SELECT "PatientId", "PatientFirstName", "CreatedDate" FROM CLINIC_DW.PREP.PATIENT',
        dialect="postgres",
    )
    token = result["rows"][0]["PatientId"]
    decoded = service.decode(result["session_id"], text=f"Follow up {token}", rows=result["rows"])
    assert "SYN-P" in decoded["decoded_text"]
    assert decoded["decoded_rows"][0]["PatientFirstName"]
    assert decoded["decoded_rows"][0]["PatientId"].startswith("SYN-P")
    session_only = service.decode(result["session_id"])
    assert session_only["decoded_rows"]
    assert session_only["decoded_rows"][0]["PatientFirstName"]
    original = service.adapter.execute(
        'SELECT "PatientId", "CreatedDate" FROM CLINIC_DW.PREP.PATIENT'
    )[1]
    decoded_dates = {row["PatientId"]: str(row["CreatedDate"])[:10] for row in session_only["decoded_rows"]}
    original_dates = {
        (row.get("PatientId") or row.get("patientid")): str(row.get("CreatedDate") or row.get("createddate"))[:10]
        for row in original
    }
    matched = 0
    for pid, created in decoded_dates.items():
        if pid in original_dates:
            assert created == original_dates[pid]
            matched += 1
    assert matched >= 1


def test_mode2_decode_keeps_distinct_rows_for_same_patient(service):
    result = service.query_tokenized(
        'SELECT "AppointmentId", "PatientId", "DateOfService" FROM CLINIC_DW.PREP.APPOINTMENT',
        dialect="postgres",
    )
    decoded = service.decode(result["session_id"], rows=result["rows"])
    appointment_ids = [row["AppointmentId"] for row in decoded["decoded_rows"]]
    assert len(appointment_ids) == len(set(appointment_ids))
    by_patient = {}
    for row in decoded["decoded_rows"]:
        by_patient.setdefault(row["PatientId"], set()).add(row["AppointmentId"])
    assert any(len(ids) > 1 for ids in by_patient.values())


def test_mode2_blocks_employees(service):
    from privacy_gateway.errors import PolicyViolation
    import pytest

    with pytest.raises(PolicyViolation):
        service.query_tokenized('SELECT * FROM CLINIC_DW.HR.EMPLOYEES', dialect="postgres")
