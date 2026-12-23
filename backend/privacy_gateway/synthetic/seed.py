"""Synthetic pediatric therapy fixture. No real PHI."""

from __future__ import annotations

from datetime import date, timedelta
from pathlib import Path
from typing import Any

# Clearly fictional names, 555 phones, example.test emails, invented IDs.
FIRST_NAMES = [
    "Avery", "Jordan", "Riley", "Quinn", "Sage", "Harper", "Rowan", "Emerson",
    "Finley", "Parker", "Reese", "Skyler", "Cameron", "Drew", "Hayden", "Jamie",
    "Kendall", "Logan", "Marley", "Nico", "Oakley", "Peyton", "Remy", "Shawn",
    "Tatum", "Val", "Wren", "Alex", "Blake", "Casey", "Dallas", "Eden",
    "Frankie", "Gray", "Haven", "Indigo", "Jules", "Kai", "Lane", "Morgan",
]
LAST_NAMES = [
    "Quill", "Hale", "Pines", "North", "Ellis", "Brook", "Vale", "Hart",
    "Cole", "West", "Lane", "Frost", "Reed", "Shaw", "Hollis", "Keene",
]

CLINICS = ["Clinic North", "Clinic South", "Riverview"]
SERVICES = ["SLP", "OT", "PT", "FEEDING"]
STATUSES = ["Completed", "Cancelled", "NoShow", "Scheduled"]
PAYERS = ["Northwind Health", "HarborCare Plan", "Summit Medicaid"]
DENIALS = [None, None, None, "AuthMissing", "Coding", "Eligibility"]


def _patient_id(i: int) -> str:
    return f"SYN-P{i:04d}"


def generate_rows(as_of: date | None = None) -> dict[str, list[dict[str, Any]]]:
    today = as_of or date(2026, 12, 1)
    patients: list[dict[str, Any]] = []
    appointments: list[dict[str, Any]] = []
    referrals: list[dict[str, Any]] = []
    waitlist: list[dict[str, Any]] = []

    for i in range(1, 41):
        first = FIRST_NAMES[i - 1]
        last = LAST_NAMES[(i - 1) % len(LAST_NAMES)]
        clinic = CLINICS[i % len(CLINICS)]
        dob = date(2016 + (i % 8), (i % 12) + 1, (i % 27) + 1)
        created = today - timedelta(days=40 + i * 3)
        patients.append(
            {
                "PatientId": _patient_id(i),
                "PatientFirstName": first,
                "PatientLastName": last,
                "DateOfBirth": dob.isoformat(),
                "Phone": f"555-01{i:02d}",
                "Email": f"{first.lower()}.{last.lower()}{i}@example.test",
                "Address": f"{100 + i} Synthetic Oak Ave",
                "City": "Exampleville",
                "State": "EX",
                "Zip": f"000{i:02d}",
                "Gender": "F" if i % 2 == 0 else "M",
                "ClinicId": clinic,
                "InsuranceType": PAYERS[i % len(PAYERS)],
                "CreatedDate": created.isoformat(),
            }
        )

        # Most patients have several visits so k=5 groups exist.
        visit_count = 1 if i > 36 else 4  # last 4 patients form a small cohort
        for v in range(visit_count):
            dos = today - timedelta(days=7 + i + v * 9)
            status = STATUSES[(i + v) % len(STATUSES)]
            denial = DENIALS[(i + v) % len(DENIALS)] if status == "Completed" else None
            paid = None if (denial or status != "Completed" or i % 5 == 0) else dos + timedelta(days=18 + (i % 10))
            billed = 145.0 + (i % 7) * 10
            appointments.append(
                {
                    "AppointmentId": f"SYN-A{i:04d}{v}",
                    "PatientId": _patient_id(i),
                    "PatientFirstName": first,
                    "PatientLastName": last,
                    "DateOfBirth": dob.isoformat(),
                    "ApptDate": dos.isoformat(),
                    "DateOfService": dos.isoformat(),
                    "ApptTime": f"{8 + (v % 8):02d}:00",
                    "Status": status,
                    "TherapistId": f"TH-{(i % 6) + 1:02d}",
                    "ClinicId": clinic,
                    "ServiceType": SERVICES[i % len(SERVICES)],
                    "DurationMinutes": 45 if v % 2 == 0 else 60,
                    "DenialReason": denial,
                    "DenialDate": (dos + timedelta(days=12)).isoformat() if denial else None,
                    "BilledAmount": billed,
                    "PaidAmount": 0.0 if paid is None else billed,
                    "PaidDate": paid.isoformat() if paid else None,
                    "PayerType": PAYERS[i % len(PAYERS)],
                }
            )

        if i % 3 == 0:
            referrals.append(
                {
                    "ReferralId": f"SYN-R{i:04d}",
                    "PatientId": _patient_id(i),
                    "PatientFirstName": first,
                    "PatientLastName": last,
                    "DateOfBirth": dob.isoformat(),
                    "Phone": f"555-01{i:02d}",
                    "ReferralDate": (today - timedelta(days=10 + i)).isoformat(),
                    "ReferringProvider": f"Dr. Synthetic {last}",
                    "Status": "Open" if i % 2 == 0 else "Scheduled",
                    "Specialty": SERVICES[i % len(SERVICES)],
                    "ClinicId": clinic,
                    "DaysWaiting": 10 + i,
                }
            )
        if i % 4 == 0:
            waitlist.append(
                {
                    "WaitlistId": f"SYN-W{i:04d}",
                    "PatientId": _patient_id(i),
                    "PatientFirstName": first,
                    "PatientLastName": last,
                    "DateOfBirth": dob.isoformat(),
                    "Phone": f"555-01{i:02d}",
                    "AddedDate": (today - timedelta(days=5 + i)).isoformat(),
                    "Priority": "High" if i % 8 == 0 else "Routine",
                    "ClinicId": clinic,
                    "ServiceType": SERVICES[i % len(SERVICES)],
                    "Status": "Waiting",
                }
            )

    utilization = []
    for w in range(8):
        week = today - timedelta(days=today.weekday() + 7 * w)
        for clinic in CLINICS:
            utilization.append(
                {
                    "ClinicId": clinic,
                    "WeekStart": week.isoformat(),
                    "ScheduledHours": 120 + w * 3,
                    "AvailableHours": 160,
                    "UtilizationRate": round((120 + w * 3) / 160, 3),
                    "TherapistCount": 6,
                    "ServiceType": "ALL",
                }
            )

    openslots = []
    for s in range(1, 25):
        openslots.append(
            {
                "SlotId": f"SLOT-{s:03d}",
                "ClinicId": CLINICS[s % len(CLINICS)],
                "SlotDate": (today + timedelta(days=s)).isoformat(),
                "StartTime": f"{9 + (s % 6):02d}:00",
                "DurationMinutes": 45,
                "TherapistId": f"TH-{(s % 6) + 1:02d}",
                "ServiceType": SERVICES[s % len(SERVICES)],
            }
        )

    rates = []
    rid = 1
    for service in SERVICES:
        for payer in PAYERS:
            for clinic in CLINICS:
                rates.append(
                    {
                        "RateId": f"RATE-{rid:03d}",
                        "ServiceType": service,
                        "PayerType": payer,
                        "UnitRate": 130.0 + rid,
                        "EffectiveDate": "2026-01-01",
                        "ClinicId": clinic,
                    }
                )
                rid += 1

    # Present so fail-closed tests can prove the object is unreachable even if it exists.
    employees = [
        {
            "EmployeeId": "SYN-E001",
            "EmployeeName": "Synthetic Staff",
            "SSN": "000-00-0000",
        }
    ]
    legacy = [
        {
            "AppointmentId": "LEGACY-1",
            "PatientId": "SYN-P0001",
            "ApptDate": "2024-01-01",
        }
    ]

    return {
        "PATIENT": patients,
        "APPOINTMENT": appointments,
        "REFERRAL": referrals,
        "WAITLIST": waitlist,
        "UTILIZATION": utilization,
        "OPENSLOTS": openslots,
        "RATES": rates,
        "EMPLOYEES": employees,
        "LEGACY_APPOINTMENTS": legacy,
    }


TABLE_DDL = {
    "PATIENT": '''
        CREATE TABLE {fq} (
            "PatientId" VARCHAR,
            "PatientFirstName" VARCHAR,
            "PatientLastName" VARCHAR,
            "DateOfBirth" DATE,
            "Phone" VARCHAR,
            "Email" VARCHAR,
            "Address" VARCHAR,
            "City" VARCHAR,
            "State" VARCHAR,
            "Zip" VARCHAR,
            "Gender" VARCHAR,
            "ClinicId" VARCHAR,
            "InsuranceType" VARCHAR,
            "CreatedDate" DATE
        )
    ''',
    "APPOINTMENT": '''
        CREATE TABLE {fq} (
            "AppointmentId" VARCHAR,
            "PatientId" VARCHAR,
            "PatientFirstName" VARCHAR,
            "PatientLastName" VARCHAR,
            "DateOfBirth" DATE,
            "ApptDate" DATE,
            "DateOfService" DATE,
            "ApptTime" VARCHAR,
            "Status" VARCHAR,
            "TherapistId" VARCHAR,
            "ClinicId" VARCHAR,
            "ServiceType" VARCHAR,
            "DurationMinutes" INTEGER,
            "DenialReason" VARCHAR,
            "DenialDate" DATE,
            "BilledAmount" DOUBLE,
            "PaidAmount" DOUBLE,
            "PaidDate" DATE,
            "PayerType" VARCHAR
        )
    ''',
    "REFERRAL": '''
        CREATE TABLE {fq} (
            "ReferralId" VARCHAR,
            "PatientId" VARCHAR,
            "PatientFirstName" VARCHAR,
            "PatientLastName" VARCHAR,
            "DateOfBirth" DATE,
            "Phone" VARCHAR,
            "ReferralDate" DATE,
            "ReferringProvider" VARCHAR,
            "Status" VARCHAR,
            "Specialty" VARCHAR,
            "ClinicId" VARCHAR,
            "DaysWaiting" INTEGER
        )
    ''',
    "WAITLIST": '''
        CREATE TABLE {fq} (
            "WaitlistId" VARCHAR,
            "PatientId" VARCHAR,
            "PatientFirstName" VARCHAR,
            "PatientLastName" VARCHAR,
            "DateOfBirth" DATE,
            "Phone" VARCHAR,
            "AddedDate" DATE,
            "Priority" VARCHAR,
            "ClinicId" VARCHAR,
            "ServiceType" VARCHAR,
            "Status" VARCHAR
        )
    ''',
    "UTILIZATION": '''
        CREATE TABLE {fq} (
            "ClinicId" VARCHAR,
            "WeekStart" DATE,
            "ScheduledHours" DOUBLE,
            "AvailableHours" DOUBLE,
            "UtilizationRate" DOUBLE,
            "TherapistCount" INTEGER,
            "ServiceType" VARCHAR
        )
    ''',
    "OPENSLOTS": '''
        CREATE TABLE {fq} (
            "SlotId" VARCHAR,
            "ClinicId" VARCHAR,
            "SlotDate" DATE,
            "StartTime" VARCHAR,
            "DurationMinutes" INTEGER,
            "TherapistId" VARCHAR,
            "ServiceType" VARCHAR
        )
    ''',
    "RATES": '''
        CREATE TABLE {fq} (
            "RateId" VARCHAR,
            "ServiceType" VARCHAR,
            "PayerType" VARCHAR,
            "UnitRate" DOUBLE,
            "EffectiveDate" DATE,
            "ClinicId" VARCHAR
        )
    ''',
    "EMPLOYEES": '''
        CREATE TABLE {fq} (
            "EmployeeId" VARCHAR,
            "EmployeeName" VARCHAR,
            "SSN" VARCHAR
        )
    ''',
    "LEGACY_APPOINTMENTS": '''
        CREATE TABLE {fq} (
            "AppointmentId" VARCHAR,
            "PatientId" VARCHAR,
            "ApptDate" DATE
        )
    ''',
}


def _insert_sql(fq: str, rows: list[dict[str, Any]]) -> tuple[str, list[list[Any]]]:
    if not rows:
        return "", []
    cols = list(rows[0].keys())
    col_sql = ", ".join(f'"{c}"' for c in cols)
    placeholders = ", ".join(["?"] * len(cols))
    sql = f'INSERT INTO {fq} ({col_sql}) VALUES ({placeholders})'
    values = [[row[c] for c in cols] for row in rows]
    return sql, values


def seed_duckdb(path: str | Path, *, as_of: date | None = None) -> None:
    import duckdb

    db_path = Path(path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    catalog_path = db_path.with_suffix(".catalog.duckdb")
    if catalog_path.exists():
        catalog_path.unlink()
    con = duckdb.connect(str(db_path))
    try:
        con.execute(f"ATTACH '{catalog_path.as_posix()}' AS CLINIC_DW")
        con.execute("CREATE SCHEMA CLINIC_DW.PREP")
        con.execute("CREATE SCHEMA CLINIC_DW.HR")
        rows = generate_rows(as_of)
        for table, ddl in TABLE_DDL.items():
            schema = "HR" if table == "EMPLOYEES" else "PREP"
            fq = f'CLINIC_DW.{schema}."{table}"' if table != table.upper() else f"CLINIC_DW.{schema}.{table}"
            fq = f"CLINIC_DW.{schema}.{table}"
            con.execute(ddl.format(fq=fq))
            sql, values = _insert_sql(fq, rows[table])
            if sql:
                con.executemany(sql, values)
        # EXTERNAL_RECORDS decoy catalog
        external_records_path = db_path.with_suffix(".external_records.duckdb")
        if external_records_path.exists():
            external_records_path.unlink()
        con.execute(f"ATTACH '{external_records_path.as_posix()}' AS EXTERNAL_RECORDS")
        con.execute("CREATE SCHEMA EXTERNAL_RECORDS.PREP")
        con.execute('CREATE TABLE EXTERNAL_RECORDS.PREP.EVENTS ("EventId" VARCHAR, "PatientName" VARCHAR)')
        con.execute("INSERT INTO EXTERNAL_RECORDS.PREP.EVENTS VALUES ('EVT-1', 'Synthetic Decoy')")
    finally:
        con.close()


def seed_postgres_sql() -> str:
    """Return idempotent Postgres DDL/DML for docker init. Synthetic only."""
    rows = generate_rows()
    statements = [
        "CREATE SCHEMA IF NOT EXISTS prep;",
        "CREATE SCHEMA IF NOT EXISTS hr;",
    ]
    pg_ddl = {
        "PATIENT": '''
            CREATE TABLE IF NOT EXISTS prep."PATIENT" (
                "PatientId" TEXT, "PatientFirstName" TEXT, "PatientLastName" TEXT,
                "DateOfBirth" DATE, "Phone" TEXT, "Email" TEXT, "Address" TEXT,
                "City" TEXT, "State" TEXT, "Zip" TEXT, "Gender" TEXT,
                "ClinicId" TEXT, "InsuranceType" TEXT, "CreatedDate" DATE
            );
        ''',
        "APPOINTMENT": '''
            CREATE TABLE IF NOT EXISTS prep."APPOINTMENT" (
                "AppointmentId" TEXT, "PatientId" TEXT, "PatientFirstName" TEXT,
                "PatientLastName" TEXT, "DateOfBirth" DATE, "ApptDate" DATE,
                "DateOfService" DATE, "ApptTime" TEXT, "Status" TEXT,
                "TherapistId" TEXT, "ClinicId" TEXT, "ServiceType" TEXT,
                "DurationMinutes" INTEGER, "DenialReason" TEXT, "DenialDate" DATE,
                "BilledAmount" DOUBLE PRECISION, "PaidAmount" DOUBLE PRECISION,
                "PaidDate" DATE, "PayerType" TEXT
            );
        ''',
        "REFERRAL": '''
            CREATE TABLE IF NOT EXISTS prep."REFERRAL" (
                "ReferralId" TEXT, "PatientId" TEXT, "PatientFirstName" TEXT,
                "PatientLastName" TEXT, "DateOfBirth" DATE, "Phone" TEXT,
                "ReferralDate" DATE, "ReferringProvider" TEXT, "Status" TEXT,
                "Specialty" TEXT, "ClinicId" TEXT, "DaysWaiting" INTEGER
            );
        ''',
        "WAITLIST": '''
            CREATE TABLE IF NOT EXISTS prep."WAITLIST" (
                "WaitlistId" TEXT, "PatientId" TEXT, "PatientFirstName" TEXT,
                "PatientLastName" TEXT, "DateOfBirth" DATE, "Phone" TEXT,
                "AddedDate" DATE, "Priority" TEXT, "ClinicId" TEXT,
                "ServiceType" TEXT, "Status" TEXT
            );
        ''',
        "UTILIZATION": '''
            CREATE TABLE IF NOT EXISTS prep."UTILIZATION" (
                "ClinicId" TEXT, "WeekStart" DATE, "ScheduledHours" DOUBLE PRECISION,
                "AvailableHours" DOUBLE PRECISION, "UtilizationRate" DOUBLE PRECISION,
                "TherapistCount" INTEGER, "ServiceType" TEXT
            );
        ''',
        "OPENSLOTS": '''
            CREATE TABLE IF NOT EXISTS prep."OPENSLOTS" (
                "SlotId" TEXT, "ClinicId" TEXT, "SlotDate" DATE, "StartTime" TEXT,
                "DurationMinutes" INTEGER, "TherapistId" TEXT, "ServiceType" TEXT
            );
        ''',
        "RATES": '''
            CREATE TABLE IF NOT EXISTS prep."RATES" (
                "RateId" TEXT, "ServiceType" TEXT, "PayerType" TEXT,
                "UnitRate" DOUBLE PRECISION, "EffectiveDate" DATE, "ClinicId" TEXT
            );
        ''',
        "EMPLOYEES": '''
            CREATE TABLE IF NOT EXISTS hr."EMPLOYEES" (
                "EmployeeId" TEXT, "EmployeeName" TEXT, "SSN" TEXT
            );
        ''',
        "LEGACY_APPOINTMENTS": '''
            CREATE TABLE IF NOT EXISTS prep."LEGACY_APPOINTMENTS" (
                "AppointmentId" TEXT, "PatientId" TEXT, "ApptDate" DATE
            );
        ''',
    }
    statements.extend(pg_ddl.values())
    for table, table_rows in rows.items():
        schema = "hr" if table == "EMPLOYEES" else "prep"
        fq = f'{schema}."{table}"'
        statements.append(f"TRUNCATE {fq};")
        if not table_rows:
            continue
        cols = list(table_rows[0].keys())
        col_sql = ", ".join(f'"{c}"' for c in cols)
        for row in table_rows:
            values = []
            for c in cols:
                val = row[c]
                if val is None:
                    values.append("NULL")
                elif isinstance(val, (int, float)):
                    values.append(str(val))
                else:
                    values.append("'" + str(val).replace("'", "''") + "'")
            statements.append(f"INSERT INTO {fq} ({col_sql}) VALUES ({', '.join(values)});")
    return "\n".join(statements)
