from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient


def test_rest_gateway_and_decode_ui_flow():
    from privacy_gateway.main import app

    with TestClient(app) as client:
        assert client.get("/health").json()["status"] == "ok"
        denied = client.post(
            "/api/v1/query/aggregate",
            json={"sql": 'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"'},
        )
        assert denied.status_code == 401
        ok = client.post(
            "/api/v1/query/aggregate",
            headers={"Authorization": "Bearer test-agent-token"},
            json={
                "sql": 'SELECT "Status", COUNT(*) FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY "Status"',
                "dialect": "postgres",
            },
        )
        assert ok.status_code == 200, ok.text
        body = ok.json()
        assert body["row_count"] >= 1
        blocked = client.post(
            "/api/v1/query/aggregate",
            headers={"Authorization": "Bearer test-agent-token"},
            json={"sql": "SELECT * FROM CLINIC_DW.HR.EMPLOYEES", "dialect": "postgres"},
        )
        assert blocked.status_code == 403
        assert blocked.json()["detail"]["error"] == "POLICY_VIOLATION"

        login = client.post(
            "/api/v1/auth/login",
            json={"username": "privacy.officer", "password": "test-decode-password"},
        )
        assert login.status_code == 200
        token = login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}
        kpis = client.get("/api/v1/kpis", headers=headers)
        assert kpis.status_code == 200
        audit = client.get("/api/v1/audit", headers=headers)
        assert audit.status_code == 200
        playground = client.post(
            "/api/v1/playground/tokenized",
            headers=headers,
            json={
                "sql": 'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
                "dialect": "postgres",
            },
        )
        assert playground.status_code == 200, playground.text
        session_id = playground.json()["session_id"]
        decoded = client.post(
            "/api/v1/decode",
            headers=headers,
            json={"session_id": session_id, "rows": playground.json()["rows"][:3]},
        )
        assert decoded.status_code == 200
        assert decoded.json()["decoded_rows"][0].get("DateOfBirth")
        assert "human_only_columns" in decoded.json()
        export = client.post(
            "/api/v1/export",
            headers=headers,
            json={"session_id": session_id, "rows": playground.json()["rows"][:3], "format": "csv"},
        )
        assert export.status_code == 200
        assert "text/csv" in export.headers["content-type"]
        assert "DateOfBirth" in export.text
        xlsx = client.post(
            "/api/v1/export",
            headers=headers,
            json={"session_id": session_id, "rows": playground.json()["rows"][:3], "format": "xlsx"},
        )
        assert xlsx.status_code == 200
        from io import BytesIO
        from openpyxl import load_workbook

        workbook = load_workbook(BytesIO(xlsx.content))
        xlsx_headers = [cell.value for cell in next(workbook.active.iter_rows(min_row=1, max_row=1))]
        assert "DateOfBirth" in xlsx_headers
        assert "Phone" in xlsx_headers
        agent_decode = client.post(
            "/api/v1/decode",
            headers={"Authorization": "Bearer test-agent-token"},
            json={"session_id": session_id},
        )
        assert agent_decode.status_code == 403
        agent_export = client.post(
            "/api/v1/export",
            headers={"Authorization": "Bearer test-agent-token"},
            json={"session_id": session_id, "format": "csv"},
        )
        assert agent_export.status_code == 403
        connect = client.get("/api/v1/connect", headers=headers)
        assert connect.status_code == 200
        assert "test-agent-token" not in connect.text
        assert "${env:GATEWAY_API_TOKEN}" in connect.text
        assert client.get(
            "/api/v1/connect",
            headers={"Authorization": "Bearer test-agent-token"},
        ).status_code == 403
        tokenized = client.post(
            "/api/v1/query/tokenized",
            headers={"Authorization": "Bearer test-agent-token"},
            json={
                "sql": 'SELECT "PatientId", "Status" FROM CLINIC_DW.PREP.APPOINTMENT',
                "dialect": "postgres",
            },
        )
        assert tokenized.status_code == 200
        assert tokenized.json()["decode_url"].endswith(tokenized.json()["session_id"])
        assert "DateOfBirth" not in str(tokenized.json()["rows"])
        assert "PatientFirstName" not in str(tokenized.json()["rows"])

        def hit(path: str) -> int:
            return client.get(path, headers=headers).status_code

        paths = ["/api/v1/kpis", "/api/v1/sessions", "/api/v1/audit"] * 8
        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(hit, paths))
        assert statuses == [200] * len(paths)

        assert client.get("/api/v1/classification/inventory").status_code == 401
        assert client.get(
            "/api/v1/classification/inventory",
            headers={"Authorization": "Bearer test-agent-token"},
        ).status_code == 403
        assert client.get("/api/v1/datasource").status_code == 401
        assert client.get(
            "/api/v1/datasource",
            headers={"Authorization": "Bearer test-agent-token"},
        ).status_code == 403
        source = client.get("/api/v1/datasource", headers=headers)
        assert source.status_code == 200
        assert "password" not in source.text.lower()
        assert "postgresql://" not in source.text.lower()
        bad_scheme = client.post(
            "/api/v1/datasource/test",
            headers=headers,
            json={"dsn": "mysql://reader:secret@localhost:3306/db"},
        )
        assert bad_scheme.status_code == 400
        sql = client.post(
            "/api/v1/datasource/sql",
            headers=headers,
            json={"database": "clinic_dw", "schemas": ["PREP"], "role_name": "gateway_reader"},
        )
        assert sql.status_code == 200
        assert "<READONLY_PASSWORD>" in sql.json()["sql"]
        identifiers = client.get("/api/v1/classification/identifiers", headers=headers)
        assert identifiers.status_code == 200
        assert len(identifiers.json()["identifiers"]) == 18
        inventory = client.get("/api/v1/classification/inventory", headers=headers)
        assert inventory.status_code == 200
        assert inventory.json()["kpis"]["total_columns"] > 0
        scan = client.post(
            "/api/v1/classification/scan",
            headers=headers,
            json={"sample_patterns": False},
        )
        assert scan.status_code == 200, scan.text
        patch = client.patch(
            "/api/v1/classification/columns/PATIENT/Gender",
            headers=headers,
            json={"hipaa": True, "action": "allow_group", "notes": "reviewed", "approve": True},
        )
        assert patch.status_code == 200, patch.text
        bulk = client.post(
            "/api/v1/classification/approve",
            headers=headers,
            json={"items": [{"table": "PATIENT", "column": "ClinicId"}]},
        )
        assert bulk.status_code == 200
        exported = client.get("/api/v1/classification/export", headers=headers)
        assert exported.status_code == 200
        assert "column_classifications" in exported.json()["yaml"]
        audit_after = client.get("/api/v1/audit", headers=headers)
        assert audit_after.json()["chain_valid"] is True
        types = {event["event_type"] for event in audit_after.json()["events"]}
        assert "classification_scan" in types
        assert "classification_export" in types
