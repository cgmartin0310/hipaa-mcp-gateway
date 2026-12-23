from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient


def test_rest_gateway_and_decode_ui_flow():
    from privacy_gateway.main import app

    with TestClient(app) as client:
        assert client.get("/health").json()["status"] == "ok"
        denied = client.post(
            "/api/v1/query/aggregate",
            json={"sql": 'SELECT "Status", COUNT(*) FROM BOOMREPORTING.PREP.APPOINTMENT GROUP BY "Status"'},
        )
        assert denied.status_code == 401
        ok = client.post(
            "/api/v1/query/aggregate",
            headers={"Authorization": "Bearer test-agent-token"},
            json={
                "sql": 'SELECT "Status", COUNT(*) FROM BOOMREPORTING.PREP.APPOINTMENT GROUP BY "Status"',
                "dialect": "snowflake",
            },
        )
        assert ok.status_code == 200, ok.text
        body = ok.json()
        assert body["row_count"] >= 1
        blocked = client.post(
            "/api/v1/query/aggregate",
            headers={"Authorization": "Bearer test-agent-token"},
            json={"sql": "SELECT * FROM BOOMREPORTING.PUBLIC.EMPLOYEES", "dialect": "snowflake"},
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
                "sql": 'SELECT "PatientId", "Status" FROM BOOMREPORTING.PREP.APPOINTMENT',
                "dialect": "snowflake",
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
        export = client.post(
            "/api/v1/export",
            headers=headers,
            json={"session_id": session_id, "rows": playground.json()["rows"][:3], "format": "csv"},
        )
        assert export.status_code == 200
        assert "text/csv" in export.headers["content-type"]
        xlsx = client.post(
            "/api/v1/export",
            headers=headers,
            json={"session_id": session_id, "rows": playground.json()["rows"][:3], "format": "xlsx"},
        )
        assert xlsx.status_code == 200

        def hit(path: str) -> int:
            return client.get(path, headers=headers).status_code

        paths = ["/api/v1/kpis", "/api/v1/sessions", "/api/v1/audit"] * 8
        with ThreadPoolExecutor(8) as pool:
            statuses = list(pool.map(hit, paths))
        assert statuses == [200] * len(paths)
