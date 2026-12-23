# Healthcare AI Privacy Gateway

LLM/agent-agnostic privacy gateway that sits between AI agents and healthcare databases. It exposes a standard **MCP server** (official MCP Python SDK over Streamable HTTP and SSE) and a **REST API** (Python 3.12 + FastAPI), plus an auth-gated **Human Decode UI**.

The local stack runs entirely on **synthetic** pediatric therapy data shaped like `CLINIC_DW.PREP`. No real PHI and no live Snowflake credentials belong in this repository.

## Architecture

```
AI agent (Claude / Cursor / Grok Bot / custom)
        │  MCP Streamable HTTP  /mcp
        │  MCP SSE              /mcp-sse/sse
        │  REST                 /api/v1/...
        ▼
┌───────────────────────────────────────────┐
│ Privacy Gateway                           │
│  YAML allowlist (fail closed)             │
│  Mode 1  sqlglot AST aggregate + k-anon   │
│  Mode 2  tokenize + date-shift vault      │
│  AES-256-GCM ephemeral vault (TTL 24h)    │
│  Append-only hash-chained audit log       │
└───────────────┬───────────────────────────┘
                │ read-only adapters
     ┌──────────┼──────────────┐
     ▼          ▼              ▼
 Snowflake   Postgres       DuckDB synthetic
 readonly    replica        local / CI fixture
 role
                │
                ▼
        Human Decode UI (React)
        rehydrate tokens · CSV/XLSX · audit · playground
```

### Mode 1 — Aggregation Guard
PHI tables (`APPOINTMENT`, `PATIENT`, `REFERRAL`, `WAITLIST`) accept only approved aggregate `SELECT` statements. The parser is a **sqlglot AST allowlist** for Snowflake, PostgreSQL, and T-SQL. It rejects DDL/DML, `SELECT *`, ungrouped rows, identifier filters, CTEs, subqueries, `UNION`s, window functions, and joins. The gateway injects `HAVING COUNT(DISTINCT "PatientId") >= k` (default `k = 5`) and drops any returned group below `k`.

Non-PHI tables (`UTILIZATION`, `OPENSLOTS`, `RATES`) allow read-only `SELECT` without k-anonymity rewriting.

Anything not on the allowlist is denied, including `CLINIC_DW.HR.EMPLOYEES`, `EXTERNAL_RECORDS.PREP.*`, and `CLINIC_DW.PREP.LEGACY_APPOINTMENTS`.

### Mode 2 — Tokenize + Date-Shift Vault
Row-level operational queries run inside the HIPAA boundary. Direct identifiers are stripped. Entity IDs become per-session tokens (`PAT_…`, `APT_…`, `REF_…`, `WLT_…`). Dates shift by a consistent per-patient offset of ±15 to ±60 days. Relative intervals (`days_since_dos`, `days_open`, `days_to_pay`, …) are computed from the real dates before shifting. Mappings live in an AES-256-GCM vault with per-session keys and a configurable TTL (default 24 hours).

## Repository layout

| Path | Purpose |
| --- | --- |
| `config/schema_policy.yaml` | Fail-closed schema policy |
| `backend/` | FastAPI + MCP + policy engine + adapters |
| `frontend/` | React Decode UI |
| `sql/snowflake_readonly_role.sql` | Admin-reviewed Snowflake grants (**do not auto-execute**) |
| `docker-compose.yml` | Gateway, Postgres vault + synthetic DB, Redis, Decode UI |

## Local run (synthetic DuckDB)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt

cp .env.example .env
# Edit tokens before any shared deployment.

cd backend
export PYTHONPATH=.
uvicorn privacy_gateway.main:app --reload --port 8000
```

In a second terminal:

```bash
cd frontend
npm install
npm run dev
```

- API / MCP: http://localhost:8000
- Decode UI: http://localhost:5173
- Health: `GET /health`

Default local UI login is in `.env.example` (`privacy.officer`). Change it before sharing the environment.

### Tests

```bash
cd backend
PYTHONPATH=. pytest -q

cd ../frontend
npm run build
```

The suite covers Mode 1 allow/deny, k-suppression, Mode 2 tokenization and decode, vault encryption at rest, audit chain integrity, REST auth, and adversarial SQL bypass attempts.

## REST

All `/api/v1/*` routes except login require `Authorization: Bearer <token>`.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/login` | password | Decode UI session |
| GET | `/api/v1/schemas` | human/agent | Allowlisted schema |
| POST | `/api/v1/query/aggregate` | agent | Mode 1 |
| POST | `/api/v1/query/tokenized` | agent | Mode 2 |
| POST | `/api/v1/decode` | human | Rehydrate tokens |
| POST | `/api/v1/export` | human | CSV or XLSX |
| GET | `/api/v1/audit` | human | Immutable audit log |
| POST | `/api/v1/playground/*` | human | UI playground |

Policy failures return HTTP **403** with `POLICY_VIOLATION` and a reason.

Example:

```bash
curl -s http://localhost:8000/api/v1/query/aggregate \
  -H "Authorization: Bearer $GATEWAY_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"dialect":"snowflake","sql":"SELECT \"Status\", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY \"Status\""}'
```

## MCP client setup

The official MCP Python SDK serves:

- Streamable HTTP: `http://localhost:8000/mcp`
- SSE (legacy): `http://localhost:8000/mcp-sse/sse`

Send `Authorization: Bearer <GATEWAY_API_TOKEN>`.

Tools:

- `list_allowed_schemas`
- `query_aggregate` — Mode 1
- `query_tokenized` — Mode 2

### Cursor

`.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "privacy-gateway": {
      "url": "http://localhost:8000/mcp",
      "headers": {
        "Authorization": "Bearer ${env:GATEWAY_API_TOKEN}"
      }
    }
  }
}
```

### Claude Desktop

```json
{
  "mcpServers": {
    "privacy-gateway": {
      "url": "http://localhost:8000/mcp",
      "headers": {
        "Authorization": "Bearer replace-with-long-random-agent-token"
      }
    }
  }
}
```

### Grok Bot / custom clients

Point the client at the Streamable HTTP URL and attach the same bearer header. A custom Python client can use the official SDK:

```python
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from mcp.shared._httpx_utils import create_mcp_http_client

http = create_mcp_http_client(headers={"Authorization": "Bearer <GATEWAY_API_TOKEN>"})
async with streamable_http_client("http://localhost:8000/mcp", http_client=http) as (read, write, _):
    async with ClientSession(read, write) as session:
        await session.initialize()
        await session.call_tool("list_allowed_schemas", {})
```

## Docker Compose

```bash
cp .env.example .env
docker compose up --build
```

- Decode UI: http://localhost:8080
- Gateway: http://localhost:8000
- Postgres synthetic `clinic_dw` + `gateway_vault`
- Redis available for `VAULT_BACKEND=redis`

Compose defaults the gateway to the Postgres adapter with `default_transaction_read_only=on` and a 15s `statement_timeout`.

Validate the file without starting services:

```bash
docker compose config
```

## Snowflake `GATEWAY_READONLY_SVC` (script only)

`sql/snowflake_readonly_role.sql` creates a `TYPE = SERVICE` user and read-only role for account **<SNOWFLAKE_ACCOUNT>** (a HIPAA-eligible Azure or AWS region, Standard Edition). An administrator must:

1. Review the script.
2. Replace `<RSA_PUBLIC_KEY>`.
3. Apply it as `ACCOUNTADMIN`.
4. Confirm `SHOW GRANTS TO ROLE GATEWAY_READONLY_SVC` lists only the seven `CLINIC_DW.PREP` tables.

This project never executes that script and never hardcodes Snowflake secrets. Set `SNOWFLAKE_*` environment variables and `DATABASE_ADAPTER=snowflake` only in the HIPAA VPC.

## VPC deployment notes (HIPAA-eligible Azure or AWS)

- Place the gateway, vault Postgres/Redis, and Decode UI in private subnets. No public warehouse ingress.
- Terminate TLS at the load balancer or ingress. Restrict MCP/REST to the agent subnet and Decode UI to staff SSO later (MVP bearer/login is swappable).
- Store `VAULT_MASTER_KEY`, `GATEWAY_API_TOKEN`, and Snowflake key material in the cloud secret manager. Rotate the vault master key only with a planned re-key; sessions are ephemeral.
- Use a Snowflake private link / Azure Private Endpoint to `<SNOWFLAKE_ACCOUNT>` in a HIPAA-eligible region. Attach a network policy so `GATEWAY_READONLY_SVC` accepts traffic only from the gateway subnet.
- Postgres adapter must target a **read replica**. The adapter forces read-only sessions and `statement_timeout`.
- Enable disk encryption, VPC flow logs, and audit log shipping. The application audit log is append-only and stores redacted SQL, never raw PHI values.
- Set `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS` to the real gateway hostname or Streamable HTTP returns `421`.
- Keep synthetic DuckDB for lower environments only.

## Security posture

- Fail closed: unknown tables, dialects, and statement shapes are denied.
- Mode 1 output cannot include patient IDs, direct identifiers, or exact dates.
- Mode 2 output is tokenized; decode is a human, audited action.
- Quoted mixed-case warehouse identifiers (`"ApptDate"`, `"PatientId"`) are preserved.
- Zero real PHI in fixtures: names, phones (`555-01xx`), and emails (`@example.test`) are invented.
