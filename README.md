# Healthcare AI Privacy Gateway

LLM/agent-agnostic privacy gateway that sits between AI agents and a healthcare PostgreSQL warehouse. It exposes a standard **MCP server** (official MCP Python SDK over Streamable HTTP and SSE) and a **REST API** (Python 3.12 + FastAPI), plus an auth-gated **Human Decode UI**.

The committed warehouse is an **example** synthetic fixture. Schema, tables, columns, entity keys, token prefixes, and `k` all come from the YAML file named by `POLICY_PATH`. No real PHI belongs in this repository.

## Architecture

```
AI agent (Claude / Cursor / Grok Bot / custom)
        │  MCP Streamable HTTP  /mcp
        │  MCP SSE              /mcp-sse/sse
        │  REST                 /api/v1/...
        ▼
┌───────────────────────────────────────────┐
│ Privacy Gateway                           │
│  YAML allowlist from POLICY_PATH          │
│  Mode 1  sqlglot AST aggregate + k-anon   │
│  Mode 2  tokenize + date-shift vault      │
│  AES-256-GCM ephemeral vault (TTL 24h)    │
│  Append-only hash-chained audit log       │
└───────────────┬───────────────────────────┘
                │ read-only PostgreSQL adapter
                ▼
     Postgres read replica
     default_transaction_read_only = on
     statement_timeout
                │
                ▼
        Human Decode UI (React)
        rehydrate tokens · CSV/XLSX · audit · playground
```

The adapter interface is intentionally small (`execute` / `close`) so another database can be added later. This build ships and verifies PostgreSQL only.

### Mode 1 — Aggregation Guard
PHI tables listed in the active policy accept only approved aggregate `SELECT` statements. The parser is a **sqlglot AST allowlist**. The default dialect is PostgreSQL. It rejects DDL/DML, `SELECT *`, ungrouped rows, identifier filters, CTEs, subqueries, `UNION`s, window functions, and joins. The gateway injects `HAVING COUNT(DISTINCT <entity_key>) >= k` from the policy and drops any returned group below `k`.

Non-PHI pass-through tables allow read-only `SELECT` without k-anonymity rewriting.

Anything not on the allowlist is denied.

### Mode 2 — Tokenize + Date-Shift Vault
Row-level operational queries run inside the HIPAA boundary. Direct identifiers named in the policy are stripped. Entity IDs become per-session tokens using the policy prefixes. Date columns named in the policy shift by a consistent per-entity offset. Relative intervals are computed from the real dates before shifting. Mappings live in an AES-256-GCM vault with per-session keys and a configurable TTL (default 24 hours). The default vault backend is PostgreSQL.

## Bring Your Own Schema

1. Copy `config/example_policy.yaml` to a private path outside this repository.
2. Edit catalog, allowlisted tables, PHI columns, entity keys, token prefixes, date columns, relative intervals, and per-table `k`.
3. Set `POLICY_PATH` to that private file. Do not commit real schema names if they are sensitive.
4. Point `POSTGRES_DSN` at a read replica of the matching database.
5. Apply `sql/postgres_readonly_role.sql` after replacing its placeholders. Grant `SELECT` only on the tables in your policy.
6. If the warehouse uses quoted mixed-case identifiers, set `quoted_identifiers: true` and write queries with the same quoting, for example `"MemberKey"`. The policy engine matches column names case-insensitively and preserves quoted identifiers in rewritten SQL.

The same policy file drives Mode 1, Mode 2, MCP tools, REST responses, and the Decode UI playground queries.

## Repository layout

| Path | Purpose |
| --- | --- |
| `config/example_policy.yaml` | Example fail-closed schema policy |
| `backend/` | FastAPI + MCP + policy engine + Postgres adapter |
| `frontend/` | React Decode UI |
| `sql/postgres_readonly_role.sql` | Parameterized read-only role template (**do not auto-execute**) |
| `docker-compose.yml` | Gateway, Postgres vault + synthetic example DB, Redis, Decode UI |

## Local run (PostgreSQL)

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r backend/requirements.txt

# Create databases and load the example fixture, or use Docker Compose.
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

The suite runs against live PostgreSQL. It covers Mode 1 allow/deny, k-suppression, Mode 2 tokenization and decode, a custom policy with different schema names, vault encryption, audit chain integrity, REST auth, and adversarial SQL bypass attempts.

## REST

All `/api/v1/*` routes except login require `Authorization: Bearer <token>`.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/login` | password | Decode UI session |
| GET | `/api/v1/schemas` | human/agent | Allowlisted schema from the active policy |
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
  -d '{"dialect":"postgres","sql":"SELECT \"Status\", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY \"Status\""}'
```

The table names in that example come from `config/example_policy.yaml`. A private policy uses its own names.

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
import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

http = httpx.AsyncClient(headers={"Authorization": "Bearer <GATEWAY_API_TOKEN>"})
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
- Postgres example database `clinic_dw` + vault database `gateway_vault`
- Redis available for `VAULT_BACKEND=redis`

Compose runs the Postgres adapter with `default_transaction_read_only=on` and a 15s `statement_timeout`.

Validate the file without starting services:

```bash
docker compose config
```

## PostgreSQL read-only role (script only)

`sql/postgres_readonly_role.sql` is a parameterized template. An administrator must:

1. Review the script.
2. Replace `<DATABASE_NAME>`, `<SCHEMA_NAME>`, `<ROLE_NAME>`, `<READONLY_PASSWORD>`, and `<ALLOWED_TABLES>`.
3. Apply it on the replica or primary that the gateway will query.
4. Confirm the role can `SELECT` only the policy tables and that `default_transaction_read_only` is `on`.

This project never executes that script and never hardcodes database passwords.

## VPC deployment notes (HIPAA-eligible Azure or AWS)

- Place the gateway, vault Postgres/Redis, and Decode UI in private subnets. No public warehouse ingress.
- Terminate TLS at the load balancer or ingress. Restrict MCP/REST to the agent subnet and Decode UI to staff SSO later (MVP bearer/login is swappable).
- Store `VAULT_MASTER_KEY`, `GATEWAY_API_TOKEN`, and database credentials in the cloud secret manager. Rotate the vault master key only with a planned re-key; sessions are ephemeral.
- Point `POSTGRES_DSN` at a **read replica**. The adapter forces read-only sessions and `statement_timeout`.
- Enable disk encryption, VPC flow logs, and audit log shipping. The application audit log is append-only and stores redacted SQL, never raw PHI values.
- Set `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS` to the real gateway hostname or Streamable HTTP returns `421`.
- Keep the example fixture for lower environments only. Production uses a private `POLICY_PATH`.

## Security posture

- Fail closed: unknown tables, dialects, and statement shapes are denied.
- Mode 1 output cannot include entity keys, direct identifiers, or exact dates named in the policy.
- Mode 2 output is tokenized; decode is a human, audited action.
- Quoted mixed-case identifiers are preserved when the policy enables quoting.
- Zero real PHI in fixtures: names, phones (`555-01xx`), and emails (`@example.test`) are invented.
