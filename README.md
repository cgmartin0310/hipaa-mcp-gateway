# Healthcare AI Privacy Gateway

LLM/agent-agnostic privacy gateway that sits between AI agents and a healthcare PostgreSQL or Snowflake warehouse. It exposes a standard **MCP server** (official MCP Python SDK over Streamable HTTP and SSE) and a **REST API** (Python 3.12 + FastAPI), plus an auth-gated **Human Decode UI**.

The committed warehouse is an **example** synthetic fixture. Schema, tables, columns, entity keys, token prefixes, `k`, and Safe Harbor column classifications all come from the YAML file named by `POLICY_PATH`. No real PHI belongs in this repository.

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
                │ read-only PostgreSQL or Snowflake adapter
                ▼
     Postgres read replica or Snowflake warehouse
     Postgres: default_transaction_read_only = on
     Snowflake: SELECT-only role + STATEMENT_TIMEOUT_IN_SECONDS
                │
                ▼
        Human Decode UI (React)
        rehydrate tokens · CSV/XLSX · audit · playground · classification
```

The adapter interface is intentionally small (`execute` / `close`). This build ships PostgreSQL and Snowflake. The encrypted token vault stays on PostgreSQL or Redis, separate from the queried source warehouse.

### Mode 1 — Aggregation Guard
PHI tables listed in the active policy accept only approved aggregate `SELECT` statements. The parser is a **sqlglot AST allowlist**. The default dialect is PostgreSQL. It rejects DDL/DML, `SELECT *`, ungrouped rows, identifier filters, CTEs, subqueries, `UNION`s, window functions, and joins. The gateway injects `HAVING COUNT(DISTINCT <entity_key>) >= k` from the policy and drops any returned group below `k`.

Non-PHI pass-through tables allow read-only `SELECT` without k-anonymity rewriting.

Anything not on the allowlist is denied.

### Mode 2 — Tokenize + Date-Shift Vault
Row-level operational queries run inside the HIPAA boundary. Direct identifiers named in the policy are stripped. Entity IDs become per-session tokens using the policy prefixes. Date columns named in the policy shift by a consistent per-entity offset. Relative intervals are computed from the real dates before shifting. Mappings live in an AES-256-GCM vault with per-session keys and a configurable TTL (default 24 hours). The default vault backend is PostgreSQL.

Approved columns flagged `attach_on_human_decode` stay hidden from agents. Mode 2 still returns a `decode_url` for the session. On human decode, the gateway re-fetches those columns by `entity_key` (and optional `human_enrichment_source`) and attaches them for staff. Agents cannot select or filter on the flagged columns.

## Quickstart (UI onboarding, no YAML required)

1. Start the stack with Docker Compose (see below). The Decode UI is at http://localhost:8080.
2. Sign in with the local Decode UI user from `.env.example`.
3. Open **Data Source**. Choose **PostgreSQL** or **Snowflake**. For Postgres, paste a `postgresql://` URL or fill in host, port, database, username, and password. For Snowflake, enter account, user, role, warehouse, database, and schema, then RSA key-pair (recommended) or a programmatic access token. The Snowflake account identifier normally includes the region and cloud suffix, for example `xy12345.us-east-1` or `xy12345.east-us-2.azure`. Bare account locators such as `xy12345` return 404 from the Snowflake connector.
4. If the gateway is already connected from `.env` or a saved source, use **Test active connection** on **Currently connected**. Step 1 is only for adding or switching to a different connection. Click **Test connection** after filling Step 1 to confirm the warehouse version, privilege badge, and discovered schemas. Snowflake has no session-level read-only flag; the probe reports current role/warehouse and inspects `SHOW GRANTS TO ROLE` when allowed. If grant inspection is unavailable, the badge is **Unverified** rather than a green read-only check. High-privilege roles such as `ACCOUNTADMIN` are reported as not read-only.
5. Optionally copy the generated read-only role SQL. Postgres uses the `<READONLY_PASSWORD>` placeholder. Snowflake uses `<RSA_PUBLIC_KEY>` and least-privilege `USAGE` + `SELECT` grants. The gateway never creates credentials or auto-executes grants.
6. Pick schemas, optionally enable bounded in-VPC sampling, then **Save, connect & scan**.
7. Review **Schema & Classification → Needs Review**. Mode 1 and Mode 2 stay fail-closed until a human approves the new columns.

Saved connections are encrypted with AES-256-GCM using `VAULT_MASTER_KEY` on the gateway data volume. GET endpoints and the audit log return masked metadata only.

## Bring Your Own Schema

The Decode UI path above is the default. YAML remains available for change-controlled environments:

1. Copy `config/example_policy.yaml` to a private path outside this repository.
2. Edit catalog, allowlisted tables, PHI columns, entity keys, token prefixes, date columns, relative intervals, per-table `k`, and `column_classifications`.
3. Set `POLICY_PATH` to that private file. Do not commit real schema names if they are sensitive.
4. Point `POSTGRES_DSN` at a read replica of the matching database.
5. Apply `sql/postgres_readonly_role.sql` after replacing its placeholders. Grant `SELECT` only on the tables in your policy.
6. If the warehouse uses quoted mixed-case identifiers, set `quoted_identifiers: true` and write queries with the same quoting, for example `"MemberKey"`. The policy engine matches column names case-insensitively and preserves quoted identifiers in rewritten SQL.
7. Open **Schema & Classification** in the Decode UI, scan the live PostgreSQL schema, and approve only the exception queue.

The same policy file drives Mode 1, Mode 2, MCP tools, REST responses, and the Decode UI playground queries.

When `DATABASE_ADAPTER=snowflake`, or when the active source database does not match the policy catalog, the gateway starts **fail-closed** with an empty deny-all policy unless `POLICY_PATH` points at an explicit private policy whose catalog matches that source. The bundled `example_clinic` policy is applied only to the local synthetic Postgres `clinic_dw` fixture. Queries that omit the database name (`SCHEMA.TABLE` or bare `TABLE`) are checked against the active source database so a Snowflake session default cannot bypass the catalog allowlist.

## HIPAA Safe Harbor classifications

Each column can record whether it is PHI, which of the 18 Safe Harbor identifiers it maps to ([45 CFR §164.514(b)(2)](https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-E/section-164.514)), the handling action, review status, confidence, source (`auto` or `human`), rationale, and reviewer metadata.

`column_classifications` is the source of truth. On load, the gateway rebuilds `direct_identifiers`, `date_columns`, `entity_id_columns`, `groupable_columns`, and `measure_columns` from **approved** tags so Mode 1 and Mode 2 cannot drift from the review record. Older policies that only have the original lists still load: those listed columns are treated as approved human tags.

| # | Safe Harbor identifier | Default action |
| --- | --- | --- |
| 1 | Names | strip |
| 2 | Geographic subdivisions smaller than a state | block (State may be grouped; optional 3-digit ZIP) |
| 3 | Dates and ages over 89 | date-shift; birth/death dates stripped; ages 90+ aggregated |
| 4 | Telephone numbers | strip |
| 5 | Fax numbers | strip |
| 6 | Email addresses | strip |
| 7 | Social Security numbers | strip |
| 8 | Medical record numbers | tokenize |
| 9 | Health plan beneficiary numbers | strip |
| 10 | Account numbers | strip |
| 11 | Certificate / license numbers | strip |
| 12 | Vehicle identifiers and serial numbers | strip |
| 13 | Device identifiers and serial numbers | strip |
| 14 | Web URLs | strip |
| 15 | IP addresses | strip |
| 16 | Biometric identifiers | block |
| 17 | Full-face photographs | block |
| 18 | Any other unique identifying number, characteristic, or code | tokenize |

Handling actions: `strip`, `tokenize`, `date_shift`, `truncate_year`, `allow_state`, `zip3`, `age_90_plus`, `allow_group`, `allow_measure`, `allow`, `block`.

Classification status is `approved`, `needs_review`, or `unclassified`. **Fail closed:** Mode 1 and Mode 2 reject unclassified, `needs_review`, and `block` columns with `POLICY_VIOLATION` until a human approves them. Newly discovered tables and columns appear as `needs_review` and are not silently exposed.

### Automation-first scan and review

1. Sign in to the Decode UI and open **Schema & Classification**.
2. Run **Scan schema**. The gateway reads PostgreSQL `information_schema` (tables, columns, SQL types) and auto-classifies with in-process name/type heuristics.
3. Optional **bounded in-VPC pattern sampling** inspects a small `LIMIT`ed row sample inside the gateway process for SSN, email, phone, IP, URL, ZIP, and date-of-birth patterns. Sample values are never sent to an external service, never returned to the UI or agent, and never written to the audit log.
4. Re-scans preserve existing human-approved tags. New columns stay `needs_review`.
5. Review the exception queue, set the Safe Harbor category and action, optionally enable **Attach on human decode** for restricted columns such as date of birth, name, or phone, then approve one column or bulk-approve high-confidence suggestions.
6. **Preview YAML diff** to export the policy. **Save policy** writes `POLICY_PATH` and reloads in-memory state when the file is writable. If the mounted policy is read-only, download the YAML and apply it through change control.

Zero external LLM calls are made with PHI or database values.

## Repository layout

| Path | Purpose |
| --- | --- |
| `config/example_policy.yaml` | Example fail-closed schema policy |
| `backend/` | FastAPI + MCP + policy engine + Postgres adapter |
| `frontend/` | React Decode UI |
| `sql/postgres_readonly_role.sql` | Parameterized PostgreSQL read-only role template (**do not auto-execute**) |
| `sql/snowflake_readonly_role.sql` | Parameterized Snowflake read-only role template (**do not auto-execute**) |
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

The suite runs against live PostgreSQL. It covers Mode 1 allow/deny, k-suppression, Mode 2 tokenization and decode, a custom policy with different schema names, vault encryption, audit chain integrity, REST auth, adversarial SQL bypass attempts, Safe Harbor classification loading, schema scan/re-scan, fail-closed review gates, and YAML export.

## REST

All `/api/v1/*` routes except login require `Authorization: Bearer <token>`.

| Method | Path | Auth | Purpose |
| --- | --- | --- | --- |
| POST | `/api/v1/auth/login` | password | Decode UI session |
| GET | `/api/v1/schemas` | human/agent | Allowlisted schema from the active policy |
| POST | `/api/v1/query/aggregate` | agent | Mode 1 |
| POST | `/api/v1/query/tokenized` | agent | Mode 2 |
| POST | `/api/v1/decode` | human only | Rehydrate tokens and attach human-only columns |
| POST | `/api/v1/export` | human only | CSV or XLSX, including human-only columns |
| GET | `/api/v1/connect` | human only | Public MCP/REST endpoints and token placeholder |
| GET | `/api/v1/audit` | human | Immutable audit log |
| POST | `/api/v1/playground/*` | human | UI playground |
| GET | `/api/v1/classification/identifiers` | human | Safe Harbor 18-identifier catalog |
| GET | `/api/v1/classification/inventory` | human | Column inventory and review KPIs |
| POST | `/api/v1/classification/scan` | human | Schema scan / re-scan |
| PATCH | `/api/v1/classification/columns/{table}/{column}` | human | Edit or approve one column |
| POST | `/api/v1/classification/approve` | human | Single, bulk, or high-confidence approval |
| GET | `/api/v1/classification/export` | human | YAML policy export and diff |
| POST | `/api/v1/classification/apply` | human | Save writable policy and reload |
| GET | `/api/v1/datasource` | human | Active and saved Postgres or Snowflake sources (masked) |
| POST | `/api/v1/datasource/test` | human | Test a Postgres URL/fields or a Snowflake account connection |
| POST | `/api/v1/datasource/test-active` | human | Probe the currently active env or saved source with server-side credentials |
| POST | `/api/v1/datasource/sql` | human | Generate read-only role SQL with credential placeholders only |
| POST | `/api/v1/datasource/activate` | human | Encrypt, save, hot-swap, and optionally scan |
| POST | `/api/v1/datasource/default` | human | Switch back to the example / environment source |
| DELETE | `/api/v1/datasource/{id}` | human | Remove a saved connection |

Policy failures return HTTP **403** with `POLICY_VIOLATION` and a reason.

Example:

```bash
curl -s http://localhost:8000/api/v1/query/aggregate \
  -H "Authorization: Bearer $GATEWAY_API_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"dialect":"postgres","sql":"SELECT \"Status\", COUNT(*) AS n FROM CLINIC_DW.PREP.APPOINTMENT GROUP BY \"Status\""}'
```

The table names in that example come from `config/example_policy.yaml`. A private policy uses its own names.

Mode 2 responses include `decode_session_id` and `decode_url` (`DECODE_UI_BASE_URL`, default `http://localhost:8080`). The URL carries only the opaque session id. Opening it while signed out sends staff through Decode UI login and then back to that session.

## Connect your agent

The Decode UI **Connect your agent** tab lists Streamable HTTP `/mcp`, legacy SSE `/mcp-sse/sse`, and the Mode 1 / Mode 2 REST routes. Edit the gateway base URL for a VPC hostname and copy Cursor, Claude Desktop, or Python/curl snippets. Snippets always use `${env:GATEWAY_API_TOKEN}` or `<GATEWAY_API_TOKEN>`; the backend never returns the real token.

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
docker compose up --build
```

Compose starts on the synthetic `clinic_dw` fixture even when `.env` is missing. To override values, copy the example file and edit it:

```bash
cp .env.example .env
# For Compose, set POSTGRES_DSN to a host the gateway container can reach.
# The bundled fixture hostname is `postgres`, not localhost.
# Keep VAULT_POSTGRES_DSN on gateway_vault.
docker compose up --build
```

- Decode UI: http://localhost:8080 (`DECODE_UI_BASE_URL`)
- Gateway: http://localhost:8000
- Postgres example database `clinic_dw` + vault database `gateway_vault`
- Redis available for `VAULT_BACKEND=redis`
- Writable policy copy at `/app/data/policy.yaml` so **Save policy** works in Docker

Published Compose ports bind to `127.0.0.1` by default. Set `BIND_HOST=0.0.0.0` only when you intentionally want another interface.

Compose interpolates `.env` with `${VAR:-default}` and does not hardcode `POSTGRES_DSN` or `POLICY_PATH` over those values. The vault DSN stays separate from the queried source database. When `DATABASE_ADAPTER=snowflake` and `POLICY_PATH` is still the default example copy, the gateway writes a fail-closed empty policy instead of applying `example_clinic` to the warehouse.

Compose runs the Postgres adapter with `default_transaction_read_only=on` and a 15s `statement_timeout`.

Validate the file without starting services:

```bash
docker compose config
POSTGRES_DSN=postgresql://reader:secret@db.internal:5432/warehouse POLICY_PATH=/app/data/policy.yaml docker compose config
DATABASE_ADAPTER=snowflake SNOWFLAKE_ACCOUNT=xy12345.us-east-1 docker compose config
DECODE_UI_BASE_URL=https://decode.internal.example docker compose config
```

## PostgreSQL read-only role (script only)

`sql/postgres_readonly_role.sql` is a parameterized template. An administrator must:

1. Review the script.
2. Replace `<DATABASE_NAME>`, `<SCHEMA_NAME>`, `<ROLE_NAME>`, `<READONLY_PASSWORD>`, and `<ALLOWED_TABLES>`.
3. Apply it on the replica or primary that the gateway will query.
4. Confirm the role can `SELECT` only the policy tables and that `default_transaction_read_only` is `on`.

This project never executes that script and never hardcodes database passwords.

## Snowflake source warehouse

Set `DATABASE_ADAPTER=snowflake` and the `SNOWFLAKE_*` variables in `.env.example`. Prefer RSA key-pair auth (`SNOWFLAKE_PRIVATE_KEY_PEM`, optional passphrase). A programmatic access token (`SNOWFLAKE_PAT`) is also supported. Password auth is discouraged. Use a full account identifier with region/cloud suffix (`xy12345.us-east-1` or `xy12345.east-us-2.azure`); a bare locator such as `xy12345` returns 404. Point `POLICY_PATH` at a private policy whose catalog matches `SNOWFLAKE_DATABASE`. Leaving the default example policy in place starts the gateway fail-closed with zero approved tables.

The adapter preserves three-part `DATABASE.SCHEMA.TABLE` names, sets `STATEMENT_TIMEOUT_IN_SECONDS`, and never logs PATs, private keys, or passphrases. Apply `sql/snowflake_readonly_role.sql` after replacing `<ROLE_NAME>`, `<WAREHOUSE_NAME>`, `<DATABASE_NAME>`, `<SCHEMA_NAME>`, `<SVC_USER>`, `<ALLOWED_TABLES>`, and `<RSA_PUBLIC_KEY>`. Grant `USAGE` and `SELECT` only. Snowflake cannot force `default_transaction_read_only` on a session; keep the role SELECT-only.

Saved Snowflake connections are encrypted with AES-256-GCM using `VAULT_MASTER_KEY`. GET responses and audit logs show account, warehouse, database, role, user, and auth method only.

## VPC deployment notes (HIPAA-eligible Azure or AWS)

- Place the gateway, vault Postgres/Redis, and Decode UI in private subnets. No public warehouse ingress.
- Terminate TLS at the load balancer or ingress. Restrict MCP/REST to the agent subnet and Decode UI to staff SSO later (MVP bearer/login is swappable).
- Store `VAULT_MASTER_KEY`, `GATEWAY_API_TOKEN`, and database credentials in the cloud secret manager. Rotate the vault master key only with a planned re-key; sessions are ephemeral.
- Point `POSTGRES_DSN` at a **read replica**. The adapter forces read-only sessions and `statement_timeout`.
- Enable disk encryption, VPC flow logs, and audit log shipping. The application audit log is append-only and stores redacted SQL, never raw PHI values.
- Set `MCP_ALLOWED_HOSTS` / `MCP_ALLOWED_ORIGINS` to the real gateway hostname or Streamable HTTP returns `421`.
- Keep the example fixture for lower environments only. Production uses a private `POLICY_PATH`.

## Security posture

- Fail closed: unknown tables, dialects, statement shapes, and unclassified or `needs_review` columns are denied.
- Mode 1 output cannot include entity keys, direct identifiers, or exact dates named in the policy.
- Mode 2 output is tokenized; decode is a human, audited action.
- `attach_on_human_decode` columns are blocked for agents and attached only during human decode. Audit events record table/column names and row counts, never raw values.
- Quoted mixed-case identifiers are preserved when the policy enables quoting.
- Zero real PHI in fixtures: names, phones (`555-01xx`), and emails (`@example.test`) are invented.
