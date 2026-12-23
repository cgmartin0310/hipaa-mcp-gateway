import { useEffect, useMemo, useState } from 'react'

type ConnectInfo = {
  gateway_public_url?: string
  decode_ui_base_url?: string
  token_placeholder?: string
  endpoints?: Record<string, string>
}

type SnippetTab = 'cursor' | 'claude' | 'custom'

const TABS: Array<[SnippetTab, string]> = [
  ['cursor', 'Cursor'],
  ['claude', 'Claude Desktop'],
  ['custom', 'Grok Bot / custom client'],
]

function trimSlash(value: string) {
  return value.replace(/\/+$/, '')
}

export function ConnectAgent({ info }: { info: ConnectInfo | null }) {
  const placeholder = info?.token_placeholder || '${env:GATEWAY_API_TOKEN}'
  const [baseUrl, setBaseUrl] = useState(info?.gateway_public_url || 'http://localhost:8000')
  const [tab, setTab] = useState<SnippetTab>('cursor')
  const [copied, setCopied] = useState('')

  useEffect(() => {
    if (info?.gateway_public_url) setBaseUrl(info.gateway_public_url)
  }, [info?.gateway_public_url])

  const origin = trimSlash(baseUrl || 'http://localhost:8000')
  const endpoints = useMemo(
    () => ({
      mcp: `${origin}/mcp`,
      sse: `${origin}/mcp-sse/sse`,
      aggregate: `${origin}/api/v1/query/aggregate`,
      tokenized: `${origin}/api/v1/query/tokenized`,
    }),
    [origin],
  )

  const snippets: Record<SnippetTab, string> = {
    cursor: `{
  "mcpServers": {
    "privacy-gateway": {
      "url": "${endpoints.mcp}",
      "headers": {
        "Authorization": "Bearer ${placeholder}"
      }
    }
  }
}`,
    claude: `{
  "mcpServers": {
    "privacy-gateway": {
      "url": "${endpoints.mcp}",
      "headers": {
        "Authorization": "Bearer <GATEWAY_API_TOKEN>"
      }
    }
  }
}`,
    custom: `import httpx
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

http = httpx.AsyncClient(headers={"Authorization": "Bearer <GATEWAY_API_TOKEN>"})
async with streamable_http_client("${endpoints.mcp}", http_client=http) as (read, write, _):
    async with ClientSession(read, write) as session:
        await session.initialize()
        await session.call_tool("list_allowed_schemas", {})

# Smoke test
curl -s ${endpoints.tokenized} \\
  -H "Authorization: Bearer $GATEWAY_API_TOKEN" \\
  -H "Content-Type: application/json" \\
  -d '{"dialect":"postgres","sql":"SELECT \\"PatientId\\", \\"Status\\" FROM CLINIC_DW.PREP.APPOINTMENT"}'`,
  }

  async function copy(label: string, value: string) {
    await navigator.clipboard.writeText(value)
    setCopied(label)
    window.setTimeout(() => setCopied(''), 1600)
  }

  return (
    <div className="stack">
      <section className="card stack">
        <h3>Gateway base URL</h3>
        <p className="muted">
          Point agents at the gateway hostname reachable from your VPC. Snippets update as you edit this URL.
          Decode UI links use {info?.decode_ui_base_url || 'http://localhost:8080'}.
        </p>
        <div>
          <label>Gateway base URL</label>
          <input value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} spellCheck={false} />
        </div>
        <p className="muted">
          Never paste the real <span className="mono">GATEWAY_API_TOKEN</span> into chat or screenshots.
          Keep <span className="mono">{placeholder}</span> or <span className="mono">&lt;GATEWAY_API_TOKEN&gt;</span> and
          load the secret from the environment.
        </p>
      </section>

      <div className="kpi-grid">
        <EndpointCard label="MCP Streamable HTTP" value={endpoints.mcp} onCopy={() => void copy('mcp', endpoints.mcp)} />
        <EndpointCard label="MCP SSE (legacy)" value={endpoints.sse} onCopy={() => void copy('sse', endpoints.sse)} />
        <EndpointCard label="REST aggregate" value={endpoints.aggregate} onCopy={() => void copy('agg', endpoints.aggregate)} />
        <EndpointCard label="REST tokenized" value={endpoints.tokenized} onCopy={() => void copy('tok', endpoints.tokenized)} />
      </div>

      <section className="card stack">
        <div className="tabs">
          {TABS.map(([id, label]) => (
            <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>
              {label}
            </button>
          ))}
        </div>
        {tab === 'cursor' ? <p className="muted">Save as <span className="mono">.cursor/mcp.json</span>.</p> : null}
        {tab === 'claude' ? <p className="muted">Claude Desktop MCP server config. Replace the token placeholder locally.</p> : null}
        {tab === 'custom' ? (
          <p className="muted">Python SDK Streamable HTTP client plus a curl smoke test for Mode 2.</p>
        ) : null}
        <pre className="mono snippet">{snippets[tab]}</pre>
        <div className="row">
          <button className="btn primary" onClick={() => void copy('snippet', snippets[tab])}>
            Copy snippet
          </button>
          {copied ? <span className="ok">Copied {copied}</span> : null}
        </div>
      </section>
    </div>
  )
}

function EndpointCard({ label, value, onCopy }: { label: string; value: string; onCopy: () => void }) {
  return (
    <div className="card kpi">
      <div className="label">{label}</div>
      <div className="value-sm mono">{value}</div>
      <button className="btn" onClick={onCopy} style={{ marginTop: 10 }}>
        Copy
      </button>
    </div>
  )
}
