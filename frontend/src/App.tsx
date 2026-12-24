import { useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import { api, clearSession, getToken, getUsername, login, type Json } from './api'
import { ClassificationConsole } from './Classification'
import { ConnectAgent } from './ConnectAgent'
import { DataSourceConsole } from './DataSource'

type View = 'overview' | 'datasource' | 'connect' | 'decode' | 'playground' | 'classification' | 'audit'

const PENDING_SESSION_KEY = 'pg.decode.pendingSession'

function readDeepLinkSession() {
  const params = new URLSearchParams(window.location.search)
  const fromQuery = params.get('session')
  if (fromQuery) return fromQuery
  return sessionStorage.getItem(PENDING_SESSION_KEY) || ''
}

function writeDecodePath(sessionId: string) {
  const next = sessionId ? `/decode?session=${encodeURIComponent(sessionId)}` : '/decode'
  if (`${window.location.pathname}${window.location.search}` !== next) {
    window.history.replaceState({}, '', next)
  }
}

type PolicyTable = {
  database: string
  schema: string
  table: string
  phi: boolean
  mode1: boolean
  mode2: boolean
  passthrough?: boolean
  columns: string[]
  groupable_columns?: string[]
  direct_identifiers?: string[]
  entity_id_columns?: Record<string, string>
  date_columns?: string[]
}

function quoteIdent(name: string, quoted: boolean) {
  return quoted ? `"${name}"` : name
}

function qualifiedName(table: PolicyTable, quoted: boolean) {
  return [table.database, table.schema, table.table].map((part) => quoteIdent(part, quoted)).join('.')
}

function sampleMode1(table: PolicyTable, quoted: boolean) {
  const group = table.groupable_columns?.[0] || table.columns.find((col) => !(table.direct_identifiers || []).includes(col) && col !== table.columns[0])
  const groupSql = group ? quoteIdent(group, quoted) : null
  const from = qualifiedName(table, quoted)
  if (!groupSql) return `SELECT COUNT(*) AS n\nFROM ${from}`
  return `SELECT ${groupSql}, COUNT(*) AS n\nFROM ${from}\nGROUP BY ${groupSql}`
}

function sampleMode2(table: PolicyTable, quoted: boolean) {
  const hidden = new Set(table.direct_identifiers || [])
  const cols = table.columns.filter((col) => !hidden.has(col)).slice(0, 6)
  const select = (cols.length ? cols : table.columns).map((col) => quoteIdent(col, quoted)).join(', ')
  return `SELECT ${select}\nFROM ${qualifiedName(table, quoted)}`
}

function asRows(value: unknown): Json[] {
  return Array.isArray(value) ? (value as Json[]) : []
}

function ResultTable({ rows, humanOnlyColumns = [] }: { rows: Json[]; humanOnlyColumns?: string[] }) {
  const humanOnly = useMemo(() => new Set(humanOnlyColumns.map((col) => col.toLowerCase())), [humanOnlyColumns])
  const columns = useMemo(() => {
    const keys = rows[0] ? Object.keys(rows[0]) : []
    if (!humanOnly.size) return keys
    const visible = keys.filter((col) => !humanOnly.has(col.toLowerCase()))
    const attached = keys.filter((col) => humanOnly.has(col.toLowerCase()))
    return [...visible, ...attached]
  }, [rows, humanOnly])
  if (!rows.length) return <p className="muted">No rows returned.</p>
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col} className={humanOnly.has(col.toLowerCase()) ? 'human-only' : ''}>
                {col}
                {humanOnly.has(col.toLowerCase()) ? <span className="badge human-only">human-only</span> : null}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row, idx) => (
            <tr key={idx}>
              {columns.map((col) => (
                <td key={col} className={`mono${humanOnly.has(col.toLowerCase()) ? ' human-only' : ''}`}>
                  {row[col] == null ? '—' : String(row[col])}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

async function copyText(value: string) {
  await navigator.clipboard.writeText(value)
}

function Login({ onReady }: { onReady: () => void }) {
  const [username, setUsername] = useState('privacy.officer')
  const [password, setPassword] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await login(username, password)
      onReady()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login">
      <form className="card stack" onSubmit={submit}>
        <div className="brand">
          <div className="brand-mark" />
          <div>
            <h1>Privacy Gateway</h1>
            <p className="muted">Human Decode console</p>
          </div>
        </div>
        <p className="muted">Authorized staff only. Tokens stay inside the HIPAA boundary.</p>
        <div>
          <label>Username</label>
          <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
        </div>
        <div>
          <label>Password</label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
          />
        </div>
        {error ? <div className="error">{error}</div> : null}
        <button className="btn primary" disabled={busy} type="submit">
          {busy ? 'Signing in…' : 'Sign in'}
        </button>
      </form>
    </div>
  )
}

export default function App() {
  const [authed, setAuthed] = useState(Boolean(getToken()))
  const [pendingSession] = useState(() => {
    const session = new URLSearchParams(window.location.search).get('session') || ''
    if (session) sessionStorage.setItem(PENDING_SESSION_KEY, session)
    return session
  })
  const [theme, setTheme] = useState<'dark' | 'light'>(() =>
    (localStorage.getItem('pg.theme') as 'dark' | 'light') || 'dark',
  )
  const [view, setView] = useState<View>('overview')
  const [kpis, setKpis] = useState<Json>({})
  const [sessions, setSessions] = useState<Json[]>([])
  const [audit, setAudit] = useState<Json[]>([])
  const [chainValid, setChainValid] = useState(true)
  const [error, setError] = useState('')

  const [sessionId, setSessionId] = useState('')
  const [paste, setPaste] = useState('')
  const [decoded, setDecoded] = useState<Json | null>(null)

  const [dialect, setDialect] = useState('postgres')
  const [mode, setMode] = useState<'mode1' | 'mode2'>('mode1')
  const [sql, setSql] = useState('')
  const [playResult, setPlayResult] = useState<Json | null>(null)
  const [schema, setSchema] = useState<Json | null>(null)
  const [tokenHint, setTokenHint] = useState('policy tokens')
  const [datasource, setDatasource] = useState<Json | null>(null)
  const [classificationTab, setClassificationTab] = useState<'needs_review' | 'all' | 'phi' | 'approved'>('needs_review')
  const [connectInfo, setConnectInfo] = useState<Json | null>(null)
  const [copied, setCopied] = useState('')

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme)
    localStorage.setItem('pg.theme', theme)
  }, [theme])

  async function refresh() {
    setError('')
    try {
      const [kpiData, sessionData, auditData, schemaData, sourceData, connectData] = await Promise.all([
        api.kpis(),
        api.sessions(),
        api.audit(),
        api.schemas(),
        api.datasource(),
        api.connect(),
      ])
      setKpis(kpiData)
      setSessions(sessionData.sessions)
      setAudit(auditData.events)
      setChainValid(auditData.chain_valid)
      setSchema(schemaData)
      setDatasource(sourceData)
      setConnectInfo(connectData)
      const prefixes = Array.isArray(schemaData.token_prefixes) ? schemaData.token_prefixes.map(String) : []
      setTokenHint(prefixes.length ? prefixes.map((prefix) => `${prefix}_`).join(' / ') : 'policy tokens')
      const tables = Array.isArray(schemaData.tables) ? (schemaData.tables as PolicyTable[]) : []
      const quoted = schemaData.quoted_identifiers !== false
      const mode1Table = tables.find((table) => table.phi && table.mode1)
      if (!sql && mode1Table) setSql(sampleMode1(mode1Table, quoted))
      const activeKind = String((sourceData.active as Json | undefined)?.kind || sourceData.dialect || sourceData.adapter || '')
      if (activeKind === 'snowflake' || sourceData.dialect === 'snowflake') setDialect('snowflake')
      else if (typeof schemaData.dialect_default === 'string') setDialect(schemaData.dialect_default)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load')
      if (String(err).includes('401') || String(err).includes('Login')) {
        clearSession()
        setAuthed(false)
      }
    }
  }

  useEffect(() => {
    if (authed) void refresh()
  }, [authed])

  useEffect(() => {
    if (!authed) return
    const session = readDeepLinkSession() || pendingSession
    if (!session) return
    setView('decode')
    setSessionId(session)
    writeDecodePath(session)
    sessionStorage.removeItem(PENDING_SESSION_KEY)
    void api.decode({ session_id: session }).then(setDecoded).catch((err) => {
      setError(err instanceof Error ? err.message : 'Decode failed')
    })
  }, [authed, pendingSession])

  if (!authed) return <Login onReady={() => setAuthed(true)} />

  async function runDecode() {
    setError('')
    try {
      const result = await api.decode({
        session_id: sessionId,
        text: paste || undefined,
      })
      setDecoded(result)
      setError('')
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Decode failed')
    }
  }

  async function runPlayground() {
    setError('')
    setPlayResult(null)
    try {
      const result =
        mode === 'mode1'
          ? await api.playgroundAggregate(sql, dialect)
          : await api.playgroundTokenized(sql, dialect)
      setPlayResult(result)
      if (typeof result.session_id === 'string') setSessionId(result.session_id)
      setError('')
      await refresh()
    } catch (err) {
      setPlayResult(null)
      setError(err instanceof Error ? err.message : 'Query failed')
    }
  }

  const titles: Record<View, { title: string; subtitle: string }> = {
    overview: { title: 'Control plane', subtitle: 'Policy-driven warehouse access · fail-closed allowlist' },
    datasource: { title: 'Data Source', subtitle: 'Connect PostgreSQL or Snowflake, scan schemas, then review before go-live' },
    connect: { title: 'Connect your agent', subtitle: 'MCP and REST endpoints · placeholder tokens only' },
    decode: { title: 'Human decode', subtitle: `Rehydrate ${tokenHint} tokens for authorized staff` },
    playground: { title: 'Query playground', subtitle: 'Exercise Mode 1 aggregates and Mode 2 tokenization' },
    classification: { title: 'Schema & Classification', subtitle: 'Safe Harbor review queue · fail-closed until approved' },
    audit: { title: 'Immutable audit', subtitle: 'Append-only hash chain · no raw PHI in log text' },
  }

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark" />
          <div>
            <h1>Privacy Gateway</h1>
            <p>HIPAA decode UI</p>
          </div>
        </div>
        <nav className="nav">
          {(
            [
              ['overview', 'Overview'],
              ['datasource', 'Data Source'],
              ['connect', 'Connect your agent'],
              ['decode', 'Decode sessions'],
              ['playground', 'Playground'],
              ['classification', 'Schema & Classification'],
              ['audit', 'Audit log'],
            ] as Array<[View, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              className={view === id ? 'active' : ''}
              onClick={() => {
                setView(id)
                if (id === 'decode' && sessionId) writeDecodePath(sessionId)
                else if (id !== 'decode' && window.location.pathname.startsWith('/decode')) {
                  window.history.replaceState({}, '', '/')
                }
              }}
            >
              {label}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="pill">{getUsername()}</span>
          <button className="btn" onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}>
            {theme === 'dark' ? 'Light mode' : 'Dark mode'}
          </button>
          <button
            className="btn ghost"
            onClick={() => {
              clearSession()
              setAuthed(false)
            }}
          >
            Sign out
          </button>
        </div>
      </aside>
      <main className="main">
        <div className="topbar">
          <div>
            <h2>{titles[view].title}</h2>
            <p>{titles[view].subtitle}</p>
          </div>
          <button className="btn" onClick={() => void refresh()}>
            Refresh
          </button>
        </div>
        {error ? <p className="error">{error}</p> : null}

        {view === 'overview' ? (
          <>
            <div className="kpi-grid">
              <Kpi label="Active sessions" value={kpis.active_sessions == null ? '—' : String(kpis.active_sessions)} />
              <Kpi label="Allowed queries" value={kpis.allowed_queries == null ? '—' : String(kpis.allowed_queries)} />
              <Kpi label="Blocked queries" value={kpis.blocked_queries == null ? '—' : String(kpis.blocked_queries)} />
              <Kpi label="Default k" value={kpis.default_k == null ? '—' : String(kpis.default_k)} />
            </div>
            <section className="card stack quickstart">
              <div className="row spread">
                <div>
                  <h3>Connect a warehouse</h3>
                  <p className="muted">
                    Test a read-only PostgreSQL or Snowflake connection, scan schemas, and review Safe Harbor tags without editing YAML.
                    Active source: {String((datasource?.active as Json | undefined)?.name || 'example default')}
                    {(datasource?.active as Json | undefined)?.kind
                      ? ` · ${String((datasource?.active as Json).kind)}`
                      : ''}
                    {(datasource?.active as Json | undefined)?.database
                      ? ` · ${String((datasource?.active as Json).database)}`
                      : ''}
                    {datasource?.dialect ? ` · dialect ${String(datasource.dialect)}` : ''}
                  </p>
                </div>
                <button className="btn primary" onClick={() => setView('datasource')}>
                  Open Data Source
                </button>
              </div>
            </section>
            <div className="grid-2">
              <section className="card">
                <h3>Active Mode 2 sessions</h3>
                <ResultTable rows={sessions} />
              </section>
              <section className="card stack">
                <h3>Boundary</h3>
                <p className="muted">
                  Agents see aggregates or tokens. Exact names, IDs, and dates stay in the vault until a human
                  decodes them here.
                </p>
                <div className="pill">Adapter: {String(kpis.adapter ?? 'duckdb')}</div>
                <div className="pill">Audit chain: {chainValid ? 'valid' : 'broken'}</div>
              </section>
            </div>
          </>
        ) : null}

        {view === 'decode' ? (
          <div className="decode-stack">
            <section className="card stack">
              <div>
                <label>Session ID</label>
                <input value={sessionId} onChange={(e) => setSessionId(e.target.value)} placeholder="sess_…" />
              </div>
              <div>
                <label>Paste agent output containing {tokenHint} tokens</label>
                <textarea value={paste} onChange={(e) => setPaste(e.target.value)} />
              </div>
              {sessionId ? (
                <div className="row">
                  <button
                    className="btn"
                    onClick={() => {
                      const url = `${window.location.origin}/decode?session=${encodeURIComponent(sessionId)}`
                      void copyText(url).then(() => setCopied('decode-link'))
                    }}
                  >
                    Copy decode link
                  </button>
                  <a className="btn" href={`/decode?session=${encodeURIComponent(sessionId)}`}>
                    Open decoded view
                  </a>
                  {copied === 'decode-link' ? <span className="ok">Copied</span> : null}
                </div>
              ) : null}
              <div className="row">
                <button className="btn primary" onClick={() => void runDecode()}>
                  Decode
                </button>
                <button
                  className="btn"
                  onClick={() =>
                    void api.exportFile(
                      { session_id: sessionId, text: paste, rows: asRows(decoded?.decoded_rows) },
                      'csv',
                    )
                  }
                >
                  Export CSV
                </button>
                <button
                  className="btn"
                  onClick={() =>
                    void api.exportFile(
                      { session_id: sessionId, text: paste, rows: asRows(decoded?.decoded_rows) },
                      'xlsx',
                    )
                  }
                >
                  Export Excel
                </button>
              </div>
              {decoded?.decoded_text ? <pre className="mono">{String(decoded.decoded_text)}</pre> : null}
            </section>
            <section className="card">
              <h3>Decoded rows</h3>
              {Array.isArray(decoded?.human_only_columns) && (decoded?.human_only_columns as unknown[]).length ? (
                <p className="legend muted">
                  <span className="badge human-only">human-only</span>
                  Columns attached after decode. The agent never saw these values.
                </p>
              ) : null}
              {Array.isArray((decoded?.enrichment as Json | undefined)?.warnings)
                ? ((decoded?.enrichment as Json).warnings as unknown[]).map((warning) => (
                    <p key={String(warning)} className="muted">{String(warning)}</p>
                  ))
                : null}
              <ResultTable
                rows={asRows(decoded?.decoded_rows)}
                humanOnlyColumns={
                  Array.isArray(decoded?.human_only_columns)
                    ? (decoded?.human_only_columns as unknown[]).map(String)
                    : []
                }
              />
              <h3>Sessions</h3>
              <div className="stack">
                {sessions.map((session) => (
                  <div key={String(session.session_id)} className="row">
                    <button
                      className="btn"
                      onClick={() => {
                        const id = String(session.session_id)
                        setSessionId(id)
                        writeDecodePath(id)
                        void api.decode({ session_id: id }).then(setDecoded).catch((err) => {
                          setError(err instanceof Error ? err.message : 'Decode failed')
                        })
                      }}
                    >
                      {String(session.session_id)} · {String(session.token_count)} tokens
                    </button>
                    <button
                      className="btn"
                      onClick={() => {
                        const url = `${window.location.origin}/decode?session=${encodeURIComponent(String(session.session_id))}`
                        void copyText(url).then(() => setCopied(String(session.session_id)))
                      }}
                    >
                      Copy decode link
                    </button>
                    {copied === String(session.session_id) ? <span className="ok">Copied</span> : null}
                  </div>
                ))}
              </div>
            </section>
          </div>
        ) : null}

        {view === 'playground' ? (
          <div className="grid-2">
            <section className="card stack">
              <div className="row">
                <select value={mode} onChange={(e) => {
                  const next = e.target.value as 'mode1' | 'mode2'
                  setMode(next)
                  const tables = Array.isArray(schema?.tables) ? (schema?.tables as PolicyTable[]) : []
                  const quoted = schema?.quoted_identifiers !== false
                  const table = tables.find((item) => item.phi && (next === 'mode1' ? item.mode1 : item.mode2))
                  if (table) setSql(next === 'mode1' ? sampleMode1(table, quoted) : sampleMode2(table, quoted))
                }}>
                  <option value="mode1">Mode 1 · aggregate</option>
                  <option value="mode2">Mode 2 · tokenized</option>
                </select>
                <select value={dialect} onChange={(e) => setDialect(e.target.value)}>
                  <option value="postgres">postgres</option>
                  <option value="tsql">tsql</option>
                  <option value="snowflake">snowflake</option>
                </select>
              </div>
              <textarea value={sql} onChange={(e) => setSql(e.target.value)} />
              <button className="btn primary" onClick={() => void runPlayground()}>
                Run query
              </button>
              {playResult?.reason ? <p className="muted">{String(playResult.reason)}</p> : null}
            </section>
            <section className="card">
              <h3>Result</h3>
              {playResult?.session_id ? <p className="mono">session_id: {String(playResult.session_id)}</p> : null}
              {playResult?.decode_session_id ? (
                <p className="mono">decode_session_id: {String(playResult.decode_session_id)}</p>
              ) : null}
              {playResult?.decode_url ? (
                <div className="stack">
                  <p className="mono decode-link">
                    decode_url:{' '}
                    <a className="decode-url" href={String(playResult.decode_url)}>{String(playResult.decode_url)}</a>
                  </p>
                  <div className="row">
                    <button
                      className="btn"
                      onClick={() => {
                        void copyText(String(playResult.decode_url)).then(() => setCopied('play-decode'))
                      }}
                    >
                      Copy decode link
                    </button>
                    <a
                      className="btn"
                      href={(() => {
                        try {
                          const parsed = new URL(String(playResult.decode_url))
                          return `${parsed.pathname}${parsed.search}`
                        } catch {
                          return String(playResult.decode_url)
                        }
                      })()}
                    >
                      Open decoded view
                    </a>
                    {copied === 'play-decode' ? <span className="ok">Copied</span> : null}
                  </div>
                </div>
              ) : null}
              <ResultTable rows={asRows(playResult?.rows)} />
            </section>
          </div>
        ) : null}

        {view === 'connect' ? <ConnectAgent info={connectInfo} /> : null}

        {view === 'datasource' ? (
          <DataSourceConsole
            onError={setError}
            onReview={() => {
              setClassificationTab('needs_review')
              setView('classification')
              void refresh()
            }}
            onScan={() => {
              setView('classification')
              void refresh()
            }}
          />
        ) : null}

        {view === 'classification' ? (
          <ClassificationConsole onError={setError} initialTab={classificationTab} />
        ) : null}

        {view === 'audit' ? (
          <section className="card">
            <p className={chainValid ? 'ok' : 'error'}>Hash chain {chainValid ? 'verified' : 'FAILED'}</p>
            <ResultTable rows={audit} />
          </section>
        ) : null}
      </main>
    </div>
  )
}

function Kpi({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="card kpi">
      <div className="label">{label}</div>
      <div className="value">{value == null ? '—' : String(value)}</div>
    </div>
  )
}
