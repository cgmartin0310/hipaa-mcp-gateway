import { useEffect, useMemo, useState } from 'react'
import { api, type Json } from './api'

type SchemaInfo = { schema: string; table_count: number }

type Probe = {
  ok?: boolean
  postgres_version?: string
  is_readonly?: boolean
  privilege_warning?: string | null
  schemas?: SchemaInfo[]
  session_read_only?: boolean
}

type Step = 1 | 2 | 3

export function DataSourceConsole({
  onError,
  onReview,
}: {
  onError: (message: string) => void
  onReview: () => void
}) {
  const [status, setStatus] = useState<Json | null>(null)
  const [step, setStep] = useState<Step>(1)
  const [mode, setMode] = useState<'fields' | 'url'>('fields')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [probe, setProbe] = useState<Probe | null>(null)
  const [sql, setSql] = useState('')
  const [showSql, setShowSql] = useState(false)
  const [sample, setSample] = useState(false)
  const [selectedSchemas, setSelectedSchemas] = useState<string[]>([])
  const [form, setForm] = useState({
    name: '',
    host: 'localhost',
    port: '5432',
    database: '',
    username: '',
    password: '',
    sslmode: 'prefer',
    dsn: '',
  })

  const active = (status?.active || {}) as Json
  const saved = Array.isArray(status?.saved) ? (status?.saved as Json[]) : []
  const schemas = probe?.schemas || []

  const payload = useMemo(() => {
    if (mode === 'url') {
      return { dsn: form.dsn, name: form.name || undefined }
    }
    return {
      name: form.name || form.database,
      host: form.host,
      port: Number(form.port || 5432),
      database: form.database,
      username: form.username,
      password: form.password,
      sslmode: form.sslmode,
    }
  }, [form, mode])

  async function load() {
    const data = await api.datasource()
    setStatus(data)
  }

  useEffect(() => {
    void load().catch((err) => onError(err instanceof Error ? err.message : 'Failed to load data source'))
  }, [])

  async function run(task: () => Promise<void>) {
    setBusy(true)
    setNotice('')
    onError('')
    try {
      await task()
      await load()
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Data source request failed')
    } finally {
      setBusy(false)
    }
  }

  function toggleSchema(name: string) {
    setSelectedSchemas((current) =>
      current.includes(name) ? current.filter((item) => item !== name) : [...current, name],
    )
  }

  return (
    <div className="stack">
      <div className="kpi-grid">
        <div className="card kpi">
          <div className="label">Active source</div>
          <div className="value value-sm">{String(active.name || '—')}</div>
        </div>
        <div className="card kpi">
          <div className="label">Database</div>
          <div className="value value-sm">{String(active.database || '—')}</div>
        </div>
        <div className="card kpi">
          <div className="label">Host</div>
          <div className="value value-sm">{active.host ? `${active.host}:${active.port}` : '—'}</div>
        </div>
        <div className="card kpi">
          <div className="label">Privilege</div>
          <div className="value value-sm">{active.is_readonly ? 'Read-only' : 'Review grants'}</div>
        </div>
      </div>

      <section className="card stack">
        <div className="row spread">
          <div>
            <h3>Currently connected</h3>
            <p className="muted">
              {status?.using_default
                ? 'Using the example fixture or POSTGRES_DSN from the environment.'
                : `Saved connection ${String(active.username || '')}@${String(active.database || '')}. Passwords stay encrypted at rest.`}
            </p>
          </div>
          <button className="btn" disabled={busy || Boolean(status?.using_default)} onClick={() => void run(async () => {
            await api.datasourceDefault()
            setNotice('Switched back to the example / default data source.')
            setStep(1)
            setProbe(null)
          })}>
            Use example / default source
          </button>
        </div>
        {saved.length ? (
          <div className="stack">
            {saved.map((item) => (
              <div key={String(item.id)} className="row spread saved-row">
                <div>
                  <strong>{String(item.name)}</strong>
                  <p className="muted mono">
                    {String(item.username)}@{String(item.host)}:{String(item.port)}/{String(item.database)}
                    {item.is_active ? ' · active' : ''}
                  </p>
                </div>
                <div className="row">
                  <button className="btn" disabled={busy || Boolean(item.is_active)} onClick={() => void run(async () => {
                    await api.datasourceActivateSaved(String(item.id))
                    setNotice(`Activated ${String(item.name)}`)
                  })}>
                    Activate
                  </button>
                  <button className="btn ghost" disabled={busy} onClick={() => void run(async () => {
                    await api.datasourceDelete(String(item.id))
                    setNotice(`Removed ${String(item.name)}`)
                  })}>
                    Remove
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <p className="muted">No saved connections yet. Test a database below to get started.</p>
        )}
      </section>

      <div className="steps">
        {([
          [1, 'Connect'],
          [2, 'Pick schemas & scan'],
          [3, 'Review & go live'],
        ] as Array<[Step, string]>).map(([id, label]) => (
          <button key={id} className={step === id ? 'active' : ''} onClick={() => setStep(id)}>
            <span>{id}</span>
            {label}
          </button>
        ))}
      </div>

      {step === 1 ? (
        <section className="card stack">
          <div className="row">
            <button className={mode === 'fields' ? 'btn primary' : 'btn'} onClick={() => setMode('fields')}>
              Structured fields
            </button>
            <button className={mode === 'url' ? 'btn primary' : 'btn'} onClick={() => setMode('url')}>
              Paste Postgres URL
            </button>
          </div>
          {mode === 'fields' ? (
            <div className="form-grid">
              <div>
                <label>Display name</label>
                <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="Clinic replica" />
              </div>
              <div>
                <label>Host</label>
                <input value={form.host} onChange={(e) => setForm({ ...form, host: e.target.value })} />
              </div>
              <div>
                <label>Port</label>
                <input value={form.port} onChange={(e) => setForm({ ...form, port: e.target.value })} />
              </div>
              <div>
                <label>Database</label>
                <input value={form.database} onChange={(e) => setForm({ ...form, database: e.target.value })} />
              </div>
              <div>
                <label>Username</label>
                <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} autoComplete="off" />
              </div>
              <div>
                <label>Password</label>
                <input type="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="new-password" />
              </div>
              <div>
                <label>SSL mode</label>
                <select value={form.sslmode} onChange={(e) => setForm({ ...form, sslmode: e.target.value })}>
                  <option value="disable">disable</option>
                  <option value="allow">allow</option>
                  <option value="prefer">prefer</option>
                  <option value="require">require</option>
                  <option value="verify-ca">verify-ca</option>
                  <option value="verify-full">verify-full</option>
                </select>
              </div>
            </div>
          ) : (
            <div>
              <label>Postgres URL</label>
              <input
                value={form.dsn}
                onChange={(e) => setForm({ ...form, dsn: e.target.value })}
                placeholder="postgresql://reader@db.internal:5432/warehouse"
                autoComplete="off"
              />
            </div>
          )}
          <div className="row">
            <button className="btn primary" disabled={busy} onClick={() => void run(async () => {
              const result = await api.datasourceTest(payload)
              setProbe(result as Probe)
              const discovered = Array.isArray(result.schemas) ? (result.schemas as SchemaInfo[]) : []
              setSelectedSchemas(discovered.filter((item) => item.table_count > 0).map((item) => item.schema))
              setNotice('Connection succeeded. Review the diagnostic card, then continue to schema selection.')
            })}>
              {busy ? 'Testing…' : 'Test connection'}
            </button>
            <button className="btn" disabled={busy} onClick={() => setShowSql((value) => !value)}>
              {showSql ? 'Hide read-only role SQL' : 'Show read-only role SQL'}
            </button>
          </div>
          {probe ? <DiagnosticCard probe={probe} /> : null}
          {probe ? (
            <button className="btn primary" onClick={() => setStep(2)}>
              Continue to schema selection
            </button>
          ) : null}
          {showSql ? (
            <div className="stack">
              <p className="muted">
                Copy this into your database change process. The password stays the placeholder
                `&lt;READONLY_PASSWORD&gt;` and is never generated or applied by the gateway.
              </p>
              <button className="btn" disabled={busy} onClick={() => void run(async () => {
                const database = mode === 'url' ? guessDatabase(form.dsn) : form.database
                const schemaList = selectedSchemas.length ? selectedSchemas : ['public']
                const result = await api.datasourceSql({
                  database,
                  schemas: schemaList,
                  role_name: 'gateway_reader',
                })
                setSql(String(result.sql || ''))
              })}>
                Generate SQL snippet
              </button>
              {sql ? <pre className="mono diff">{sql}</pre> : null}
            </div>
          ) : null}
        </section>
      ) : null}

      {step === 2 ? (
        <section className="card stack">
          {probe ? <DiagnosticCard probe={probe} /> : <p className="muted">Test a connection first so schemas can be listed.</p>}
          <h3>Schemas to scan</h3>
          <div className="schema-grid">
            {schemas.map((item) => (
              <label key={item.schema} className="check schema-card">
                <input
                  type="checkbox"
                  checked={selectedSchemas.includes(item.schema)}
                  onChange={() => toggleSchema(item.schema)}
                />
                <span>
                  <strong>{item.schema}</strong>
                  <em>{item.table_count} tables</em>
                </span>
              </label>
            ))}
          </div>
          {!schemas.length ? <p className="muted">No non-system schemas were returned.</p> : null}
          <label className="check">
            <input type="checkbox" checked={sample} onChange={(e) => setSample(e.target.checked)} />
            Optional bounded in-VPC pattern sampling (values never leave the gateway)
          </label>
          <div className="row">
            <button className="btn" onClick={() => setStep(1)}>Back</button>
            <button className="btn primary" disabled={busy || !selectedSchemas.length} onClick={() => void run(async () => {
              const result = await api.datasourceActivate({
                ...payload,
                schemas: selectedSchemas,
                sample_patterns: sample,
                scan: true,
              })
              setNotice(`Connected and scanned. ${String(result.needs_review ?? 0)} columns need review.`)
              setStep(3)
            })}>
              {busy ? 'Connecting…' : 'Save, connect & scan'}
            </button>
          </div>
        </section>
      ) : null}

      {step === 3 ? (
        <section className="card stack">
          <h3>Review discovered columns</h3>
          <p className="muted">
            New tables and columns stay fail-closed until a human approves them. Mode 1 and Mode 2
            will return POLICY_VIOLATION until that review is complete.
          </p>
          {notice ? <p className="ok">{notice}</p> : null}
          <div className="row">
            <button className="btn primary" onClick={onReview}>
              Open Needs Review queue
            </button>
            <button className="btn" onClick={() => setStep(1)}>Connect another database</button>
          </div>
        </section>
      ) : null}

      {notice && step !== 3 ? <p className="ok">{notice}</p> : null}
    </div>
  )
}

function DiagnosticCard({ probe }: { probe: Probe }) {
  return (
    <div className={`diag ${probe.is_readonly ? 'ok-border' : 'warn-border'}`}>
      <div className="row">
        <span className={`badge ${probe.is_readonly ? 'approved' : 'needs_review'}`}>
          {probe.is_readonly ? 'Read-only role' : 'Over-privileged role'}
        </span>
        {probe.session_read_only ? <span className="pill">Session read-only</span> : null}
      </div>
      <p className="muted">{probe.postgres_version || 'PostgreSQL version unavailable'}</p>
      {probe.privilege_warning ? <p className="error">{probe.privilege_warning}</p> : null}
      <div className="row">
        {(probe.schemas || []).map((item) => (
          <span key={item.schema} className="pill">
            {item.schema} · {item.table_count} tables
          </span>
        ))}
      </div>
    </div>
  )
}

function guessDatabase(dsn: string) {
  try {
    const parsed = new URL(dsn)
    return parsed.pathname.replace(/^\//, '') || 'postgres'
  } catch {
    return 'postgres'
  }
}
