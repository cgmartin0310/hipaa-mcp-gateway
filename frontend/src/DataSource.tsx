import { useEffect, useMemo, useState } from 'react'
import { api, type Json } from './api'

type SchemaInfo = { schema: string; table_count: number }
type SourceKind = 'postgres' | 'snowflake'
type SnowflakeAuth = 'key_pair' | 'pat'

type Probe = {
  ok?: boolean
  kind?: string
  postgres_version?: string
  snowflake_version?: string
  version?: string
  is_readonly?: boolean | null
  privilege_warning?: string | null
  privilege_advisory?: string | null
  schemas?: SchemaInfo[]
  session_read_only?: boolean
  session_read_only_supported?: boolean
  role?: string
  warehouse?: string
  database?: string
}

type Step = 1 | 2 | 3

const HIGH_PRIVILEGE_ROLES = new Set(['ACCOUNTADMIN', 'SECURITYADMIN', 'ORGADMIN', 'SYSADMIN', 'USERADMIN'])

export function DataSourceConsole({
  onError,
  onReview,
  onScan,
}: {
  onError: (message: string) => void
  onReview: () => void
  onScan: () => void
}) {
  const [status, setStatus] = useState<Json | null>(null)
  const [step, setStep] = useState<Step>(1)
  const [kind, setKind] = useState<SourceKind>('postgres')
  const [mode, setMode] = useState<'fields' | 'url'>('fields')
  const [authMethod, setAuthMethod] = useState<SnowflakeAuth>('key_pair')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [probe, setProbe] = useState<Probe | null>(null)
  const [activeProbe, setActiveProbe] = useState<Probe | null>(null)
  const [stepError, setStepError] = useState('')
  const [activeError, setActiveError] = useState('')
  const [sql, setSql] = useState('')
  const [showSql, setShowSql] = useState(false)
  const [copiedSql, setCopiedSql] = useState(false)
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
  const [snowflake, setSnowflake] = useState({
    name: '',
    account: '',
    user: '',
    role: '',
    warehouse: '',
    database: '',
    schema: '',
    private_key_pem: '',
    private_key_passphrase: '',
    token: '',
  })

  const active = (status?.active || {}) as Json
  const saved = Array.isArray(status?.saved) ? (status?.saved as Json[]) : []
  const schemas = probe?.schemas || []
  const activeKind = String(active.kind || status?.adapter || 'postgres')
  const showActiveHint = activeKind === 'snowflake' || Boolean(status?.using_default)

  const payload = useMemo(() => {
    if (kind === 'snowflake') {
      return {
        kind: 'snowflake',
        name: snowflake.name || snowflake.database,
        account: snowflake.account,
        user: snowflake.user,
        username: snowflake.user,
        role: snowflake.role,
        warehouse: snowflake.warehouse,
        database: snowflake.database,
        schema: snowflake.schema,
        auth_method: authMethod,
        private_key_pem: authMethod === 'key_pair' ? snowflake.private_key_pem : undefined,
        private_key_passphrase: authMethod === 'key_pair' ? snowflake.private_key_passphrase : undefined,
        token: authMethod === 'pat' ? snowflake.token : undefined,
      }
    }
    if (mode === 'url') {
      return { kind: 'postgres', dsn: form.dsn, name: form.name || undefined }
    }
    return {
      kind: 'postgres',
      name: form.name || form.database,
      host: form.host,
      port: Number(form.port || 5432),
      database: form.database,
      username: form.username,
      password: form.password,
      sslmode: form.sslmode,
    }
  }, [form, mode, kind, snowflake, authMethod])

  async function load() {
    const data = await api.datasource()
    setStatus(data)
  }

  useEffect(() => {
    void load().catch((err) => onError(err instanceof Error ? err.message : 'Failed to load data source'))
  }, [])

  async function run(task: () => Promise<void>, setLocalError?: (message: string) => void) {
    setBusy(true)
    setNotice('')
    setLocalError?.('')
    onError('')
    try {
      await task()
      await load()
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Data source request failed'
      onError(message)
      setLocalError?.(message)
    } finally {
      setBusy(false)
    }
  }

  function toggleSchema(name: string) {
    setSelectedSchemas((current) =>
      current.includes(name) ? current.filter((item) => item !== name) : [...current, name],
    )
  }

  function switchKind(next: SourceKind) {
    setKind(next)
    setProbe(null)
    setStepError('')
    setSql('')
    setShowSql(false)
    setCopiedSql(false)
    setStep(1)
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
          <div className="label">{activeKind === 'snowflake' ? 'Account' : 'Host'}</div>
          <div className="value value-sm">
            {activeKind === 'snowflake'
              ? String(active.account || active.host || '—')
              : active.host
                ? `${active.host}:${active.port}`
                : '—'}
          </div>
        </div>
        <div className="card kpi">
          <div className="label">Privilege</div>
          <div className="value value-sm">{privilegeSummary(active.is_readonly, active.role)}</div>
        </div>
      </div>

      <section className="card stack">
        <div className="row spread">
          <div>
            <h3>Currently connected</h3>
            <p className="muted">
              {status?.using_default
                ? 'Using the example fixture or the environment default source.'
                : activeKind === 'snowflake'
                  ? `Saved Snowflake connection ${String(active.username || active.user || '')}@${String(active.account || active.database || '')}. Secrets stay encrypted at rest.`
                  : `Saved connection ${String(active.username || '')}@${String(active.database || '')}. Passwords stay encrypted at rest.`}
            </p>
            {showActiveHint ? (
              <p className="muted">
                Step 1 is only for adding or switching to a different connection. It is not required to test or scan
                the source that is already active.
              </p>
            ) : null}
            <div className="row">
              <span className="badge kind">{activeKind}</span>
              {active.warehouse ? <span className="pill">Warehouse {String(active.warehouse)}</span> : null}
              {active.role ? <span className="pill">Role {String(active.role)}</span> : null}
              {activeKind === 'snowflake' && active.is_readonly !== true ? (
                <span className={`badge ${activePrivilegeBadge(active).className}`}>
                  {activePrivilegeBadge(active).label}
                </span>
              ) : null}
            </div>
          </div>
          <button className="btn" disabled={busy || Boolean(status?.using_default)} onClick={() => void run(async () => {
            await api.datasourceDefault()
            setNotice('Switched back to the example / default data source.')
            setStep(1)
            setProbe(null)
            setActiveProbe(null)
          })}>
            Use example / default source
          </button>
        </div>
        <div className="row">
          <button className="btn primary" disabled={busy} onClick={() => void run(async () => {
            const result = await api.datasourceTestActive()
            setActiveProbe(result as Probe)
            setNotice('Active connection test succeeded. Review the diagnostic card below.')
          }, setActiveError)}>
            {busy ? 'Testing…' : 'Test active connection'}
          </button>
          <button className="btn" disabled={busy} onClick={onScan}>
            Scan schema
          </button>
        </div>
        {activeError ? <p className="error">{activeError}</p> : null}
        {activeProbe ? <DiagnosticCard probe={activeProbe} /> : null}
        {saved.length ? (
          <div className="stack">
            {saved.map((item) => (
              <div key={String(item.id)} className="row spread saved-row">
                <div>
                  <strong>{String(item.name)}</strong>
                  <span className="badge kind">{String(item.kind || 'postgres')}</span>
                  <p className="muted mono">
                    {String(item.kind || 'postgres') === 'snowflake'
                      ? `${String(item.username || item.user)}@${String(item.account || item.host)}/${String(item.database)}${item.warehouse ? ` · ${String(item.warehouse)}` : ''}`
                      : `${String(item.username)}@${String(item.host)}:${String(item.port)}/${String(item.database)}`}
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
            <button className={kind === 'postgres' ? 'btn primary' : 'btn'} onClick={() => switchKind('postgres')}>
              PostgreSQL
            </button>
            <button className={kind === 'snowflake' ? 'btn primary' : 'btn'} onClick={() => switchKind('snowflake')}>
              Snowflake
            </button>
          </div>
          {kind === 'postgres' ? (
            <>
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
            </>
          ) : (
            <>
              <div className="form-grid">
                <div>
                  <label>Display name</label>
                  <input value={snowflake.name} onChange={(e) => setSnowflake({ ...snowflake, name: e.target.value })} placeholder="Analytics warehouse" />
                </div>
                <div>
                  <label>Account identifier</label>
                  <input value={snowflake.account} onChange={(e) => setSnowflake({ ...snowflake, account: e.target.value })} placeholder="xy12345.us-east-1" autoComplete="off" />
                  <p className="muted field-hint">
                    Include the region and cloud suffix, for example <span className="mono">xy12345.us-east-1</span> or{' '}
                    <span className="mono">xy12345.east-us-2.azure</span>. Bare account locators such as{' '}
                    <span className="mono">xy12345</span> return 404 from the Snowflake connector.
                  </p>
                </div>
                <div>
                  <label>User</label>
                  <input value={snowflake.user} onChange={(e) => setSnowflake({ ...snowflake, user: e.target.value })} placeholder="GATEWAY_SVC" autoComplete="off" />
                </div>
                <div>
                  <label>Role</label>
                  <input
                    value={snowflake.role}
                    onChange={(e) => setSnowflake({ ...snowflake, role: e.target.value })}
                    placeholder="GATEWAY_READONLY_ROLE"
                  />
                </div>
                <div>
                  <label>Warehouse</label>
                  <input
                    value={snowflake.warehouse}
                    onChange={(e) => setSnowflake({ ...snowflake, warehouse: e.target.value })}
                    placeholder="ANALYTICS_WH"
                  />
                </div>
                <div>
                  <label>Database</label>
                  <input
                    value={snowflake.database}
                    onChange={(e) => setSnowflake({ ...snowflake, database: e.target.value })}
                    placeholder="CLINIC_DW"
                  />
                </div>
                <div>
                  <label>Schema</label>
                  <input
                    value={snowflake.schema}
                    onChange={(e) => setSnowflake({ ...snowflake, schema: e.target.value })}
                    placeholder="PREP"
                  />
                </div>
              </div>
              <div className="row">
                <button className={authMethod === 'key_pair' ? 'btn primary' : 'btn'} onClick={() => setAuthMethod('key_pair')}>
                  RSA Key-Pair (recommended)
                </button>
                <button className={authMethod === 'pat' ? 'btn primary' : 'btn'} onClick={() => setAuthMethod('pat')}>
                  Programmatic Access Token (PAT)
                </button>
              </div>
              {authMethod === 'key_pair' ? (
                <div className="stack">
                  <div>
                    <label>Private key PEM</label>
                    <textarea
                      value={snowflake.private_key_pem}
                      onChange={(e) => setSnowflake({ ...snowflake, private_key_pem: e.target.value })}
                      placeholder="<RSA_PRIVATE_KEY_PEM>"
                      autoComplete="off"
                    />
                  </div>
                  <div>
                    <label>Private key passphrase (optional)</label>
                    <input
                      type="password"
                      value={snowflake.private_key_passphrase}
                      onChange={(e) => setSnowflake({ ...snowflake, private_key_passphrase: e.target.value })}
                      autoComplete="new-password"
                    />
                  </div>
                </div>
              ) : (
                <div>
                  <label>Programmatic access token</label>
                  <input
                    type="password"
                    value={snowflake.token}
                    onChange={(e) => setSnowflake({ ...snowflake, token: e.target.value })}
                    placeholder="<PAT_TOKEN>"
                    autoComplete="off"
                  />
                </div>
              )}
            </>
          )}
          <div className="row">
            <button className="btn primary" disabled={busy} onClick={() => void run(async () => {
              const result = await api.datasourceTest(payload)
              setProbe(result as Probe)
              const discovered = Array.isArray(result.schemas) ? (result.schemas as SchemaInfo[]) : []
              setSelectedSchemas(discovered.filter((item) => item.table_count > 0).map((item) => item.schema))
              setNotice('Connection succeeded. Review the diagnostic card, then continue to schema selection.')
            }, setStepError)}>
              {busy ? 'Testing…' : 'Test connection'}
            </button>
            <button className="btn" disabled={busy} onClick={() => setShowSql((value) => !value)}>
              {showSql ? 'Hide read-only role SQL' : 'Show read-only role SQL'}
            </button>
          </div>
          {stepError ? <p className="error">{stepError}</p> : null}
          {probe ? <DiagnosticCard probe={probe} /> : null}
          {probe ? (
            <button className="btn primary" onClick={() => setStep(2)}>
              Continue to schema selection
            </button>
          ) : null}
          {showSql ? (
            <div className="stack">
              <p className="muted">
                {kind === 'snowflake'
                  ? 'Copy this into your Snowflake change process. Review it with your administrator. The gateway never auto-executes grants and never generates a private key or PAT.'
                  : 'Copy this into your database change process. The password stays the placeholder `<READONLY_PASSWORD>` and is never generated or applied by the gateway.'}
              </p>
              <div className="row">
                <button className="btn" disabled={busy} onClick={() => void run(async () => {
                  if (kind === 'snowflake') {
                    const schemaList = selectedSchemas.length ? selectedSchemas : [snowflake.schema || 'PREP']
                    const result = await api.datasourceSql({
                      kind: 'snowflake',
                      database: snowflake.database,
                      schemas: schemaList,
                      role_name: snowflake.role || 'GATEWAY_READONLY_ROLE',
                      warehouse: snowflake.warehouse || 'ANALYTICS_WH',
                      svc_user: snowflake.user || 'GATEWAY_SVC',
                    })
                    setSql(String(result.sql || ''))
                    return
                  }
                  const database = mode === 'url' ? guessDatabase(form.dsn) : form.database
                  const schemaList = selectedSchemas.length ? selectedSchemas : ['public']
                  const result = await api.datasourceSql({
                    kind: 'postgres',
                    database,
                    schemas: schemaList,
                    role_name: 'gateway_reader',
                  })
                  setSql(String(result.sql || ''))
                })}>
                  Generate SQL snippet
                </button>
                {sql ? (
                  <button className="btn" onClick={() => void navigator.clipboard.writeText(sql).then(() => setCopiedSql(true))}>
                    Copy SQL
                  </button>
                ) : null}
                {copiedSql ? <span className="ok">Copied</span> : null}
              </div>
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

function isHighPrivilegeRole(role: unknown) {
  return HIGH_PRIVILEGE_ROLES.has(String(role || '').trim().toUpperCase())
}

function privilegeSummary(value: unknown, role?: unknown) {
  if (value === true) return 'Read-only'
  if (value === false) return isHighPrivilegeRole(role) ? 'High-privilege role' : 'Not read-only'
  return 'Unverified'
}

function activePrivilegeBadge(active: Json) {
  if (active.is_readonly === false) {
    return {
      className: 'needs_review',
      label: isHighPrivilegeRole(active.role) ? 'High-privilege role' : 'Not read-only',
    }
  }
  return { className: 'unverified', label: 'Unverified' }
}

function privilegeBadge(probe: Probe) {
  if (probe.is_readonly === true) {
    return { className: 'approved', label: 'Read-only role', border: 'ok-border' }
  }
  if (probe.is_readonly === false) {
    const highPrivilege = /high-privilege/i.test(String(probe.privilege_warning || '')) || isHighPrivilegeRole(probe.role)
    return {
      className: 'needs_review',
      label: highPrivilege ? 'High-privilege role' : 'Over-privileged role',
      border: 'warn-border',
    }
  }
  return { className: 'unverified', label: 'Unverified', border: 'warn-border' }
}

function DiagnosticCard({ probe }: { probe: Probe }) {
  const snowflake = probe.kind === 'snowflake'
  const badge = privilegeBadge(probe)
  return (
    <div className={`diag ${badge.border}`}>
      <div className="row">
        <span className={`badge ${badge.className}`}>
          {badge.label}
        </span>
        {probe.session_read_only ? <span className="pill">Session read-only</span> : null}
        {snowflake ? <span className="pill">No session read-only flag</span> : null}
        {probe.role ? <span className="pill">Role {probe.role}</span> : null}
        {probe.warehouse ? <span className="pill">Warehouse {probe.warehouse}</span> : null}
      </div>
      <p className="muted">
        {snowflake
          ? probe.snowflake_version || probe.version || 'Snowflake version unavailable'
          : probe.postgres_version || 'PostgreSQL version unavailable'}
      </p>
      {probe.privilege_advisory ? <p className="muted">{probe.privilege_advisory}</p> : null}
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
