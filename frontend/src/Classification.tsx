import { useEffect, useMemo, useState } from 'react'
import { api, type Json } from './api'

type Identifier = {
  id: number
  code: string
  label: string
  description: string
  default_action: string
}

type ActionInfo = { label: string; description: string }

type ColumnRow = {
  table: string
  column: string
  hipaa: boolean
  safe_harbor: number | null
  action: string
  status: string
  confidence: number
  source: string
  rationale: string
  risk_class?: string
  notes?: string | null
  sql_type?: string | null
  reviewed_by?: string | null
  attach_on_human_decode?: boolean
  table_status?: string
  schema?: string
  qualified_table?: string
}

type TableRow = {
  key: string
  database: string
  schema: string
  table: string
  qualified: string
  column_count: number
  phi_flagged: number
  needs_review: number
  approved: number
  status: string
  reason?: string | null
  restorable?: boolean
}

type Tab = 'needs_review' | 'all' | 'phi' | 'approved'
type ConfirmKind = 'ignore' | 'include' | 'block_selected' | 'block_table' | 'block_remaining'

const TABS: Array<[Tab, string]> = [
  ['needs_review', 'Needs Review'],
  ['all', 'All Columns'],
  ['phi', 'PHI Only'],
  ['approved', 'Non-PHI / Approved'],
]

function rowKey(row: ColumnRow) {
  return `${row.table}.${row.column}`
}

export function ClassificationConsole({
  onError,
  initialTab = 'needs_review',
}: {
  onError: (message: string) => void
  initialTab?: Tab
}) {
  const [inventory, setInventory] = useState<Json | null>(null)
  const [identifiers, setIdentifiers] = useState<Identifier[]>([])
  const [actions, setActions] = useState<Record<string, ActionInfo>>({})
  const [tab, setTab] = useState<Tab>(initialTab)
  const [busy, setBusy] = useState(false)
  const [sample, setSample] = useState(false)
  const [selected, setSelected] = useState<ColumnRow | null>(null)
  const [exportPayload, setExportPayload] = useState<Json | null>(null)
  const [notice, setNotice] = useState('')
  const [tableFilter, setTableFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [hideIgnored, setHideIgnored] = useState(true)
  const [checked, setChecked] = useState<Record<string, boolean>>({})
  const [confirm, setConfirm] = useState<{ kind: ConfirmKind; table?: TableRow } | null>(null)
  const [undoPrevious, setUndoPrevious] = useState<Json[] | null>(null)

  const tables = useMemo(() => {
    return Array.isArray(inventory?.tables) ? (inventory?.tables as TableRow[]) : []
  }, [inventory])

  const columns = useMemo(() => {
    const rows = Array.isArray(inventory?.columns) ? (inventory?.columns as ColumnRow[]) : []
    const query = search.trim().toLowerCase()
    return rows.filter((row) => {
      const ignored = row.table_status === 'ignored'
      if (hideIgnored && ignored) return false
      if (tableFilter !== 'all' && row.table !== tableFilter && row.qualified_table !== tableFilter) return false
      if (query && !`${row.table} ${row.column} ${row.qualified_table || ''}`.toLowerCase().includes(query)) return false
      if (tab === 'needs_review') return row.status === 'needs_review' || row.status === 'unclassified'
      if (tab === 'phi') return row.hipaa
      if (tab === 'approved') return row.status === 'approved' && !row.hipaa
      return true
    })
  }, [inventory, tab, tableFilter, search, hideIgnored])

  const visibleKeys = columns.map(rowKey)
  const selectedVisible = visibleKeys.filter((key) => checked[key])
  const allVisibleChecked = visibleKeys.length > 0 && selectedVisible.length === visibleKeys.length
  const filteredTable = tables.find((item) => item.table === tableFilter || item.qualified === tableFilter)
  const kpis = (inventory?.kpis || {}) as Json
  const unsaved = Boolean(inventory?.unsaved_changes)

  async function load() {
    const [inv, catalog] = await Promise.all([api.classificationInventory(), api.classificationIdentifiers()])
    setInventory(inv)
    setIdentifiers(Array.isArray(catalog.identifiers) ? (catalog.identifiers as Identifier[]) : [])
    setActions((catalog.handling_actions || {}) as Record<string, ActionInfo>)
  }

  useEffect(() => {
    void load().catch((err) => onError(err instanceof Error ? err.message : 'Failed to load classifications'))
  }, [])

  async function run(task: () => Promise<void>) {
    setBusy(true)
    setNotice('')
    onError('')
    try {
      await task()
      await load()
    } catch (err) {
      onError(err instanceof Error ? err.message : 'Classification request failed')
    } finally {
      setBusy(false)
    }
  }

  function toggleAllVisible() {
    setChecked((current) => {
      const next = { ...current }
      if (allVisibleChecked) {
        for (const key of visibleKeys) delete next[key]
      } else {
        for (const key of visibleKeys) next[key] = true
      }
      return next
    })
  }

  async function applyConfirm() {
    if (!confirm) return
    const pending = confirm
    setConfirm(null)
    if (pending.kind === 'ignore' && pending.table) {
      await run(async () => {
        await api.classificationTableStatus({
          table: pending.table?.table,
          status: 'ignored',
          reason: `Ignored ${pending.table?.qualified} from Schema & Classification.`,
        })
        setNotice(`Ignored ${pending.table?.qualified}. Preview YAML diff, then Save policy to persist.`)
      })
      return
    }
    if (pending.kind === 'include' && pending.table) {
      await run(async () => {
        await api.classificationTableStatus({ table: pending.table?.table, status: 'included' })
        setNotice(`Included ${pending.table?.qualified}. Preview YAML diff, then Save policy to persist.`)
      })
      return
    }
    if (pending.kind === 'block_selected') {
      await run(async () => {
        const items = columns.filter((row) => checked[rowKey(row)]).map((row) => ({ table: row.table, column: row.column }))
        const result = await api.classificationBlock({ items })
        setUndoPrevious(Array.isArray(result.previous) ? (result.previous as Json[]) : [])
        setChecked({})
        setNotice(`Blocked ${String(result.count)} selected columns. They stay approved as blocked.`)
      })
      return
    }
    if ((pending.kind === 'block_table' || pending.kind === 'block_remaining') && (pending.table || filteredTable)) {
      const table = pending.table || filteredTable
      await run(async () => {
        const result = await api.classificationBlock({
          table: table?.table,
          remaining_unapproved: pending.kind === 'block_remaining',
        })
        setUndoPrevious(Array.isArray(result.previous) ? (result.previous as Json[]) : [])
        setNotice(
          pending.kind === 'block_remaining'
            ? `Blocked remaining unapproved columns on ${table?.qualified}.`
            : `Blocked every column on ${table?.qualified}.`,
        )
      })
    }
  }

  const selectedIdent = identifiers.find((item) => item.id === selected?.safe_harbor)

  return (
    <div className="stack">
      <div className="kpi-grid kpi-grid-5">
        <Kpi label="Included columns" value={kpis.total_columns} />
        <Kpi label="PHI flagged" value={kpis.phi_flagged} />
        <Kpi label="Needs review" value={kpis.needs_review} />
        <Kpi label="Approved" value={kpis.approved_pct == null ? '—' : `${kpis.approved_pct}%`} />
        <Kpi label="Ignored tables" value={kpis.ignored_tables ?? 0} />
      </div>

      <section className="card stack">
        <div className="row">
          <button className="btn primary" disabled={busy} onClick={() => void run(async () => {
            const result = await api.classificationScan(sample)
            setNotice(`Scan complete · ${String((result.scan as Json)?.added_columns ?? 0)} new columns`)
          })}>
            {busy ? 'Working…' : 'Scan schema'}
          </button>
          <label className="check">
            <input type="checkbox" checked={sample} onChange={(e) => setSample(e.target.checked)} />
            Bounded in-VPC pattern sampling
          </label>
          <button className="btn" disabled={busy} onClick={() => void run(async () => {
            const result = await api.classificationApprove({ high_confidence: true, threshold: 0.85 })
            setNotice(`Approved ${String(result.count)} high-confidence suggestions`)
          })}>
            Bulk-approve high confidence
          </button>
          <button className="btn" disabled={busy} onClick={() => void run(async () => {
            setExportPayload(await api.classificationExport())
          })}>
            Preview YAML diff
          </button>
          <button className="btn" disabled={busy} onClick={() => void run(async () => {
            const result = await api.classificationApply()
            setExportPayload(result)
            setNotice('Policy saved and reloaded')
          })}>
            Save policy
          </button>
        </div>
        <p className="muted">
          Automation-first review: scan the active database schema, keep human-approved tags, and only
          touch new or uncertain columns. Unclassified and needs-review fields stay blocked in Mode 1 and Mode 2.
          Optional sampling never returns or logs raw values. Ignored tables stay in denied_objects and remain
          fail-closed until a reviewer includes them again.
        </p>
        {unsaved ? (
          <p className="warn">
            Table include/ignore or classification edits have pending unsaved changes. Preview YAML diff, then
            Save policy so Mode 1, Mode 2, and MCP list_allowed_schemas reload the live policy.
          </p>
        ) : null}
        {notice ? <p className="ok">{notice}</p> : null}
        {inventory?.writable === false ? (
          <p className="muted">Mounted policy file is read-only. Export the YAML diff and apply it through change control.</p>
        ) : null}
      </section>

      {confirm ? (
        <section className="card stack confirm-bar">
          <p>
            {confirm.kind === 'ignore'
              ? `Ignore ${confirm.table?.qualified}? Agents will lose access after Save policy. Column review work is preserved.`
              : null}
            {confirm.kind === 'include'
              ? `Include ${confirm.table?.qualified}? Prior column classifications will be restored.`
              : null}
            {confirm.kind === 'block_selected'
              ? `Block ${selectedVisible.length} selected columns? They will be marked approved as blocked and leave Needs Review.`
              : null}
            {confirm.kind === 'block_table'
              ? `Block every column on ${confirm.table?.qualified}? Each column is marked approved as blocked.`
              : null}
            {confirm.kind === 'block_remaining'
              ? `Block remaining unapproved columns on ${filteredTable?.qualified}? Approved columns stay unchanged.`
              : null}
          </p>
          <div className="row">
            <button className="btn primary" disabled={busy} onClick={() => void applyConfirm()}>
              Confirm
            </button>
            <button className="btn ghost" disabled={busy} onClick={() => setConfirm(null)}>
              Cancel
            </button>
          </div>
        </section>
      ) : null}

      <section className="card stack">
        <div className="row spread">
          <h3>Tables</h3>
          <span className="pill">{tables.length} discovered</span>
        </div>
        <p className="muted">
          Include keeps a table on the allowlist. Ignore adds it to denied_objects, removes it from allowed_tables,
          and preserves column review work so Include table can restore it later.
        </p>
        <div className="table-wrap tables-panel classification-table">
          <table>
            <thead>
              <tr>
                <th>Table</th>
                <th>Columns</th>
                <th>PHI</th>
                <th>Needs review</th>
                <th>Approved</th>
                <th>Status</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {tables.map((row) => (
                <tr key={row.qualified || row.table}>
                  <td className="mono">{row.qualified || `${row.schema}.${row.table}`}</td>
                  <td>{row.column_count}</td>
                  <td>{row.phi_flagged}</td>
                  <td>{row.needs_review}</td>
                  <td>{row.approved}</td>
                  <td>
                    <span className={`badge ${row.status === 'ignored' ? 'ignored' : 'approved'}`}>
                      {row.status === 'ignored' ? 'Ignored' : 'Included'}
                    </span>
                  </td>
                  <td>
                    <div className="row">
                      <button
                        className="btn"
                        onClick={() => {
                          setTableFilter(row.table)
                          setTab('all')
                        }}
                      >
                        View columns
                      </button>
                      {row.status === 'ignored' && row.restorable ? (
                        <button className="btn" disabled={busy} onClick={() => setConfirm({ kind: 'include', table: row })}>
                          Include table
                        </button>
                      ) : row.status === 'ignored' ? (
                        <span className="muted">Denied in policy</span>
                      ) : (
                        <button className="btn" disabled={busy} onClick={() => setConfirm({ kind: 'ignore', table: row })}>
                          Ignore table
                        </button>
                      )}
                      {row.status !== 'ignored' ? (
                        <button className="btn" disabled={busy} onClick={() => setConfirm({ kind: 'block_table', table: row })}>
                          Block all in table
                        </button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!tables.length ? <p className="muted">No tables in the classification inventory yet. Scan schema to discover them.</p> : null}
        </div>
      </section>

      <div className="tabs">
        {TABS.map(([id, label]) => (
          <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>

      <section className="card stack">
        <div className="filter-bar">
          <div>
            <label htmlFor="table-filter">Table</label>
            <select id="table-filter" value={tableFilter} onChange={(e) => setTableFilter(e.target.value)}>
              <option value="all">All tables</option>
              {tables.map((row) => (
                <option key={row.qualified || row.table} value={row.table}>
                  {row.qualified || row.table}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="column-search">Search columns</label>
            <input
              id="column-search"
              value={search}
              placeholder="Filter by table or column name"
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>
          <label className="check hide-ignored">
            <input type="checkbox" checked={hideIgnored} onChange={(e) => setHideIgnored(e.target.checked)} />
            Hide ignored tables
          </label>
        </div>
        <div className="row">
          <button
            className="btn"
            disabled={busy || selectedVisible.length === 0}
            onClick={() => setConfirm({ kind: 'block_selected' })}
          >
            Block selected
          </button>
          {filteredTable && filteredTable.status !== 'ignored' ? (
            <>
              <button className="btn" disabled={busy} onClick={() => setConfirm({ kind: 'block_remaining', table: filteredTable })}>
                Block remaining unapproved
              </button>
              <button className="btn" disabled={busy} onClick={() => setConfirm({ kind: 'block_table', table: filteredTable })}>
                Block all in table
              </button>
            </>
          ) : null}
          {undoPrevious?.length ? (
            <button
              className="btn ghost"
              disabled={busy}
              onClick={() =>
                void run(async () => {
                  const result = await api.classificationBlockUndo(undoPrevious)
                  setUndoPrevious(null)
                  setNotice(`Restored ${String(result.count)} columns`)
                })
              }
            >
              Undo last block
            </button>
          ) : null}
        </div>
        <h3>{TABS.find(([id]) => id === tab)?.[1]}</h3>
        <div className="table-wrap tall classification-table">
          <table>
            <thead>
              <tr>
                <th>
                  <input
                    type="checkbox"
                    checked={allVisibleChecked}
                    onChange={toggleAllVisible}
                    aria-label="Select all visible columns"
                  />
                </th>
                <th>Table</th>
                <th>Column</th>
                <th>PHI</th>
                <th>Safe Harbor</th>
                <th>Action</th>
                <th>Conf.</th>
                <th>Source</th>
                <th>Status</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {columns.map((row) => (
                <tr key={rowKey(row)} className={selected?.column === row.column && selected.table === row.table ? 'selected' : ''}>
                  <td>
                    <input
                      type="checkbox"
                      checked={Boolean(checked[rowKey(row)])}
                      disabled={row.table_status === 'ignored'}
                      onChange={(e) => setChecked((current) => ({ ...current, [rowKey(row)]: e.target.checked }))}
                      aria-label={`Select ${row.table}.${row.column}`}
                    />
                  </td>
                  <td className="mono">{row.qualified_table || row.table}</td>
                  <td className="mono">{row.column}</td>
                  <td>{row.hipaa ? 'yes' : 'no'}</td>
                  <td>{row.safe_harbor ?? '—'}</td>
                  <td>{row.action}</td>
                  <td>{Math.round((row.confidence || 0) * 100)}%</td>
                  <td>{row.source}</td>
                  <td>
                    <span className={`badge ${row.status}`}>{row.status}</span>
                    {row.table_status === 'ignored' ? <span className="badge ignored">Ignored</span> : null}
                  </td>
                  <td>
                    <button className="btn" onClick={() => setSelected(row)} disabled={row.table_status === 'ignored'}>
                      Review
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {!columns.length ? <p className="muted">No columns in this view.</p> : null}
        </div>
      </section>

      {selected ? (
        <div className="drawer-backdrop" onClick={() => setSelected(null)}>
          <aside className="drawer card" onClick={(event) => event.stopPropagation()}>
            <div className="drawer-body stack">
              <div className="row spread">
                <h3>Exception review</h3>
                <button className="btn ghost" onClick={() => setSelected(null)}>Close</button>
              </div>
              <p className="mono">{selected.table}.{selected.column}</p>
              <p className="muted">{selected.rationale}</p>
              <p className="muted">SQL type: {selected.sql_type || 'unknown'} · risk: {selected.risk_class || 'n/a'}</p>
              <label className="check">
                <input
                  type="checkbox"
                  checked={selected.hipaa}
                  onChange={(e) => setSelected({ ...selected, hipaa: e.target.checked })}
                />
                HIPAA / PHI
              </label>
              <div>
                <label>Safe Harbor identifier</label>
                <select
                  value={selected.safe_harbor ?? ''}
                  onChange={(e) =>
                    setSelected({
                      ...selected,
                      safe_harbor: e.target.value ? Number(e.target.value) : null,
                    })
                  }
                >
                  <option value="">None</option>
                  {identifiers.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.id}. {item.label}
                    </option>
                  ))}
                </select>
                {selectedIdent ? <p className="muted">{selectedIdent.description}</p> : null}
              </div>
              <div>
                <label>Handling action</label>
                <select
                  value={selected.action}
                  onChange={(e) => setSelected({ ...selected, action: e.target.value })}
                >
                  {Object.entries(actions).map(([key, info]) => (
                    <option key={key} value={key}>
                      {info.label}
                    </option>
                  ))}
                </select>
                {actions[selected.action] ? <p className="muted">{actions[selected.action].description}</p> : null}
              </div>
              <label className="check">
                <input
                  type="checkbox"
                  checked={Boolean(selected.attach_on_human_decode)}
                  onChange={(e) => setSelected({ ...selected, attach_on_human_decode: e.target.checked })}
                />
                Attach on human decode
              </label>
              <p className="muted">
                Agents cannot select, filter, or see this column. After an audited human decode, the gateway
                re-fetches it by entity key and attaches it for staff review.
              </p>
              <div>
                <label>Reviewer notes</label>
                <textarea
                  className="notes"
                  value={selected.notes || ''}
                  onChange={(e) => setSelected({ ...selected, notes: e.target.value })}
                />
              </div>
            </div>
            <div className="row drawer-actions">
              <button
                className="btn"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    await api.classificationUpdate(selected.table, selected.column, {
                      hipaa: selected.hipaa,
                      safe_harbor: selected.safe_harbor,
                      action: selected.action,
                      notes: selected.notes,
                      attach_on_human_decode: Boolean(selected.attach_on_human_decode),
                    })
                    setNotice(`Saved ${selected.table}.${selected.column}`)
                  })
                }
              >
                Save edits
              </button>
              <button
                className="btn primary"
                disabled={busy}
                onClick={() =>
                  void run(async () => {
                    await api.classificationUpdate(selected.table, selected.column, {
                      hipaa: selected.hipaa,
                      safe_harbor: selected.safe_harbor,
                      action: selected.action,
                      notes: selected.notes,
                      attach_on_human_decode: Boolean(selected.attach_on_human_decode),
                      approve: true,
                    })
                    setNotice(`Approved ${selected.table}.${selected.column}`)
                    setSelected(null)
                  })
                }
              >
                Approve column
              </button>
            </div>
          </aside>
        </div>
      ) : null}

      {exportPayload ? (
        <section className="card stack">
          <h3>Policy YAML diff</h3>
          <p className="muted">
            {exportPayload.writable ? 'Policy path is writable.' : 'Policy path is read-only; download the YAML to apply it.'}
          </p>
          <pre className="mono diff">{String(exportPayload.diff || exportPayload.yaml || '')}</pre>
        </section>
      ) : null}

      <section className="card">
        <h3>Safe Harbor 18 identifiers</h3>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>Identifier</th>
                <th>Default action</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {identifiers.map((item) => (
                <tr key={item.id}>
                  <td>{item.id}</td>
                  <td>{item.label}</td>
                  <td className="mono">{item.default_action}</td>
                  <td className="wrap">{item.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  )
}

function Kpi({ label, value }: { label: string; value: unknown }) {
  return (
    <div className="card kpi">
      <div className="label">{label}</div>
      <div className="value">{value == null ? '—' : String(value)}</div>
    </div>
  )
}
