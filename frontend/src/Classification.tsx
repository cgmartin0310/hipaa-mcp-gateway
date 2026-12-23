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
}

type Tab = 'needs_review' | 'all' | 'phi' | 'approved'

const TABS: Array<[Tab, string]> = [
  ['needs_review', 'Needs Review'],
  ['all', 'All Columns'],
  ['phi', 'PHI Only'],
  ['approved', 'Non-PHI / Approved'],
]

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

  const columns = useMemo(() => {
    const rows = Array.isArray(inventory?.columns) ? (inventory?.columns as ColumnRow[]) : []
    if (tab === 'needs_review') return rows.filter((row) => row.status === 'needs_review' || row.status === 'unclassified')
    if (tab === 'phi') return rows.filter((row) => row.hipaa)
    if (tab === 'approved') return rows.filter((row) => row.status === 'approved' && !row.hipaa)
    return rows
  }, [inventory, tab])

  const kpis = (inventory?.kpis || {}) as Json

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

  const selectedIdent = identifiers.find((item) => item.id === selected?.safe_harbor)

  return (
    <div className="stack">
      <div className="kpi-grid">
        <Kpi label="Total columns" value={kpis.total_columns} />
        <Kpi label="PHI flagged" value={kpis.phi_flagged} />
        <Kpi label="Needs review" value={kpis.needs_review} />
        <Kpi label="Approved" value={kpis.approved_pct == null ? '—' : `${kpis.approved_pct}%`} />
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
          Automation-first review: scan the live PostgreSQL schema, keep human-approved tags, and only
          touch new or uncertain columns. Unclassified and needs-review fields stay blocked in Mode 1 and Mode 2.
          Optional sampling never returns or logs raw values.
        </p>
        {notice ? <p className="ok">{notice}</p> : null}
        {inventory?.writable === false ? (
          <p className="muted">Mounted policy file is read-only. Export the YAML diff and apply it through change control.</p>
        ) : null}
      </section>

      <div className="tabs">
        {TABS.map(([id, label]) => (
          <button key={id} className={tab === id ? 'active' : ''} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>

      <section className="card">
        <h3>{TABS.find(([id]) => id === tab)?.[1]}</h3>
        <div className="table-wrap tall classification-table">
          <table>
            <thead>
              <tr>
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
                <tr key={`${row.table}.${row.column}`} className={selected?.column === row.column && selected.table === row.table ? 'selected' : ''}>
                  <td className="mono">{row.table}</td>
                  <td className="mono">{row.column}</td>
                  <td>{row.hipaa ? 'yes' : 'no'}</td>
                  <td>{row.safe_harbor ?? '—'}</td>
                  <td>{row.action}</td>
                  <td>{Math.round((row.confidence || 0) * 100)}%</td>
                  <td>{row.source}</td>
                  <td><span className={`badge ${row.status}`}>{row.status}</span></td>
                  <td>
                    <button className="btn" onClick={() => setSelected(row)}>Review</button>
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
