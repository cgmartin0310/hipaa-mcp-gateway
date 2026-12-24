const TOKEN_KEY = 'pg.decode.token'
const USER_KEY = 'pg.decode.user'

export type Json = Record<string, unknown>

export function getToken(): string | null {
  return localStorage.getItem(TOKEN_KEY)
}

export function getUsername(): string | null {
  return localStorage.getItem(USER_KEY)
}

export function setSession(token: string, username: string) {
  localStorage.setItem(TOKEN_KEY, token)
  localStorage.setItem(USER_KEY, username)
}

export function clearSession() {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(USER_KEY)
}

async function request<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  const token = getToken()
  if (token) headers.set('Authorization', `Bearer ${token}`)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  const response = await fetch(path, { ...init, headers })
  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`
    try {
      const payload = await response.json()
      message = payload.detail?.message || payload.message || payload.detail || message
    } catch {
      /* keep status text */
    }
    throw new Error(typeof message === 'string' ? message : JSON.stringify(message))
  }
  const contentType = response.headers.get('content-type') || ''
  if (contentType.includes('application/json')) return response.json() as Promise<T>
  return response as unknown as T
}

export async function login(username: string, password: string) {
  const result = await request<{ token: string; username: string }>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })
  setSession(result.token, result.username)
  return result
}

export const api = {
  kpis: () => request<Json>('/api/v1/kpis'),
  connect: () => request<Json>('/api/v1/connect'),
  schemas: () => request<Json>('/api/v1/schemas'),
  sessions: () => request<{ sessions: Json[] }>('/api/v1/sessions'),
  session: (id: string) => request<Json>(`/api/v1/sessions/${id}`),
  audit: () => request<{ events: Json[]; chain_valid: boolean }>('/api/v1/audit'),
  decode: (body: Json) => request<Json>('/api/v1/decode', { method: 'POST', body: JSON.stringify(body) }),
  playgroundAggregate: (sql: string, dialect: string) =>
    request<Json>('/api/v1/playground/aggregate', {
      method: 'POST',
      body: JSON.stringify({ sql, dialect }),
    }),
  playgroundTokenized: (sql: string, dialect: string, session_id?: string) =>
    request<Json>('/api/v1/playground/tokenized', {
      method: 'POST',
      body: JSON.stringify({ sql, dialect, session_id }),
    }),
  classificationIdentifiers: () => request<Json>('/api/v1/classification/identifiers'),
  classificationInventory: () => request<Json>('/api/v1/classification/inventory'),
  classificationScan: (sample_patterns: boolean, schemas?: string[]) =>
    request<Json>('/api/v1/classification/scan', {
      method: 'POST',
      body: JSON.stringify({ sample_patterns, schemas }),
    }),
  datasource: () => request<Json>('/api/v1/datasource'),
  datasourceTest: (body: Json) =>
    request<Json>('/api/v1/datasource/test', { method: 'POST', body: JSON.stringify(body) }),
  datasourceTestActive: () =>
    request<Json>('/api/v1/datasource/test-active', { method: 'POST' }),
  datasourceSql: (body: Json) =>
    request<Json>('/api/v1/datasource/sql', { method: 'POST', body: JSON.stringify(body) }),
  datasourceActivate: (body: Json) =>
    request<Json>('/api/v1/datasource/activate', { method: 'POST', body: JSON.stringify(body) }),
  datasourceActivateSaved: (id: string) =>
    request<Json>(`/api/v1/datasource/${encodeURIComponent(id)}/activate`, { method: 'POST' }),
  datasourceDefault: () => request<Json>('/api/v1/datasource/default', { method: 'POST' }),
  datasourceDelete: (id: string) =>
    request<Json>(`/api/v1/datasource/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  classificationUpdate: (table: string, column: string, body: Json) =>
    request<Json>(`/api/v1/classification/columns/${encodeURIComponent(table)}/${encodeURIComponent(column)}`, {
      method: 'PATCH',
      body: JSON.stringify(body),
    }),
  classificationApprove: (body: Json) =>
    request<Json>('/api/v1/classification/approve', { method: 'POST', body: JSON.stringify(body) }),
  classificationTableStatus: (body: Json) =>
    request<Json>('/api/v1/classification/tables/status', { method: 'POST', body: JSON.stringify(body) }),
  classificationBlock: (body: Json) =>
    request<Json>('/api/v1/classification/block', { method: 'POST', body: JSON.stringify(body) }),
  classificationBlockUndo: (previous: Json[]) =>
    request<Json>('/api/v1/classification/block/undo', {
      method: 'POST',
      body: JSON.stringify({ previous }),
    }),
  classificationExport: () => request<Json>('/api/v1/classification/export'),
  classificationApply: () => request<Json>('/api/v1/classification/apply', { method: 'POST' }),
  exportFile: async (body: Json, format: 'csv' | 'xlsx') => {
    const token = getToken()
    const response = await fetch('/api/v1/export', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({ ...body, format }),
    })
    if (!response.ok) throw new Error('Export failed')
    const blob = await response.blob()
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = format === 'xlsx' ? 'decoded.xlsx' : 'decoded.csv'
    link.click()
    URL.revokeObjectURL(url)
  },
}
