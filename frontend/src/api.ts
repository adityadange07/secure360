const API_BASE = (import.meta.env.VITE_API_BASE_URL ?? 'http://127.0.0.1:18080').replace(/\/$/, '')

export class ApiError extends Error {
  status: number
  code: string

  constructor(status: number, code: string) {
    super(code)
    this.status = status
    this.code = code
  }
}

export async function api<T>(path: string, token?: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers)
  if (init.body && !headers.has('Content-Type')) headers.set('Content-Type', 'application/json')
  if (token) headers.set('Authorization', `Bearer ${token}`)

  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    headers,
    credentials: 'include',
  })
  if (!response.ok) {
    let code = `request_failed_${response.status}`
    try {
      const body = (await response.json()) as { error?: string }
      if (body.error) code = body.error
    } catch {
      // Keep the status-derived error when the API returns no JSON body.
    }
    throw new ApiError(response.status, code)
  }
  if (response.status === 204) return undefined as T
  return (await response.json()) as T
}

export interface User {
  id: string
  email: string
  roles: string[]
}

export interface AuthResponse {
  access_token: string
  token_type: 'Bearer'
  expires_in: number
}

export type EventStatus = 'open' | 'investigating' | 'resolved' | 'false_positive'
export interface SecurityEvent {
  id: string
  source: string
  source_event_id: string | null
  event_type: string
  category: string
  classification_method: string
  severity: string
  title: string
  description: string | null
  status: EventStatus
  occurred_at: string
  received_at: string
  actor_user_id: string | null
}

export interface ThreatIndicator {
  id: string
  indicator_type: 'ipv4' | 'ipv6' | 'domain' | 'sha256'
  indicator_value: string
  source: string
  confidence: number
  created_by: string | null
  created_at: string
}

export type IncidentStatus = 'open' | 'investigating' | 'contained' | 'resolved' | 'closed'
export interface Incident {
  id: string
  title: string
  description: string | null
  severity: string
  status: IncidentStatus
  created_by: string | null
  created_at: string
  updated_at: string
}

export interface IncidentEvent {
  id: string
  source: string
  event_type: string
  severity: string
  title: string
  status: string
  occurred_at: string
  linked_at: string
}

export interface AuditEntry {
  id: string
  actor_user_id: string | null
  action: string
  resource_type: string
  resource_id: string | null
  details: Record<string, unknown>
  created_at: string
}
