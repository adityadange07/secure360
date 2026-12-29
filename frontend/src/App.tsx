import { useCallback, useEffect, useMemo, useState, type FormEvent, type ReactNode } from 'react'
import {
  api,
  ApiError,
  type AuditEntry,
  type AuthResponse,
  type Incident,
  type IncidentEvent,
  type IncidentStatus,
  type SecurityEvent,
  type ThreatIndicator,
  type User,
} from './api'

type Page = 'overview' | 'events' | 'incidents' | 'intelligence' | 'audit'

const navItems: { id: Page; label: string; mark: string; group: string }[] = [
  { id: 'overview', label: 'Overview', mark: '◫', group: 'Workspace' },
  { id: 'events', label: 'Security events', mark: '⌁', group: 'Workspace' },
  { id: 'incidents', label: 'Incidents', mark: '◉', group: 'Response' },
  { id: 'intelligence', label: 'Threat intelligence', mark: '⌖', group: 'Response' },
  { id: 'audit', label: 'Audit trail', mark: '≡', group: 'System' },
]

const incidentTransitions: Record<IncidentStatus, IncidentStatus[]> = {
  open: ['investigating', 'contained', 'resolved'],
  investigating: ['contained', 'resolved'],
  contained: ['investigating', 'resolved'],
  resolved: ['investigating', 'closed'],
  closed: [],
}

function pretty(value: string) {
  return value.replaceAll('_', ' ')
}

function shortId(value: string) {
  return value.slice(0, 8).toUpperCase()
}

function formatDate(value: string) {
  return new Intl.DateTimeFormat(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(new Date(value))
}

function StatusTag({ value }: { value: string }) {
  return <span className={`tag tag-${value.replaceAll('_', '-')}`}>{pretty(value)}</span>
}

function BrandMark() {
  return <span className="brand-mark" aria-hidden="true"><span /></span>
}

function LoginScreen({ onLogin }: { onLogin: (email: string, password: string) => Promise<void> }) {
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await onLogin(email, password)
    } catch (value) {
      setError(value instanceof ApiError && value.code === 'invalid_credentials'
        ? 'Email or password did not match.'
        : 'Could not connect. Check that the Secure360 API is running.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="login-shell">
      <div className="login-orbit orbit-one" />
      <div className="login-orbit orbit-two" />
      <section className="login-card">
        <div className="login-brand"><BrandMark /><span>secure<span className="brand-accent">360</span></span></div>
        <p className="eyebrow">SECURITY OPERATIONS</p>
        <h1>Good to have you<br />back.</h1>
        <p className="muted login-copy">Sign in to your Secure360 workspace.</p>
        <form onSubmit={submit} className="login-form">
          <label>Email address<input autoComplete="username" type="email" value={email} onChange={event => setEmail(event.target.value)} required /></label>
          <label>Password<input autoComplete="current-password" type="password" value={password} onChange={event => setPassword(event.target.value)} required /></label>
          {error && <p className="form-error" role="alert">{error}</p>}
          <button className="button button-primary button-wide" disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}<span aria-hidden="true">↗</span></button>
        </form>
        <div className="login-foot"><span className="status-dot" /> API connection uses your local Secure360 instance</div>
      </section>
      <div className="login-caption">BUILT FOR CLEARER SIGNAL</div>
    </main>
  )
}

function StatCard({ label, value, hint, tone }: { label: string; value: number; hint: string; tone: string }) {
  return (
    <article className="stat-card">
      <div className="stat-top"><span>{label}</span><span className={`stat-mark ${tone}`} /></div>
      <strong>{value.toLocaleString()}</strong>
      <small>{hint}</small>
    </article>
  )
}

function EmptyState({ title, detail }: { title: string; detail: string }) {
  return <div className="empty-state"><span className="empty-glyph">◌</span><strong>{title}</strong><p>{detail}</p></div>
}

export default function App() {
  const [token, setToken] = useState<string | null>(null)
  const [user, setUser] = useState<User | null>(null)
  const [booting, setBooting] = useState(true)
  const [page, setPage] = useState<Page>('overview')
  const [events, setEvents] = useState<SecurityEvent[]>([])
  const [indicators, setIndicators] = useState<ThreatIndicator[]>([])
  const [incidents, setIncidents] = useState<Incident[]>([])
  const [incidentEvents, setIncidentEvents] = useState<Record<string, IncidentEvent[]>>({})
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [dataBusy, setDataBusy] = useState(false)
  const [toast, setToast] = useState('')

  const callApi = useCallback(async <T,>(path: string, init: RequestInit = {}): Promise<T> => {
    if (!token) throw new ApiError(401, 'unauthorized')
    try {
      return await api<T>(path, token, init)
    } catch (value) {
      if (!(value instanceof ApiError) || value.status !== 401) throw value
      const renewed = await api<AuthResponse>('/api/v1/auth/refresh', undefined, { method: 'POST' })
      setToken(renewed.access_token)
      return api<T>(path, renewed.access_token, init)
    }
  }, [token])

  const refreshData = useCallback(async () => {
    if (!token || !user) return
    setDataBusy(true)
    try {
      const [eventRows, indicatorRows, incidentRows] = await Promise.all([
        callApi<SecurityEvent[]>('/api/v1/events?limit=100&offset=0'),
        callApi<ThreatIndicator[]>('/api/v1/threat-indicators?limit=100&offset=0'),
        callApi<Incident[]>('/api/v1/incidents?limit=100&offset=0'),
      ])
      setEvents(eventRows)
      setIndicators(indicatorRows)
      setIncidents(incidentRows)
      const links = await Promise.all(incidentRows.map(async incident => [
        incident.id,
        await callApi<IncidentEvent[]>(`/api/v1/incidents/${incident.id}/events`),
      ] as const))
      setIncidentEvents(Object.fromEntries(links))
      if (user.roles.includes('admin')) {
        setAudit(await callApi<AuditEntry[]>('/api/v1/audit?limit=100&offset=0'))
      }
    } catch (value) {
      if (value instanceof ApiError && value.status === 401) {
        setToken(null)
        setUser(null)
      } else {
        setToast(value instanceof Error ? value.message : 'Could not load workspace data')
      }
    } finally {
      setDataBusy(false)
    }
  }, [callApi, token, user])

  useEffect(() => {
    let active = true
    api<AuthResponse>('/api/v1/auth/refresh', undefined, { method: 'POST' })
      .then(async session => {
        if (!active) return
        const currentUser = await api<User>('/api/v1/auth/me', session.access_token)
        if (active) {
          setToken(session.access_token)
          setUser(currentUser)
        }
      })
      .catch(() => undefined)
      .finally(() => { if (active) setBooting(false) })
    return () => { active = false }
  }, [])

  useEffect(() => {
    if (token && user) void refreshData()
  }, [token, user, refreshData])

  useEffect(() => {
    if (!toast) return
    const timeout = window.setTimeout(() => setToast(''), 4200)
    return () => window.clearTimeout(timeout)
  }, [toast])

  async function login(email: string, password: string) {
    const session = await api<AuthResponse>('/api/v1/auth/login', undefined, {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    })
    const currentUser = await api<User>('/api/v1/auth/me', session.access_token)
    setToken(session.access_token)
    setUser(currentUser)
  }

  async function logout() {
    if (token) {
      try {
        await api('/api/v1/auth/logout', token, { method: 'POST' })
      } catch {
        setToast('Secure sign-out failed. Check the API connection and try again.')
        return
      }
    }
    setToken(null)
    setUser(null)
    setEvents([])
    setIndicators([])
    setIncidents([])
  }

  async function createIndicator(input: { indicator_type: string; value: string; source: string; confidence: number }) {
    await callApi('/api/v1/threat-indicators', { method: 'POST', body: JSON.stringify(input) })
    setToast('Indicator added to Secure360.')
    await refreshData()
  }

  async function createIncident(input: { title: string; description?: string; severity: string }) {
    await callApi('/api/v1/incidents', { method: 'POST', body: JSON.stringify(input) })
    setToast('Incident opened.')
    await refreshData()
  }

  async function updateEventStatus(event: SecurityEvent, status: string) {
    try {
      await callApi(`/api/v1/events/${event.id}/status`, { method: 'POST', body: JSON.stringify({ status }) })
      setToast(`Event ${shortId(event.id)} moved to ${pretty(status)}.`)
      await refreshData()
    } catch (value) {
      setToast(value instanceof Error ? value.message : 'Could not update event status.')
    }
  }

  async function updateIncidentStatus(incident: Incident, status: IncidentStatus) {
    try {
      await callApi(`/api/v1/incidents/${incident.id}/status`, { method: 'POST', body: JSON.stringify({ status }) })
      setToast(`Incident ${shortId(incident.id)} updated.`)
      await refreshData()
    } catch (value) {
      setToast(value instanceof Error ? value.message : 'Could not update incident status.')
    }
  }

  async function linkEvent(incidentId: string, eventId: string) {
    try {
      await callApi(`/api/v1/incidents/${incidentId}/events/${eventId}`, { method: 'POST' })
      setToast('Event linked to incident.')
      await refreshData()
    } catch (value) {
      setToast(value instanceof Error ? value.message : 'Could not link this event.')
    }
  }

  if (booting) return <main className="boot-screen"><BrandMark /><span>Starting Secure360…</span></main>
  if (!token || !user) return <LoginScreen onLogin={login} />

  const analyst = user.roles.some(role => role === 'analyst' || role === 'admin')
  const isAdmin = user.roles.includes('admin')
  if (!analyst) {
    return <main className="access-screen"><div className="login-brand"><BrandMark />secure<span className="brand-accent">360</span></div><section className="access-card"><p className="eyebrow">ROLE REQUIRED</p><h1>Your workspace is ready.</h1><p className="muted">Your account needs the <code>analyst</code> or <code>admin</code> role to view security operations.</p><button className="button button-quiet" onClick={() => void logout()}>Sign out</button></section></main>
  }

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="sidebar-brand"><BrandMark /><span>secure<span className="brand-accent">360</span></span></div>
        <div className="workspace-chip"><span className="workspace-avatar">S</span><span><strong>Security workspace</strong><small>LOCAL ENVIRONMENT</small></span><span className="chevron">⌄</span></div>
        <nav aria-label="Main navigation">
          {['Workspace', 'Response', 'System'].map(group => <div className="nav-group" key={group}>
            <span className="nav-label">{group}</span>
            {navItems.filter(item => item.group === group && (item.id !== 'audit' || isAdmin)).map(item => <button key={item.id} aria-label={item.label} className={`nav-link ${page === item.id ? 'active' : ''}`} onClick={() => setPage(item.id)}><span className="nav-icon" aria-hidden="true">{item.mark}</span>{item.label}{item.id === 'incidents' && incidents.some(row => row.status === 'open') && <i className="nav-ping" />}</button>)}
          </div>)}
        </nav>
        <div className="sidebar-bottom"><div className="sensor-status"><span className="status-dot" /><span><strong>API connected</strong><small>LOCAL · 127.0.0.1</small></span></div><div className="user-card"><span className="user-avatar">{user.email.slice(0, 1).toUpperCase()}</span><span className="user-meta"><strong>{user.email}</strong><small>{user.roles.join(' · ')}</small></span><button className="logout-button" onClick={() => void logout()} title="Sign out" aria-label="Sign out">↗</button></div></div>
      </aside>

      <main className="main-panel">
        <header className="topbar"><div className="breadcrumb"><span>Secure360</span><b>/</b><strong>{navItems.find(item => item.id === page)?.label}</strong></div><div className="topbar-actions"><span className="environment-pill"><span className="status-dot" /> DEVELOPMENT</span><button className="icon-button refresh-button" onClick={() => void refreshData()} disabled={dataBusy} aria-label="Refresh data" title="Refresh data">↻</button><span className="topbar-date">{new Intl.DateTimeFormat(undefined, { weekday: 'short', month: 'short', day: 'numeric' }).format(new Date())}</span></div></header>
        <div className="page-content">
          {page === 'overview' && <Overview events={events} incidents={incidents} indicators={indicators} onNavigate={setPage} />}
          {page === 'events' && <EventsPage events={events} busy={dataBusy} onStatus={updateEventStatus} />}
          {page === 'intelligence' && <IntelligencePage indicators={indicators} onCreate={createIndicator} />}
          {page === 'incidents' && <IncidentsPage incidents={incidents} events={events} links={incidentEvents} onCreate={createIncident} onStatus={updateIncidentStatus} onLink={linkEvent} />}
          {page === 'audit' && isAdmin && <AuditPage entries={audit} />}
        </div>
      </main>
      {toast && <div className="toast" role="status"><span className="toast-check">✓</span>{toast}<button onClick={() => setToast('')} aria-label="Dismiss">×</button></div>}
    </div>
  )
}

function PageHeading({ eyebrow, title, description, action }: { eyebrow: string; title: string; description: string; action?: ReactNode }) {
  return <div className="page-heading"><div><p className="eyebrow">{eyebrow}</p><h1>{title}</h1><p className="muted">{description}</p></div>{action}</div>
}

function Overview({ events, incidents, indicators, onNavigate }: { events: SecurityEvent[]; incidents: Incident[]; indicators: ThreatIndicator[]; onNavigate: (page: Page) => void }) {
  const activeIncidents = incidents.filter(incident => !['resolved', 'closed'].includes(incident.status)).length
  const highEvents = events.filter(event => ['high', 'critical'].includes(event.severity)).length
  const openEvents = events.filter(event => event.status === 'open').length
  const recentEvents = events.slice(0, 5)
  const countFor = (status: IncidentStatus) => incidents.filter(incident => incident.status === status).length
  const statusTotal = Math.max(incidents.length, 1)
  return <>
    <PageHeading eyebrow="COMMAND CENTER · TODAY" title="Security overview" description="A clear view of the signals and response work in your environment." action={<button className="button button-primary" onClick={() => onNavigate('events')}><span>＋</span> Review events</button>} />
    <div className="stats-grid">
      <StatCard label="Recent events" value={events.length} hint={`${openEvents} open in latest 100`} tone="tone-lime" />
      <StatCard label="High priority" value={highEvents} hint="High and critical severity" tone="tone-orange" />
      <StatCard label="Active incidents" value={activeIncidents} hint="From latest 100 cases" tone="tone-blue" />
      <StatCard label="Recent indicators" value={indicators.length} hint="Latest curated records" tone="tone-violet" />
    </div>
    <section className="overview-grid">
      <div className="panel recent-panel"><div className="panel-heading"><div><h2>Recent security events</h2><p>Latest signals received by Secure360</p></div><button className="text-button" onClick={() => onNavigate('events')}>View all <span>→</span></button></div>
        {recentEvents.length ? <div className="event-list">{recentEvents.map(event => <div className="event-row" key={event.id}><span className={`event-source source-${event.category}`}>{event.category === 'network' ? '↗' : event.category === 'endpoint' ? '⌘' : event.category === 'authentication' ? '◈' : '⌁'}</span><div className="event-main"><strong>{event.title}</strong><span>{event.source} <i>·</i> {formatDate(event.occurred_at)}</span></div><StatusTag value={event.severity} /><span className="event-row-arrow">›</span></div>)}</div> : <EmptyState title="No events yet" detail="Security events will appear here when a sensor or analyst submits them." />}
      </div>
      <div className="panel pulse-panel"><div className="panel-heading"><div><h2>Response pulse</h2><p>Current incident workload</p></div><span className="pulse-mark">◉</span></div>
        <div className="pulse-total"><strong>{activeIncidents.toString().padStart(2, '0')}</strong><span>active<br />incidents</span></div>
        <div className="response-track" aria-label="Incident status distribution"><span className="track-open" style={{ width: `${countFor('open') / statusTotal * 100}%` }} /><span className="track-investigating" style={{ width: `${countFor('investigating') / statusTotal * 100}%` }} /><span className="track-contained" style={{ width: `${countFor('contained') / statusTotal * 100}%` }} /><span className="track-resolved" style={{ width: `${(countFor('resolved') + countFor('closed')) / statusTotal * 100}%` }} /></div>
        <div className="pulse-foot"><span><i className="legend-dot open-dot" /> Open <strong>{incidents.filter(row => row.status === 'open').length}</strong></span><span><i className="legend-dot investigating-dot" /> In progress <strong>{incidents.filter(row => ['investigating', 'contained'].includes(row.status)).length}</strong></span></div>
        <button className="button button-quiet pulse-button" onClick={() => onNavigate('incidents')}>Open incident desk <span>→</span></button>
      </div>
    </section>
    <div className="overview-bottom"><div className="quiet-note"><span className="note-icon">✳</span><div><strong>Signals stay in your control</strong><p>Secure360 stores operational data locally. External sensor feeds are added only when you configure them.</p></div></div><button className="text-button" onClick={() => onNavigate('intelligence')}>Explore threat intelligence <span>→</span></button></div>
  </>
}

function EventsPage({ events, busy, onStatus }: { events: SecurityEvent[]; busy: boolean; onStatus: (event: SecurityEvent, status: string) => Promise<void> }) {
  const [query, setQuery] = useState('')
  const [severity, setSeverity] = useState('all')
  const filtered = useMemo(() => events.filter(event => (severity === 'all' || event.severity === severity) && `${event.title} ${event.source} ${event.event_type}`.toLowerCase().includes(query.toLowerCase())), [events, query, severity])
  return <>
    <PageHeading eyebrow="DETECTION · EVENT STREAM" title="Security events" description="Review, classify, and track signals ingested by the platform." action={<span className="count-badge">LATEST {events.length}</span>} />
    <div className="panel data-panel"><div className="table-toolbar"><div className="search-box"><span>⌕</span><input value={query} onChange={event => setQuery(event.target.value)} placeholder="Search events or sources" aria-label="Search events" /></div><select className="filter-select" value={severity} onChange={event => setSeverity(event.target.value)} aria-label="Filter by severity"><option value="all">All severity</option>{['critical', 'high', 'medium', 'low', 'info'].map(value => <option key={value} value={value}>{pretty(value)}</option>)}</select><span className="table-count">{filtered.length} shown</span></div>
      <div className="table-wrap"><table><thead><tr><th>Event</th><th>Source</th><th>Severity</th><th>Status</th><th>Occurred</th><th>Update status</th></tr></thead><tbody>{filtered.map(event => <tr key={event.id}><td><div className="cell-title">{event.title}<small>{event.event_type}</small></div></td><td><span className="source-label">{event.source}</span></td><td><StatusTag value={event.severity} /></td><td><StatusTag value={event.status} /></td><td className="date-cell">{formatDate(event.occurred_at)}</td><td><select className="row-select" value={event.status} onChange={change => void onStatus(event, change.target.value)} aria-label={`Status for ${event.title}`}><option value="open">Open</option><option value="investigating">Investigating</option><option value="resolved">Resolved</option><option value="false_positive">False positive</option></select></td></tr>)}</tbody></table></div>
      {!filtered.length && <EmptyState title={busy ? 'Loading events…' : events.length ? 'No matching events' : 'No events to review'} detail={events.length ? 'Try changing the search or severity filter.' : 'When an event is ingested, it will show up here for triage.'} />}
    </div>
  </>
}

function IntelligencePage({ indicators, onCreate }: { indicators: ThreatIndicator[]; onCreate: (input: { indicator_type: string; value: string; source: string; confidence: number }) => Promise<void> }) {
  const [kind, setKind] = useState('domain')
  const [value, setValue] = useState('')
  const [source, setSource] = useState('manual-review')
  const [confidence, setConfidence] = useState(70)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await onCreate({ indicator_type: kind, value, source, confidence })
      setValue('')
    } catch (valueError) {
      setError(valueError instanceof ApiError ? pretty(valueError.code) : 'Could not save this indicator.')
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageHeading eyebrow="THREAT INTELLIGENCE · CURATED" title="Indicator library" description="Keep reviewed network and file indicators in one searchable place." action={<span className="count-badge">{indicators.length} indicators</span>} />
    <section className="intel-layout">
      <div className="panel intel-form-panel"><div className="panel-heading"><div><h2>Add an indicator</h2><p>Values are validated and normalized before storage.</p></div><span className="form-symbol">⌖</span></div>
        <form className="stack-form" onSubmit={submit}><label>Indicator type<select value={kind} onChange={event => setKind(event.target.value)}><option value="domain">Domain</option><option value="ipv4">IPv4 address</option><option value="ipv6">IPv6 address</option><option value="sha256">SHA-256 hash</option></select></label><label>Indicator value<input value={value} onChange={event => setValue(event.target.value)} placeholder={kind === 'domain' ? 'suspicious.example' : kind === 'sha256' ? '64-character hash' : '192.0.2.10'} required /></label><div className="form-row"><label>Source<input value={source} onChange={event => setSource(event.target.value)} maxLength={100} required /></label><label>Confidence <span className="input-suffix">{confidence}%</span><input type="range" min="0" max="100" value={confidence} onChange={event => setConfidence(Number(event.target.value))} /></label></div>{error && <p className="form-error" role="alert">{error}</p>}<button className="button button-primary button-wide" disabled={busy}>{busy ? 'Saving…' : 'Add to library'}<span>＋</span></button></form>
        <p className="privacy-hint"><span>◇</span> Secure360 does not resolve or fetch submitted indicators.</p>
      </div>
      <div className="panel data-panel indicator-panel"><div className="panel-heading indicator-heading"><div><h2>Recently added</h2><p>Curated indicators in this workspace</p></div><span className="subtle-count">{indicators.length} records</span></div>
        {indicators.length ? <div className="indicator-list">{indicators.map(indicator => <div className="indicator-row" key={indicator.id}><span className={`indicator-type type-${indicator.indicator_type}`}>{indicator.indicator_type === 'domain' ? 'D' : indicator.indicator_type === 'sha256' ? '#' : 'IP'}</span><div className="indicator-main"><strong>{indicator.indicator_value}</strong><span>{indicator.indicator_type} <i>·</i> {indicator.source}</span></div><div className="confidence"><strong>{indicator.confidence}%</strong><small>confidence</small></div><span className="indicator-date">{formatDate(indicator.created_at)}</span></div>)}</div> : <EmptyState title="Your library is empty" detail="Add a reviewed domain, IP address, or SHA-256 hash to begin." />}
      </div>
    </section>
  </>
}

function IncidentsPage({ incidents, events, links, onCreate, onStatus, onLink }: { incidents: Incident[]; events: SecurityEvent[]; links: Record<string, IncidentEvent[]>; onCreate: (input: { title: string; description?: string; severity: string }) => Promise<void>; onStatus: (incident: Incident, status: IncidentStatus) => Promise<void>; onLink: (incidentId: string, eventId: string) => Promise<void> }) {
  const [title, setTitle] = useState('')
  const [description, setDescription] = useState('')
  const [severity, setSeverity] = useState('high')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [linkSelections, setLinkSelections] = useState<Record<string, string>>({})

  async function submit(event: FormEvent) {
    event.preventDefault()
    setBusy(true)
    setError('')
    try {
      await onCreate({ title, description: description || undefined, severity })
      setTitle('')
      setDescription('')
    } catch (value) {
      setError(value instanceof ApiError ? pretty(value.code) : 'Could not open this incident.')
    } finally {
      setBusy(false)
    }
  }

  return <>
    <PageHeading eyebrow="INCIDENT RESPONSE · CASE DESK" title="Incident desk" description="Group related signals and track response from triage through closure." action={<span className="count-badge">{incidents.length} cases</span>} />
    <div className="panel incident-create"><div><span className="create-icon">＋</span><div><h2>Open an incident</h2><p>Start a case and attach security events as you investigate.</p></div></div><form className="incident-create-form" onSubmit={submit}><input value={title} onChange={event => setTitle(event.target.value)} placeholder="Incident title" aria-label="Incident title" maxLength={255} required /><select value={severity} onChange={event => setSeverity(event.target.value)} aria-label="Incident severity"><option value="critical">Critical</option><option value="high">High</option><option value="medium">Medium</option><option value="low">Low</option></select><button className="button button-primary" disabled={busy}>{busy ? 'Opening…' : 'Create case'}<span>↗</span></button></form><label className="incident-description"><span>Description</span><input value={description} onChange={event => setDescription(event.target.value)} placeholder="Optional context for the response team" maxLength={10000} /></label>{error && <p className="form-error">{error}</p>}</div>
    <div className="incident-grid">{incidents.length ? incidents.map(incident => <article className="panel incident-card" key={incident.id}><div className="incident-card-top"><span className={`incident-severity severity-${incident.severity}`}><i />{incident.severity}</span><span className="incident-id">INC-{shortId(incident.id)}</span><StatusTag value={incident.status} /></div><h2>{incident.title}</h2><p className="incident-description-copy">{incident.description || 'No description provided.'}</p><div className="incident-meta"><span>Updated {formatDate(incident.updated_at)}</span><span>{(links[incident.id] ?? []).length} linked events</span></div><div className="incident-controls"><label>Status<select value={incident.status} onChange={event => void onStatus(incident, event.target.value as IncidentStatus)}><option value={incident.status}>{pretty(incident.status)}</option>{incidentTransitions[incident.status].map(status => <option key={status} value={status}>{pretty(status)}</option>)}</select></label>{incident.status !== 'closed' && <label>Link event<select value={linkSelections[incident.id] ?? ''} onChange={event => setLinkSelections(current => ({ ...current, [incident.id]: event.target.value }))}><option value="">Select an event…</option>{events.filter(row => !(links[incident.id] ?? []).some(linked => linked.id === row.id)).map(row => <option key={row.id} value={row.id}>{row.title}</option>)}</select></label>}{incident.status !== 'closed' && <button className="button button-quiet link-event-button" disabled={!linkSelections[incident.id]} onClick={() => { const selected = linkSelections[incident.id]; if (selected) { void onLink(incident.id, selected).then(() => setLinkSelections(current => ({ ...current, [incident.id]: '' }))) } }}>Link</button>}</div>{(links[incident.id] ?? []).length > 0 && <div className="linked-events">{links[incident.id].slice(0, 3).map(row => <span key={row.id}><i />{row.title}</span>)}</div>}</article>) : <div className="panel incident-empty"><EmptyState title="No active cases" detail="Create an incident when related security signals need coordinated investigation." /></div>}</div>
  </>
}

function AuditPage({ entries }: { entries: AuditEntry[] }) {
  return <>
    <PageHeading eyebrow="SYSTEM · ACCOUNTABILITY" title="Audit trail" description="An append-only record of sensitive actions in the Secure360 workspace." action={<span className="count-badge">ADMIN ONLY · {entries.length}</span>} />
    <div className="panel data-panel"><div className="audit-list">{entries.map(entry => <div className="audit-row" key={entry.id}><span className="audit-icon">≡</span><div className="audit-main"><strong>{pretty(entry.action)}</strong><span>{entry.resource_type}{entry.resource_id ? ` · ${shortId(entry.resource_id)}` : ''}</span></div><code>{entry.actor_user_id ? shortId(entry.actor_user_id) : 'system'}</code><time>{formatDate(entry.created_at)}</time></div>)}</div>{!entries.length && <EmptyState title="No audit records" detail="Accountability records will appear here as protected actions occur." />}</div>
  </>
}
