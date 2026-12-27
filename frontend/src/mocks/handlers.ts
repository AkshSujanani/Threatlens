import { HttpResponse, http } from 'msw/http'
import type {
  AlertDetail,
  AlertSummary,
  AlertUpdate,
  CurrentUserOut,
  DeviceDetail,
  DeviceSummary,
  DeviceUpdate,
  EnrolmentTokenCreate,
  ErrorResponse,
  IncidentCreate,
  IncidentDetail,
  IncidentNoteCreate,
  IncidentState,
  IncidentSummary,
  IncidentUpdate,
  LoginRequest,
} from '../api/generated/model'
import {
  DEMO_USERS,
  createAlertTrend,
  createDetectionStatus,
  createInitialAlerts,
  createInitialDevices,
  createInitialIncidents,
} from './fixtures'

const ALLOWED_TRANSITIONS: Record<IncidentState, IncidentState[]> = {
  new: ['investigating', 'false_positive'],
  investigating: ['contained', 'resolved', 'false_positive'],
  contained: ['investigating', 'resolved'],
  resolved: ['investigating'],
  false_positive: ['investigating'],
}

interface MockState {
  currentUser: CurrentUserOut | null
  devices: DeviceDetail[]
  alerts: AlertDetail[]
  incidents: IncidentDetail[]
  nextIncidentNumber: number
  nextTimelineId: number
}

function makeInitialState(): MockState {
  const alerts = createInitialAlerts()
  return {
    currentUser: null,
    devices: createInitialDevices(),
    alerts,
    incidents: createInitialIncidents(alerts),
    nextIncidentNumber: 102,
    nextTimelineId: 3,
  }
}

let state: MockState = makeInitialState()

export function resetMockState(user: CurrentUserOut | null = null): void {
  state = makeInitialState()
  state.currentUser = user
}

export function setMockUser(user: CurrentUserOut | null): void {
  state.currentUser = user
}

function err(status: number, code: string, detail: string) {
  const body: ErrorResponse = {
    code,
    detail,
    errors: [],
    request_id: '0198f3ff-0000-7000-8000-000000000001',
  }
  return HttpResponse.json(body, { status })
}

function toAlertSummary(a: AlertDetail): AlertSummary {
  return {
    id: a.id,
    title: a.title,
    device_id: a.device_id,
    device_hostname: a.device_hostname,
    synthetic: a.synthetic,
    rule_id: a.rule_id,
    severity: a.severity,
    risk_score: a.risk_score,
    risk_level: a.risk_level,
    ml_status: a.ml_status,
    status: a.status,
    verdict: a.verdict,
    event_count: a.event_count,
    suppressed_count: a.suppressed_count,
    incident_id: a.incident_id,
    incident_number: a.incident_number,
    first_seen: a.first_seen,
    last_seen: a.last_seen,
    created_at: a.created_at,
    updated_at: a.updated_at,
  }
}

function toDeviceSummary(d: DeviceDetail): DeviceSummary {
  return {
    id: d.id,
    hostname: d.hostname,
    platform: d.platform,
    kind: d.kind,
    os_version: d.os_version,
    agent_version: d.agent_version,
    status: d.status,
    online: d.online,
    last_seen_at: d.last_seen_at,
    criticality: d.criticality,
    exposure: d.exposure,
    owner: d.owner,
    risk_score: d.risk_score,
    risk_level: d.risk_level,
    created_at: d.created_at,
  }
}

function toIncidentSummary(i: IncidentDetail): IncidentSummary {
  return {
    id: i.id,
    number: i.number,
    title: i.title,
    risk_score: i.risk_score,
    risk_level: i.risk_level,
    state: i.state,
    version: i.version,
    assigned_to: i.assigned_to,
    alert_count: i.alert_count,
    created_at: i.created_at,
    updated_at: i.updated_at,
    closed_at: i.closed_at,
  }
}

export const handlers = [
  // Auth
  http.post('*/api/v1/auth/login', async ({ request }) => {
    const body = (await request.json()) as Partial<LoginRequest>
    const email = (body.email ?? '').trim().toLowerCase()
    const password = body.password ?? ''
    if (!email || !password) {
      return err(422, 'validation_error', 'Email and password are required.')
    }
    if (password === 'wrong-password' || password.length < 4) {
      return err(401, 'invalid_credentials', 'Invalid email or password.')
    }
    if (email.includes('admin')) {
      state.currentUser = DEMO_USERS.administrator
    } else if (email.includes('user')) {
      state.currentUser = DEMO_USERS.user
    } else {
      state.currentUser = DEMO_USERS.analyst
    }
    return HttpResponse.json(state.currentUser, { status: 200 })
  }),

  http.get('*/api/v1/auth/me', () => {
    if (!state.currentUser) {
      return err(401, 'unauthorized', 'Authentication required.')
    }
    return HttpResponse.json(state.currentUser, { status: 200 })
  }),

  http.post('*/api/v1/auth/logout', () => {
    state.currentUser = null
    return new HttpResponse(null, { status: 204 })
  }),

  // Dashboard
  http.get('*/api/v1/health', () => HttpResponse.json({ status: 'ok' })),

  http.get('*/api/v1/overview', () => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const openAlerts = state.alerts.filter((a) => a.status !== 'closed')
    const levels = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const
    return HttpResponse.json({
      open_alerts_by_risk_level: levels.map((risk_level) => ({
        risk_level,
        count: openAlerts.filter((a) => a.risk_level === risk_level).length,
      })),
      open_incidents: state.incidents.filter(
        (i) => i.state !== 'resolved' && i.state !== 'false_positive',
      ).length,
      devices_total: state.devices.length,
      devices_online: state.devices.filter((d) => d.online).length,
      recent_alerts: state.alerts.slice(0, 10).map(toAlertSummary),
      alert_trend: createAlertTrend(),
    })
  }),

  http.get('*/api/v1/detection/status', () => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    return HttpResponse.json(createDetectionStatus())
  }),

  // Alerts
  http.get('*/api/v1/alerts', ({ request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const url = new URL(request.url)
    const status = url.searchParams.get('status')
    const severity = url.searchParams.get('severity')
    const riskLevel = url.searchParams.get('risk_level')
    let items = state.alerts
    if (status) items = items.filter((a) => a.status === status)
    if (severity) items = items.filter((a) => a.severity === severity)
    if (riskLevel) items = items.filter((a) => a.risk_level === riskLevel)
    return HttpResponse.json({
      items: items.map(toAlertSummary),
      next_cursor: null,
    })
  }),

  http.get('*/api/v1/alerts/:alertId', ({ params }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const found = state.alerts.find((a) => a.id === params.alertId)
    if (!found) return err(404, 'not_found', 'Alert not found.')
    // Honor RBAC: `user` role does not receive raw evidence events or finding evidence.
    if (state.currentUser.role === 'user') {
      return HttpResponse.json({
        ...found,
        evidence_events: null,
        findings: found.findings.map((f) => ({ ...f, evidence: null })),
      })
    }
    return HttpResponse.json(found)
  }),

  http.patch('*/api/v1/alerts/:alertId', async ({ params, request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role === 'user') {
      return err(403, 'forbidden', 'Analysts or administrators only.')
    }
    const found = state.alerts.find((a) => a.id === params.alertId)
    if (!found) return err(404, 'not_found', 'Alert not found.')
    const body = (await request.json()) as AlertUpdate
    if (body.status === 'closed' && !body.verdict) {
      return err(422, 'validation_error', 'verdict is required to close an alert.')
    }
    found.status = body.status
    found.verdict = body.status === 'closed' ? (body.verdict ?? null) : null
    found.note = body.note ?? found.note
    found.closed_at = body.status === 'closed' ? new Date().toISOString() : null
    found.updated_at = new Date().toISOString()
    return HttpResponse.json(found)
  }),

  // Devices
  http.get('*/api/v1/devices', () => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const visible =
      state.currentUser.role === 'user'
        ? state.devices.filter((d) => d.owner?.id === state.currentUser?.id)
        : state.devices
    return HttpResponse.json({
      items: visible.map(toDeviceSummary),
      next_cursor: null,
    })
  }),

  http.get('*/api/v1/devices/:deviceId', ({ params }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const found = state.devices.find((d) => d.id === params.deviceId)
    if (!found) return err(404, 'not_found', 'Device not found.')
    if (state.currentUser.role === 'user' && found.owner?.id !== state.currentUser.id) {
      return err(404, 'not_found', 'Device not found.')
    }
    return HttpResponse.json(found)
  }),

  http.patch('*/api/v1/devices/:deviceId', async ({ params, request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role === 'user') return err(403, 'forbidden', 'Forbidden.')
    const found = state.devices.find((d) => d.id === params.deviceId)
    if (!found) return err(404, 'not_found', 'Device not found.')
    const body = (await request.json()) as DeviceUpdate
    if (body.criticality) found.criticality = body.criticality
    if (body.exposure) found.exposure = body.exposure
    if (body.confirmed_controls) found.confirmed_controls = body.confirmed_controls
    return HttpResponse.json(found)
  }),

  http.post('*/api/v1/devices/enrolment-tokens', async ({ request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role !== 'administrator') {
      return err(403, 'forbidden', 'Administrators only.')
    }
    const body = (await request.json()) as EnrolmentTokenCreate
    return HttpResponse.json(
      {
        id: '0198f3a9-0000-7000-8000-000000000001',
        kind: body.kind,
        token: 'tle_mockEnrolmentTokenForDemoOnly_1234567890',
        expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
      },
      { status: 201 },
    )
  }),

  http.post('*/api/v1/devices/:deviceId/revoke', ({ params }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role !== 'administrator') {
      return err(403, 'forbidden', 'Administrators only.')
    }
    const found = state.devices.find((d) => d.id === params.deviceId)
    if (!found) return err(404, 'not_found', 'Device not found.')
    found.status = 'revoked'
    found.online = false
    return HttpResponse.json(found)
  }),

  // Incidents
  http.get('*/api/v1/incidents', ({ request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const url = new URL(request.url)
    const stateFilter = url.searchParams.get('state')
    const items = stateFilter
      ? state.incidents.filter((i) => i.state === stateFilter)
      : state.incidents
    return HttpResponse.json({
      items: items.map(toIncidentSummary),
      next_cursor: null,
    })
  }),

  http.get('*/api/v1/incidents/:incidentId', ({ params }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    const found = state.incidents.find((i) => i.id === params.incidentId)
    if (!found) return err(404, 'not_found', 'Incident not found.')
    return HttpResponse.json(found)
  }),

  http.post('*/api/v1/incidents', async ({ request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role === 'user') return err(403, 'forbidden', 'Forbidden.')
    const body = (await request.json()) as IncidentCreate
    const matched = state.alerts.filter((a) => body.alert_ids.includes(a.id))
    const num = state.nextIncidentNumber++
    const created: IncidentDetail = {
      id: `0198f3a6-0000-7000-8000-${String(num).padStart(12, '0')}`,
      number: num,
      title: body.title ?? matched[0]?.title ?? `Incident #${num}`,
      risk_score: Math.max(0, ...matched.map((a) => a.risk_score)),
      risk_level: matched[0]?.risk_level ?? 'MEDIUM',
      state: 'new',
      version: 1,
      assigned_to: null,
      alert_count: matched.length,
      alerts: matched.map(toAlertSummary),
      closure_reason: null,
      created_at: new Date().toISOString(),
      updated_at: new Date().toISOString(),
      closed_at: null,
      timeline: [
        {
          id: state.nextTimelineId++,
          at: new Date().toISOString(),
          actor_type: 'user',
          actor_id: state.currentUser.id,
          actor_label: state.currentUser.email,
          kind: 'created',
          from_state: null,
          to_state: 'new',
          note: 'Manually promoted from alert',
        },
      ],
    }
    state.incidents.unshift(created)
    for (const a of matched) {
      a.incident_id = created.id
      a.incident_number = created.number
    }
    return HttpResponse.json(created, { status: 201 })
  }),

  http.patch('*/api/v1/incidents/:incidentId', async ({ params, request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role === 'user') return err(403, 'forbidden', 'Forbidden.')
    const found = state.incidents.find((i) => i.id === params.incidentId)
    if (!found) return err(404, 'not_found', 'Incident not found.')
    const body = (await request.json()) as IncidentUpdate
    if (body.version !== found.version) {
      return err(
        409,
        'version_conflict',
        'This incident was updated elsewhere. Refresh to load the latest version.',
      )
    }
    if (body.state) {
      const allowed = ALLOWED_TRANSITIONS[found.state]
      if (!allowed.includes(body.state)) {
        return err(422, 'invalid_transition', `Cannot transition from ${found.state} to ${body.state}.`)
      }
      const prev = found.state
      found.state = body.state
      if (body.state === 'resolved' || body.state === 'false_positive') {
        found.closure_reason = body.note ?? null
        found.closed_at = new Date().toISOString()
      } else if (prev === 'resolved' || prev === 'false_positive') {
        found.closed_at = null
      }
      found.timeline.push({
        id: state.nextTimelineId++,
        at: new Date().toISOString(),
        actor_type: 'user',
        actor_id: state.currentUser.id,
        actor_label: state.currentUser.email,
        kind: 'state_changed',
        from_state: prev,
        to_state: body.state,
        note: body.note ?? null,
      })
    }
    if (body.assign_to_me) {
      found.assigned_to = { id: state.currentUser.id, email: state.currentUser.email }
      found.timeline.push({
        id: state.nextTimelineId++,
        at: new Date().toISOString(),
        actor_type: 'user',
        actor_id: state.currentUser.id,
        actor_label: state.currentUser.email,
        kind: 'assigned',
        from_state: null,
        to_state: null,
        note: `Assigned to ${state.currentUser.email}`,
      })
    }
    found.version += 1
    found.updated_at = new Date().toISOString()
    return HttpResponse.json(found)
  }),

  http.post('*/api/v1/incidents/:incidentId/notes', async ({ params, request }) => {
    if (!state.currentUser) return err(401, 'unauthorized', 'Authentication required.')
    if (state.currentUser.role === 'user') return err(403, 'forbidden', 'Forbidden.')
    const found = state.incidents.find((i) => i.id === params.incidentId)
    if (!found) return err(404, 'not_found', 'Incident not found.')
    const body = (await request.json()) as IncidentNoteCreate
    found.timeline.push({
      id: state.nextTimelineId++,
      at: new Date().toISOString(),
      actor_type: 'user',
      actor_id: state.currentUser.id,
      actor_label: state.currentUser.email,
      kind: 'note',
      from_state: null,
      to_state: null,
      note: body.note,
    })
    found.updated_at = new Date().toISOString()
    return HttpResponse.json(found)
  }),
]
