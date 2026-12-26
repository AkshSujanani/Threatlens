import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import {
  getGetAlertQueryKey,
  getListAlertsQueryKey,
  useGetAlert,
  useUpdateAlert,
} from '../api/generated/alerts/alerts'
import { useGetMe } from '../api/generated/auth/auth'
import { getListIncidentsQueryKey, useCreateIncident } from '../api/generated/incidents/incidents'
import type { AlertStatus, Verdict } from '../api/generated/model'
import { MlStatusBadge, RiskLevelBadge, SeverityBadge } from '../components/RiskBadges'
import { ROUTES } from '../data/site'
import './Console.css'

export default function AlertDetail() {
  const { id = '' } = useParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const me = useGetMe({ query: { retry: false } })
  const canEdit = me.data?.role === 'analyst' || me.data?.role === 'administrator'

  const alertQuery = useGetAlert(id, {
    query: {
      enabled: Boolean(id),
      refetchInterval: 10_000,
    },
  })

  const [nextStatus, setNextStatus] = useState<AlertStatus>('closed')
  const [verdict, setVerdict] = useState<Verdict | ''>('')
  const [note, setNote] = useState('')
  const [formError, setFormError] = useState<string | null>(null)

  const updateAlert = useUpdateAlert({
    mutation: {
      onSuccess: () => {
        setFormError(null)
        void queryClient.invalidateQueries({ queryKey: getGetAlertQueryKey(id) })
        void queryClient.invalidateQueries({ queryKey: getListAlertsQueryKey() })
      },
      onError: (error) => {
        setFormError(error.message)
      },
    },
  })

  const promote = useCreateIncident({
    mutation: {
      onSuccess: (incident) => {
        void queryClient.invalidateQueries({ queryKey: getGetAlertQueryKey(id) })
        void queryClient.invalidateQueries({ queryKey: getListIncidentsQueryKey() })
        navigate(`${ROUTES.incidents}/${incident.id}`)
      },
      onError: (error) => {
        setFormError(error.message)
      },
    },
  })

  if (alertQuery.isPending) {
    return (
      <main id="main-content" className="tl-console">
        <p className="tl-card__meta">Loading alert…</p>
      </main>
    )
  }

  if (alertQuery.isError || !alertQuery.data) {
    return (
      <main id="main-content" className="tl-console">
        <div className="tl-banner tl-banner--error" role="alert">
          <span>Could not load alert details.</span>
        </div>
      </main>
    )
  }

  const alert = alertQuery.data
  const b = alert.risk_breakdown
  const breakdownTotal = b.rule + b.anomaly + b.relationships + b.context + b.mitigation

  function handleUpdate(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (nextStatus === 'closed' && !verdict) {
      setFormError('A verdict is required to close an alert.')
      return
    }
    setFormError(null)
    updateAlert.mutate({
      alertId: alert.id,
      data: {
        status: nextStatus,
        verdict: nextStatus === 'closed' ? (verdict as Verdict) : null,
        note: note.trim() || null,
      },
    })
  }

  return (
    <main id="main-content" className="tl-console">
      <header className="tl-console__header">
        <div>
          <Link to={ROUTES.alerts} className="tl-table__link">
            ← Back to Alerts
          </Link>
          <h1 style={{ marginTop: 8 }}>{alert.title}</h1>
          <div className="tl-badges" style={{ marginTop: 10 }}>
            <SeverityBadge severity={alert.severity} />
            <RiskLevelBadge level={alert.risk_level} score={alert.risk_score} />
            <MlStatusBadge status={alert.ml_status} />
            <span className="tl-pill tl-pill--muted">Status: {alert.status}</span>
            {alert.synthetic ? <span className="tl-pill tl-pill--medium">Synthetic</span> : null}
          </div>
        </div>

        {canEdit && !alert.incident_id ? (
          <button
            type="button"
            className="tl-btn tl-btn--primary tl-btn--sm"
            disabled={promote.isPending}
            onClick={() => promote.mutate({ data: { alert_ids: [alert.id] } })}
          >
            {promote.isPending ? 'Promoting…' : 'Promote to Incident'}
          </button>
        ) : null}
        {alert.incident_id ? (
          <Link
            to={`${ROUTES.incidents}/${alert.incident_id}`}
            className="tl-btn tl-btn--secondary tl-btn--sm"
          >
            View Incident #{alert.incident_number ?? ''}
          </Link>
        ) : null}
      </header>

      <section className="tl-card">
        <h2>Explanation</h2>
        <p>{alert.explanation}</p>
        <p className="tl-card__meta" style={{ marginTop: 8 }}>
          Device: {alert.device_hostname} · Events: {alert.event_count} · Suppressed:{' '}
          {alert.suppressed_count}
        </p>
      </section>

      <div className="tl-grid-2">
        <section className="tl-card" aria-label="Risk breakdown">
          <h2>5-Part Risk Breakdown (v{alert.risk_version})</h2>
          <div className="tl-breakdown-row">
            <span>Rule</span>
            <span>{b.rule.toFixed(1)}</span>
          </div>
          <div className="tl-breakdown-row">
            <span>Anomaly (ML)</span>
            <span>{b.anomaly.toFixed(1)}</span>
          </div>
          <div className="tl-breakdown-row">
            <span>Relationships</span>
            <span>{b.relationships.toFixed(1)}</span>
          </div>
          <div className="tl-breakdown-row">
            <span>Context</span>
            <span>{b.context.toFixed(1)}</span>
          </div>
          <div className="tl-breakdown-row">
            <span>Mitigation</span>
            <span>{b.mitigation.toFixed(1)}</span>
          </div>
          <div className="tl-breakdown-row tl-breakdown-row--total">
            <span>Total</span>
            <span data-testid="risk-breakdown-sum">{breakdownTotal.toFixed(1)}</span>
          </div>
          <p className="tl-card__meta" style={{ marginTop: 6 }}>
            Alert risk score: {alert.risk_score.toFixed(1)}
          </p>
        </section>

        <section className="tl-card" aria-label="ML analysis">
          <h2>ML Status</h2>
          <div className="tl-badges" style={{ marginBottom: 10 }}>
            <MlStatusBadge status={alert.ml_status} />
          </div>
          <p className="tl-card__meta">
            Note: <code>p</code> is a rank among normal 15-minute windows, not a probability of
            attack.
          </p>
          {alert.ml ? (
            <div style={{ marginTop: 12 }}>
              <p>
                Model: <strong>{alert.ml.model_version}</strong> · Rank p:{' '}
                <strong>{alert.ml.p.toFixed(3)}</strong> · Raw score:{' '}
                <strong>{alert.ml.raw_score.toFixed(3)}</strong>
              </p>
              {alert.ml.features.length > 0 ? (
                <ul style={{ marginTop: 10, display: 'flex', flexDirection: 'column', gap: 6 }}>
                  {alert.ml.features.map((feat) => (
                    <li key={feat.name} className="tl-card__meta">
                      {feat.name}: {feat.value}{' '}
                      {feat.outside_usual_range ? '(outside usual range)' : '(within range)'}
                    </li>
                  ))}
                </ul>
              ) : null}
            </div>
          ) : (
            <p className="tl-card__meta" style={{ marginTop: 10 }}>
              No ML window score is attached yet ({alert.ml_status}).
            </p>
          )}
        </section>
      </div>

      <div className="tl-grid-2">
        <section className="tl-card">
          <h2>Rule Matches &amp; ATT&amp;CK Tags</h2>
          {alert.findings.length === 0 ? (
            <p className="tl-card__meta">No rule findings attached.</p>
          ) : (
            <ul className="tl-timeline">
              {alert.findings.map((finding) => (
                <li key={finding.id} className="tl-timeline__item">
                  <strong>{finding.title}</strong> ({finding.rule_id ?? finding.source})
                  <div className="tl-badges" style={{ marginTop: 6 }}>
                    <SeverityBadge severity={finding.severity} />
                    {finding.attack_techniques.map((tid) => (
                      <span key={tid} className="tl-pill tl-pill--low">
                        {tid}
                      </span>
                    ))}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>

        <section className="tl-card">
          <h2>Relationships</h2>
          {alert.relationships.length === 0 ? (
            <p className="tl-card__meta">No related alerts recorded.</p>
          ) : (
            <ul className="tl-timeline">
              {alert.relationships.map((rel) => (
                <li key={rel.id} className="tl-timeline__item">
                  <div className="tl-badges">
                    <span
                      className={`tl-pill ${
                        rel.type === 'verified' ? 'tl-pill--ok' : 'tl-pill--medium'
                      }`}
                    >
                      {rel.type}
                    </span>
                    <strong>{rel.related_alert_title}</strong>
                  </div>
                  <p className="tl-card__meta" style={{ marginTop: 4 }}>
                    Basis: {rel.basis}
                  </p>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>

      <section className="tl-card">
        <h2>Evidence Events</h2>
        {alert.evidence_events === null ? (
          <p className="tl-card__meta">
            Raw evidence events are hidden for your role (analyst or administrator access
            required).
          </p>
        ) : alert.evidence_events.length === 0 ? (
          <p className="tl-card__meta">No evidence events attached.</p>
        ) : (
          <div className="tl-table-wrap">
            <table className="tl-table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Channel / Code</th>
                  <th scope="col">Action</th>
                  <th scope="col">User</th>
                  <th scope="col">Source IP</th>
                </tr>
              </thead>
              <tbody>
                {alert.evidence_events.map((ev) => (
                  <tr key={ev.id}>
                    <td>{new Date(ev.occurred_at).toLocaleString()}</td>
                    <td>
                      {ev.source_channel ?? '-'} / {ev.source_code ?? '-'}
                    </td>
                    <td>
                      {ev.category}.{ev.action}
                    </td>
                    <td>{ev.target_user_name ?? ev.actor_name ?? '-'}</td>
                    <td>{ev.src_ip ?? '-'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {canEdit ? (
        <section className="tl-card" aria-label="Update alert">
          <h2>Update / Close Alert</h2>
          {formError ? (
            <div className="tl-banner tl-banner--error" role="alert" style={{ marginBottom: 12 }}>
              <span>{formError}</span>
            </div>
          ) : null}
          <form onSubmit={handleUpdate} className="tl-console" style={{ gap: 12 }}>
            <div className="tl-filters">
              <label className="tl-field">
                Status
                <select
                  className="tl-select"
                  value={nextStatus}
                  onChange={(e) => setNextStatus(e.target.value as AlertStatus)}
                >
                  <option value="open">open</option>
                  <option value="acknowledged">acknowledged</option>
                  <option value="closed">closed</option>
                </select>
              </label>

              {nextStatus === 'closed' ? (
                <label className="tl-field">
                  Verdict (required to close)
                  <select
                    className="tl-select"
                    value={verdict}
                    onChange={(e) => setVerdict(e.target.value as Verdict | '')}
                  >
                    <option value="">Select verdict…</option>
                    <option value="true_positive">true_positive</option>
                    <option value="false_positive">false_positive</option>
                    <option value="benign_expected">benign_expected</option>
                  </select>
                </label>
              ) : null}
            </div>

            <label className="tl-field">
              Note
              <textarea
                className="tl-textarea"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Document your triage findings…"
              />
            </label>

            <div>
              <button
                type="submit"
                className="tl-btn tl-btn--primary tl-btn--sm"
                disabled={updateAlert.isPending}
              >
                {updateAlert.isPending ? 'Saving…' : 'Save Alert Update'}
              </button>
            </div>
          </form>
        </section>
      ) : null}
    </main>
  )
}
