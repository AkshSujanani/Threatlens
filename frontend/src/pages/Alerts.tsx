import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useListAlerts } from '../api/generated/alerts/alerts'
import type { AlertStatus, RiskLevel, Severity } from '../api/generated/model'
import { MlStatusBadge, RiskLevelBadge, SeverityBadge } from '../components/RiskBadges'
import { ROUTES } from '../data/site'
import './Console.css'

export default function Alerts() {
  const [status, setStatus] = useState<AlertStatus | ''>('')
  const [severity, setSeverity] = useState<Severity | ''>('')
  const [riskLevel, setRiskLevel] = useState<RiskLevel | ''>('')
  const [cursor, setCursor] = useState<string | null>(null)
  const [history, setHistory] = useState<(string | null)[]>([])

  const query = useListAlerts(
    {
      limit: 25,
      cursor: cursor ?? undefined,
      status: status || undefined,
      severity: severity || undefined,
      risk_level: riskLevel || undefined,
    },
    {
      query: {
        refetchInterval: 10_000,
      },
    },
  )

  function resetPagination() {
    setCursor(null)
    setHistory([])
  }

  return (
    <main id="main-content" className="tl-console">
      <header className="tl-console__header">
        <div>
          <h1>Alerts</h1>
          <p className="tl-console__subtitle">
            Polls every 10 seconds. Severity reflects the rule; risk level reflects the scored
            context.
          </p>
        </div>
      </header>

      <section className="tl-card" aria-label="Alert filters">
        <div className="tl-filters">
          <label className="tl-field">
            Status
            <select
              className="tl-select"
              value={status}
              onChange={(e) => {
                setStatus(e.target.value as AlertStatus | '')
                resetPagination()
              }}
            >
              <option value="">All statuses</option>
              <option value="open">open</option>
              <option value="acknowledged">acknowledged</option>
              <option value="closed">closed</option>
            </select>
          </label>

          <label className="tl-field">
            Severity
            <select
              className="tl-select"
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value as Severity | '')
                resetPagination()
              }}
            >
              <option value="">All severities</option>
              <option value="informational">informational</option>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
          </label>

          <label className="tl-field">
            Risk level
            <select
              className="tl-select"
              value={riskLevel}
              onChange={(e) => {
                setRiskLevel(e.target.value as RiskLevel | '')
                resetPagination()
              }}
            >
              <option value="">All risk levels</option>
              <option value="LOW">LOW</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="HIGH">HIGH</option>
              <option value="CRITICAL">CRITICAL</option>
            </select>
          </label>
        </div>
      </section>

      {query.isPending ? <p className="tl-card__meta">Loading alerts…</p> : null}
      {query.isError ? (
        <div className="tl-banner tl-banner--error" role="alert">
          <span>Failed to load alerts: {query.error.message}</span>
        </div>
      ) : null}

      {query.data ? (
        <>
          <div className="tl-table-wrap">
            <table className="tl-table">
              <thead>
                <tr>
                  <th scope="col">Alert</th>
                  <th scope="col">Device</th>
                  <th scope="col">Severity</th>
                  <th scope="col">Risk Level</th>
                  <th scope="col">ML Status</th>
                  <th scope="col">Status</th>
                  <th scope="col">Events</th>
                </tr>
              </thead>
              <tbody>
                {query.data.items.length === 0 ? (
                  <tr>
                    <td colSpan={7}>No alerts match the selected filters.</td>
                  </tr>
                ) : (
                  query.data.items.map((alert) => (
                    <tr key={alert.id}>
                      <td>
                        <Link to={`${ROUTES.alerts}/${alert.id}`} className="tl-table__link">
                          {alert.title}
                        </Link>
                        {alert.rule_id ? (
                          <div className="tl-card__meta">{alert.rule_id}</div>
                        ) : (
                          <div className="tl-card__meta">ML-only</div>
                        )}
                      </td>
                      <td>
                        <span>{alert.device_hostname}</span>
                        {alert.synthetic ? (
                          <div>
                            <span className="tl-pill tl-pill--medium">Synthetic</span>
                          </div>
                        ) : null}
                      </td>
                      <td>
                        <SeverityBadge severity={alert.severity} />
                      </td>
                      <td>
                        <RiskLevelBadge level={alert.risk_level} score={alert.risk_score} />
                      </td>
                      <td>
                        <MlStatusBadge status={alert.ml_status} />
                      </td>
                      <td>{alert.status}</td>
                      <td>{alert.event_count}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>

          <div className="tl-filters">
            <button
              type="button"
              className="tl-btn tl-btn--secondary tl-btn--sm"
              disabled={history.length === 0}
              onClick={() => {
                const prev = history[history.length - 1] ?? null
                setHistory((h) => h.slice(0, -1))
                setCursor(prev)
              }}
            >
              Previous page
            </button>
            <button
              type="button"
              className="tl-btn tl-btn--secondary tl-btn--sm"
              disabled={!query.data.next_cursor}
              onClick={() => {
                if (!query.data?.next_cursor) return
                setHistory((h) => [...h, cursor])
                setCursor(query.data.next_cursor)
              }}
            >
              Next page
            </button>
          </div>
        </>
      ) : null}
    </main>
  )
}
