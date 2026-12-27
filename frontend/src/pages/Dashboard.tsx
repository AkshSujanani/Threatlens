import { Suspense, lazy } from 'react'
import { Link } from 'react-router-dom'
import { useGetDetectionStatus, useGetOverview } from '../api/generated/dashboard/dashboard'
import { RiskLevelBadge, SeverityBadge } from '../components/RiskBadges'
import { ROUTES } from '../data/site'
import './Console.css'

const AlertTrendChart = lazy(() => import('../components/AlertTrendChart'))

export default function Dashboard() {
  const overview = useGetOverview({
    query: {
      refetchInterval: 30_000,
    },
  })
  const detection = useGetDetectionStatus({
    query: {
      refetchInterval: 30_000,
    },
  })

  if (overview.isPending) {
    return (
      <main id="main-content" className="tl-console">
        <header className="tl-console__header">
          <h1>ThreatLens Dashboard</h1>
        </header>
        <p className="tl-card__meta">Loading overview…</p>
      </main>
    )
  }

  if (overview.isError || !overview.data) {
    return (
      <main id="main-content" className="tl-console">
        <h1>ThreatLens Dashboard</h1>
        <div className="tl-banner tl-banner--error" role="alert">
          <span>Failed to load overview metrics.</span>
        </div>
      </main>
    )
  }

  const data = overview.data
  const maxRiskCount = Math.max(1, ...data.open_alerts_by_risk_level.map((r) => r.count))
  const queue = detection.data?.queue

  return (
    <main id="main-content" className="tl-console">
      <header className="tl-console__header">
        <div>
          <h1>ThreatLens Dashboard</h1>
          <p className="tl-console__subtitle">
            Live overview polling every 30 seconds across your authorized endpoints.
          </p>
        </div>
      </header>

      {queue && queue.dead > 0 ? (
        <div className="tl-banner tl-banner--warn" role="alert">
          <span>
            Queue warning: {queue.dead} dead ingest batch(es) require operator attention.
          </span>
        </div>
      ) : null}

      <section className="tl-grid-4" aria-label="Key metrics">
        <div className="tl-card tl-kpi">
          <span className="tl-kpi__label">Devices Online</span>
          <span className="tl-kpi__value">
            {data.devices_online} / {data.devices_total}
          </span>
        </div>
        <div className="tl-card tl-kpi">
          <span className="tl-kpi__label">Open Incidents</span>
          <span className="tl-kpi__value">{data.open_incidents}</span>
        </div>
        <div className="tl-card tl-kpi">
          <span className="tl-kpi__label">Queue Depth</span>
          <span className="tl-kpi__value">{queue ? queue.queued : '—'}</span>
        </div>
        <div className="tl-card tl-kpi">
          <span className="tl-kpi__label">ML Model</span>
          <span className="tl-kpi__value" style={{ fontSize: '1.25rem' }}>
            {detection.data?.model_state === 'unavailable'
              ? 'ML: not trained'
              : (detection.data?.model_state ?? '—')}
          </span>
        </div>
      </section>

      <div className="tl-grid-2">
        <section className="tl-card" aria-label="Open alerts by risk level">
          <h2>Open Alerts by Risk Level</h2>
          <div className="tl-bars">
            {data.open_alerts_by_risk_level.map((item) => {
              const pct = Math.round((item.count / maxRiskCount) * 100)
              const cls = item.risk_level.toLowerCase()
              return (
                <div key={item.risk_level} className="tl-bar-row">
                  <span>{item.risk_level}</span>
                  <span className="tl-bar-track" aria-hidden="true">
                    <span
                      className={`tl-bar-fill tl-bar-fill--${cls}`}
                      style={{ width: `${pct}%`, display: 'block' }}
                    />
                  </span>
                  <span>{item.count}</span>
                </div>
              )
            })}
          </div>
        </section>

        <section className="tl-card" aria-label="Alert trend last 24 hours">
          <h2>Alerts Created (Last 24h)</h2>
          <Suspense fallback={<p className="tl-card__meta">Loading chart…</p>}>
            <AlertTrendChart data={data.alert_trend} />
          </Suspense>
        </section>
      </div>

      <section className="tl-card" aria-label="Recent alerts">
        <div className="tl-console__header" style={{ marginBottom: 12 }}>
          <h2 style={{ marginBottom: 0 }}>Recent Alerts</h2>
          <Link to={ROUTES.alerts} className="tl-table__link">
            View all alerts →
          </Link>
        </div>

        <div className="tl-table-wrap">
          <table className="tl-table">
            <thead>
              <tr>
                <th scope="col">Alert</th>
                <th scope="col">Device</th>
                <th scope="col">Severity</th>
                <th scope="col">Risk Level</th>
              </tr>
            </thead>
            <tbody>
              {data.recent_alerts.map((alert) => (
                <tr key={alert.id}>
                  <td>
                    <Link to={`${ROUTES.alerts}/${alert.id}`} className="tl-table__link">
                      {alert.title}
                    </Link>
                  </td>
                  <td>
                    {alert.device_hostname}{' '}
                    {alert.synthetic ? (
                      <span className="tl-pill tl-pill--medium">Synthetic</span>
                    ) : null}
                  </td>
                  <td>
                    <SeverityBadge severity={alert.severity} />
                  </td>
                  <td>
                    <RiskLevelBadge level={alert.risk_level} score={alert.risk_score} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </main>
  )
}
