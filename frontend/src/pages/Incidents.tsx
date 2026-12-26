import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useListIncidents } from '../api/generated/incidents/incidents'
import type { IncidentState, RiskLevel } from '../api/generated/model'
import { RiskLevelBadge } from '../components/RiskBadges'
import { ROUTES } from '../data/site'
import './Console.css'

export default function Incidents() {
  const [stateFilter, setStateFilter] = useState<IncidentState | ''>('')
  const [riskFilter, setRiskFilter] = useState<RiskLevel | ''>('')

  const query = useListIncidents(
    {
      limit: 50,
      state: stateFilter || undefined,
      risk_level: riskFilter || undefined,
    },
    {
      query: {
        refetchInterval: 30_000,
      },
    },
  )

  return (
    <main id="main-content" className="tl-console">
      <header className="tl-console__header">
        <div>
          <h1>Incidents</h1>
          <p className="tl-console__subtitle">
            Track grouped alerts through investigation, containment, resolution, or false-positive
            closure.
          </p>
        </div>
      </header>

      <section className="tl-card" aria-label="Incident filters">
        <div className="tl-filters">
          <label className="tl-field">
            State
            <select
              className="tl-select"
              value={stateFilter}
              onChange={(e) => setStateFilter(e.target.value as IncidentState | '')}
            >
              <option value="">All states</option>
              <option value="new">new</option>
              <option value="investigating">investigating</option>
              <option value="contained">contained</option>
              <option value="resolved">resolved</option>
              <option value="false_positive">false_positive</option>
            </select>
          </label>

          <label className="tl-field">
            Risk level
            <select
              className="tl-select"
              value={riskFilter}
              onChange={(e) => setRiskFilter(e.target.value as RiskLevel | '')}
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

      {query.isPending ? <p className="tl-card__meta">Loading incidents…</p> : null}
      {query.isError ? (
        <div className="tl-banner tl-banner--error" role="alert">
          <span>Failed to load incidents: {query.error.message}</span>
        </div>
      ) : null}

      {query.data ? (
        <div className="tl-table-wrap">
          <table className="tl-table">
            <thead>
              <tr>
                <th scope="col">Incident</th>
                <th scope="col">State</th>
                <th scope="col">Risk Level</th>
                <th scope="col">Assigned To</th>
                <th scope="col">Alerts</th>
                <th scope="col">Updated</th>
              </tr>
            </thead>
            <tbody>
              {query.data.items.length === 0 ? (
                <tr>
                  <td colSpan={6}>No incidents found.</td>
                </tr>
              ) : (
                query.data.items.map((inc) => (
                  <tr key={inc.id}>
                    <td>
                      <Link to={`${ROUTES.incidents}/${inc.id}`} className="tl-table__link">
                        #{inc.number} · {inc.title}
                      </Link>
                    </td>
                    <td>
                      <span className="tl-pill tl-pill--low">{inc.state}</span>
                    </td>
                    <td>
                      <RiskLevelBadge level={inc.risk_level} score={inc.risk_score} />
                    </td>
                    <td>{inc.assigned_to?.email ?? 'Unassigned'}</td>
                    <td>{inc.alert_count}</td>
                    <td>{new Date(inc.updated_at).toLocaleString()}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      ) : null}
    </main>
  )
}
