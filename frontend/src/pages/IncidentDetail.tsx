import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { useGetMe } from '../api/generated/auth/auth'
import {
  getGetIncidentQueryKey,
  getListIncidentsQueryKey,
  useAddIncidentNote,
  useGetIncident,
  useUpdateIncident,
} from '../api/generated/incidents/incidents'
import type { IncidentState } from '../api/generated/model'
import { ApiError } from '../api/http'
import { RiskLevelBadge, SeverityBadge } from '../components/RiskBadges'
import { ROUTES } from '../data/site'
import './Console.css'

const ALLOWED_NEXT_STATES: Record<IncidentState, IncidentState[]> = {
  new: ['investigating', 'false_positive'],
  investigating: ['contained', 'resolved', 'false_positive'],
  contained: ['investigating', 'resolved'],
  resolved: ['investigating'],
  false_positive: ['investigating'],
}

export default function IncidentDetail() {
  const { id = '' } = useParams()
  const queryClient = useQueryClient()
  const me = useGetMe({ query: { retry: false } })
  const canEdit = me.data?.role === 'analyst' || me.data?.role === 'administrator'

  const incidentQuery = useGetIncident(id, {
    query: {
      enabled: Boolean(id),
    },
  })

  const [pendingState, setPendingState] = useState<IncidentState | null>(null)
  const [transitionNote, setTransitionNote] = useState('')
  const [newNote, setNewNote] = useState('')
  const [conflictMessage, setConflictMessage] = useState<string | null>(null)
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  const updateIncident = useUpdateIncident({
    mutation: {
      onSuccess: () => {
        setConflictMessage(null)
        setErrorMessage(null)
        setPendingState(null)
        setTransitionNote('')
        void queryClient.invalidateQueries({ queryKey: getGetIncidentQueryKey(id) })
        void queryClient.invalidateQueries({ queryKey: getListIncidentsQueryKey() })
      },
      onError: (error) => {
        if (error instanceof ApiError && error.status === 409) {
          setConflictMessage(
            error.body?.detail ??
              'Conflict: this incident was modified elsewhere. Refresh to load the latest version.',
          )
          return
        }
        setErrorMessage(error.message)
      },
    },
  })

  const addNote = useAddIncidentNote({
    mutation: {
      onSuccess: () => {
        setErrorMessage(null)
        setNewNote('')
        void queryClient.invalidateQueries({ queryKey: getGetIncidentQueryKey(id) })
      },
      onError: (error) => setErrorMessage(error.message),
    },
  })

  if (incidentQuery.isPending) {
    return (
      <main id="main-content" className="tl-console">
        <p className="tl-card__meta">Loading incident…</p>
      </main>
    )
  }

  if (incidentQuery.isError || !incidentQuery.data) {
    return (
      <main id="main-content" className="tl-console">
        <div className="tl-banner tl-banner--error" role="alert">
          <span>Could not load incident details.</span>
        </div>
      </main>
    )
  }

  const incident = incidentQuery.data
  const nextStates = ALLOWED_NEXT_STATES[incident.state]
  const isClosed = incident.state === 'resolved' || incident.state === 'false_positive'

  function handleTransitionClick(target: IncidentState) {
    if (isClosed && target === 'investigating') {
      // Prompt for reason when reopening a closed incident.
      setPendingState(target)
      return
    }
    updateIncident.mutate({
      incidentId: incident.id,
      data: {
        version: incident.version,
        state: target,
        note: transitionNote.trim() || null,
      },
    })
  }

  function confirmReopen(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (!pendingState) return
    if (!transitionNote.trim()) {
      setErrorMessage('Please provide a reason before reopening this incident.')
      return
    }
    updateIncident.mutate({
      incidentId: incident.id,
      data: {
        version: incident.version,
        state: pendingState,
        note: transitionNote.trim(),
      },
    })
  }

  return (
    <main id="main-content" className="tl-console">
      <header className="tl-console__header">
        <div>
          <Link to={ROUTES.incidents} className="tl-table__link">
            ← Back to Incidents
          </Link>
          <h1 style={{ marginTop: 8 }}>
            Incident #{incident.number}: {incident.title}
          </h1>
          <div className="tl-badges" style={{ marginTop: 10 }}>
            <span className="tl-pill tl-pill--low">State: {incident.state}</span>
            <RiskLevelBadge level={incident.risk_level} score={incident.risk_score} />
            <span className="tl-pill tl-pill--muted">Version {incident.version}</span>
            <span className="tl-card__meta">
              Assigned: {incident.assigned_to?.email ?? 'Unassigned'}
            </span>
          </div>
        </div>

        {canEdit ? (
          <button
            type="button"
            className="tl-btn tl-btn--secondary tl-btn--sm"
            disabled={updateIncident.isPending}
            onClick={() =>
              updateIncident.mutate({
                incidentId: incident.id,
                data: { version: incident.version, assign_to_me: true },
              })
            }
          >
            Assign to me
          </button>
        ) : null}
      </header>

      {conflictMessage ? (
        <div className="tl-banner tl-banner--warn" role="alert">
          <span>{conflictMessage}</span>
          <button
            type="button"
            className="tl-btn tl-btn--secondary tl-btn--sm"
            onClick={() => {
              setConflictMessage(null)
              void incidentQuery.refetch()
            }}
          >
            Refresh incident
          </button>
        </div>
      ) : null}

      {errorMessage ? (
        <div className="tl-banner tl-banner--error" role="alert">
          <span>{errorMessage}</span>
        </div>
      ) : null}

      {canEdit ? (
        <section className="tl-card" aria-label="State transitions">
          <h2>Transitions</h2>
          <div className="tl-filters">
            {nextStates.map((target) => (
              <button
                key={target}
                type="button"
                className="tl-btn tl-btn--secondary tl-btn--sm"
                disabled={updateIncident.isPending}
                onClick={() => handleTransitionClick(target)}
              >
                Move to {target}
              </button>
            ))}
          </div>

          {pendingState ? (
            <form onSubmit={confirmReopen} className="tl-console" style={{ gap: 10, marginTop: 14 }}>
              <label className="tl-field">
                Reason for reopening to {pendingState}
                <textarea
                  className="tl-textarea"
                  value={transitionNote}
                  onChange={(e) => setTransitionNote(e.target.value)}
                  required
                  placeholder="Why is this incident being reopened?"
                />
              </label>
              <div className="tl-filters">
                <button type="submit" className="tl-btn tl-btn--primary tl-btn--sm">
                  Confirm reopen
                </button>
                <button
                  type="button"
                  className="tl-btn tl-btn--ghost tl-btn--sm"
                  onClick={() => setPendingState(null)}
                >
                  Cancel
                </button>
              </div>
            </form>
          ) : null}
        </section>
      ) : null}

      <div className="tl-grid-2">
        <section className="tl-card">
          <h2>Linked Alerts ({incident.alerts.length})</h2>
          <ul className="tl-timeline">
            {incident.alerts.map((alert) => (
              <li key={alert.id} className="tl-timeline__item">
                <Link to={`${ROUTES.alerts}/${alert.id}`} className="tl-table__link">
                  {alert.title}
                </Link>
                <div className="tl-badges" style={{ marginTop: 6 }}>
                  <SeverityBadge severity={alert.severity} />
                  <RiskLevelBadge level={alert.risk_level} score={alert.risk_score} />
                </div>
              </li>
            ))}
          </ul>
        </section>

        <section className="tl-card">
          <h2>Timeline</h2>
          <ul className="tl-timeline">
            {incident.timeline.map((entry) => (
              <li key={entry.id} className="tl-timeline__item">
                <div className="tl-timeline__meta">
                  {new Date(entry.at).toLocaleString()} · {entry.actor_label} · {entry.kind}
                </div>
                {entry.from_state || entry.to_state ? (
                  <div>
                    State: {entry.from_state ?? 'none'} → {entry.to_state ?? 'none'}
                  </div>
                ) : null}
                {entry.note ? <p>{entry.note}</p> : null}
              </li>
            ))}
          </ul>

          {canEdit ? (
            <form
              onSubmit={(e) => {
                e.preventDefault()
                if (!newNote.trim()) return
                addNote.mutate({ incidentId: incident.id, data: { note: newNote.trim() } })
              }}
              className="tl-console"
              style={{ gap: 10, marginTop: 16 }}
            >
              <label className="tl-field">
                Add Note
                <textarea
                  className="tl-textarea"
                  value={newNote}
                  onChange={(e) => setNewNote(e.target.value)}
                  placeholder="Record investigation update…"
                />
              </label>
              <div>
                <button
                  type="submit"
                  className="tl-btn tl-btn--primary tl-btn--sm"
                  disabled={addNote.isPending}
                >
                  {addNote.isPending ? 'Adding…' : 'Post Note'}
                </button>
              </div>
            </form>
          ) : null}
        </section>
      </div>
    </main>
  )
}
