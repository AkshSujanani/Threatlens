import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useGetMe } from '../api/generated/auth/auth'
import {
  getGetDeviceQueryKey,
  getListDevicesQueryKey,
  useCreateEnrolmentToken,
  useGetDevice,
  useListDevices,
  useRevokeDevice,
  useUpdateDevice,
} from '../api/generated/devices/devices'
import type {
  ConfirmedControl,
  Criticality,
  DeviceKind,
  EnrolmentTokenCreated,
  Exposure,
} from '../api/generated/model'
import { RiskLevelBadge } from '../components/RiskBadges'
import './Console.css'

export default function Devices() {
  const queryClient = useQueryClient()
  const me = useGetMe({ query: { retry: false } })
  const isAdmin = me.data?.role === 'administrator'
  const canEdit = me.data?.role === 'analyst' || me.data?.role === 'administrator'

  const devicesQuery = useListDevices(
    { limit: 50 },
    {
      query: {
        refetchInterval: 30_000,
      },
    },
  )

  const [selectedId, setSelectedId] = useState<string | null>(null)
  const detailQuery = useGetDevice(selectedId ?? '', {
    query: {
      enabled: Boolean(selectedId),
      refetchInterval: 30_000,
    },
  })

  const [showAddModal, setShowAddModal] = useState(false)
  const [newDeviceKind, setNewDeviceKind] = useState<DeviceKind>('endpoint')
  const [issuedToken, setIssuedToken] = useState<EnrolmentTokenCreated | null>(null)
  const [actionError, setActionError] = useState<string | null>(null)

  const createToken = useCreateEnrolmentToken({
    mutation: {
      onSuccess: (created) => {
        setActionError(null)
        setIssuedToken(created)
      },
      onError: (err) => setActionError(err.message),
    },
  })

  const revoke = useRevokeDevice({
    mutation: {
      onSuccess: (_res, vars) => {
        setActionError(null)
        void queryClient.invalidateQueries({ queryKey: getListDevicesQueryKey() })
        void queryClient.invalidateQueries({ queryKey: getGetDeviceQueryKey(vars.deviceId) })
      },
      onError: (err) => setActionError(err.message),
    },
  })

  const updateDevice = useUpdateDevice({
    mutation: {
      onSuccess: (_res, vars) => {
        setActionError(null)
        void queryClient.invalidateQueries({ queryKey: getListDevicesQueryKey() })
        void queryClient.invalidateQueries({ queryKey: getGetDeviceQueryKey(vars.deviceId) })
      },
      onError: (err) => setActionError(err.message),
    },
  })

  const activeDevice = detailQuery.data

  function toggleControl(control: ConfirmedControl) {
    if (!activeDevice) return
    const exists = activeDevice.confirmed_controls.includes(control)
    const next = exists
      ? activeDevice.confirmed_controls.filter((c) => c !== control)
      : [...activeDevice.confirmed_controls, control]
    updateDevice.mutate({
      deviceId: activeDevice.id,
      data: { confirmed_controls: next },
    })
  }

  return (
    <main id="main-content" className="tl-console">
      <header className="tl-console__header">
        <div>
          <h1>Devices</h1>
          <p className="tl-console__subtitle">
            Polls every 30 seconds. Devices not heard from within 180 seconds display as offline.
          </p>
        </div>

        {isAdmin ? (
          <button
            type="button"
            className="tl-btn tl-btn--primary tl-btn--sm"
            onClick={() => {
              setIssuedToken(null)
              setActionError(null)
              setShowAddModal(true)
            }}
          >
            Add Device
          </button>
        ) : null}
      </header>

      {actionError ? (
        <div className="tl-banner tl-banner--error" role="alert">
          <span>{actionError}</span>
        </div>
      ) : null}

      {devicesQuery.isPending ? <p className="tl-card__meta">Loading devices…</p> : null}
      {devicesQuery.isError ? (
        <div className="tl-banner tl-banner--error" role="alert">
          <span>Failed to load devices: {devicesQuery.error.message}</span>
        </div>
      ) : null}

      {devicesQuery.data ? (
        <div className="tl-table-wrap">
          <table className="tl-table">
            <thead>
              <tr>
                <th scope="col">Hostname</th>
                <th scope="col">State</th>
                <th scope="col">Risk Level</th>
                <th scope="col">Criticality / Exposure</th>
                <th scope="col">Last Seen</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {devicesQuery.data.items.map((device) => (
                <tr key={device.id}>
                  <td>
                    <button
                      type="button"
                      className="tl-table__link"
                      style={{ background: 'none', border: 0, padding: 0, cursor: 'pointer' }}
                      onClick={() => setSelectedId(device.id)}
                    >
                      {device.hostname}
                    </button>
                    <div className="tl-badges" style={{ marginTop: 4 }}>
                      {device.kind === 'simulator' ? (
                        <span className="tl-pill tl-pill--medium">Synthetic</span>
                      ) : null}
                      {device.status === 'revoked' ? (
                        <span className="tl-pill tl-pill--critical">Revoked</span>
                      ) : null}
                    </div>
                  </td>
                  <td>
                    <span
                      className={`tl-pill ${device.online ? 'tl-pill--ok' : 'tl-pill--muted'}`}
                    >
                      {device.online ? 'Online' : 'Offline (>180s)'}
                    </span>
                  </td>
                  <td>
                    <RiskLevelBadge level={device.risk_level} score={device.risk_score} />
                  </td>
                  <td>
                    {device.criticality} / {device.exposure}
                  </td>
                  <td>
                    {device.last_seen_at
                      ? new Date(device.last_seen_at).toLocaleString()
                      : 'Never'}
                  </td>
                  <td>
                    <div className="tl-badges">
                      <button
                        type="button"
                        className="tl-btn tl-btn--secondary tl-btn--sm"
                        onClick={() => setSelectedId(device.id)}
                      >
                        Inspect
                      </button>
                      {isAdmin && device.status !== 'revoked' ? (
                        <button
                          type="button"
                          className="tl-btn tl-btn--secondary tl-btn--sm"
                          disabled={revoke.isPending}
                          onClick={() => revoke.mutate({ deviceId: device.id })}
                        >
                          Revoke
                        </button>
                      ) : null}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}

      {activeDevice ? (
        <section className="tl-card" aria-label="Device details">
          <div className="tl-console__header" style={{ marginBottom: 14 }}>
            <div>
              <h2>{activeDevice.hostname}</h2>
              <p className="tl-card__meta">
                {activeDevice.os_version} · Agent v{activeDevice.agent_version} · Consent v
                {activeDevice.consent_version}
              </p>
            </div>
            <button
              type="button"
              className="tl-btn tl-btn--ghost tl-btn--sm"
              onClick={() => setSelectedId(null)}
            >
              Close
            </button>
          </div>

          <div className="tl-grid-2">
            <div>
              <h3>Collector Health</h3>
              {activeDevice.agent_health ? (
                <ul className="tl-timeline" style={{ marginTop: 8 }}>
                  {activeDevice.agent_health.collectors.map((col) => (
                    <li key={col.name} className="tl-timeline__item">
                      <span>{col.name}: </span>
                      <span
                        className={`tl-pill ${
                          col.health === 'ok' ? 'tl-pill--ok' : 'tl-pill--high'
                        }`}
                      >
                        {col.health}
                      </span>
                    </li>
                  ))}
                  <li className="tl-card__meta">
                    Queue depth: {activeDevice.agent_health.queue_depth} · Dropped:{' '}
                    {activeDevice.agent_health.dropped_count} · Rejected:{' '}
                    {activeDevice.agent_health.rejected_count} · Mode:{' '}
                    {activeDevice.agent_health.command_line_mode}
                  </li>
                </ul>
              ) : (
                <p className="tl-card__meta">No heartbeat received yet.</p>
              )}

              <h3 style={{ marginTop: 16 }}>Rule Coverage</h3>
              <ul className="tl-timeline" style={{ marginTop: 8 }}>
                {activeDevice.rules.map((rule) => (
                  <li key={rule.rule_id} className="tl-timeline__item">
                    <strong>{rule.rule_id}</strong>{' '}
                    <span
                      className={`tl-pill ${
                        rule.state === 'active' ? 'tl-pill--ok' : 'tl-pill--critical'
                      }`}
                    >
                      {rule.state}
                    </span>
                    {rule.reason ? <div className="tl-card__meta">{rule.reason}</div> : null}
                  </li>
                ))}
              </ul>
            </div>

            {canEdit ? (
              <div>
                <h3>Asset Context &amp; Confirmed Controls</h3>
                <div className="tl-console" style={{ gap: 12, marginTop: 8 }}>
                  <label className="tl-field">
                    Criticality
                    <select
                      className="tl-select"
                      value={activeDevice.criticality}
                      onChange={(e) =>
                        updateDevice.mutate({
                          deviceId: activeDevice.id,
                          data: { criticality: e.target.value as Criticality },
                        })
                      }
                    >
                      <option value="low">low</option>
                      <option value="medium">medium</option>
                      <option value="high">high</option>
                      <option value="critical">critical</option>
                    </select>
                  </label>

                  <label className="tl-field">
                    Exposure
                    <select
                      className="tl-select"
                      value={activeDevice.exposure}
                      onChange={(e) =>
                        updateDevice.mutate({
                          deviceId: activeDevice.id,
                          data: { exposure: e.target.value as Exposure },
                        })
                      }
                    >
                      <option value="isolated">isolated</option>
                      <option value="internal">internal</option>
                      <option value="internet">internet</option>
                    </select>
                  </label>

                  <div>
                    <p className="tl-card__meta" style={{ marginBottom: 6 }}>
                      Confirmed controls (apply to TL-AUTH-* rules only):
                    </p>
                    <label style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <input
                        type="checkbox"
                        checked={activeDevice.confirmed_controls.includes('lockout_policy')}
                        onChange={() => toggleControl('lockout_policy')}
                      />
                      lockout_policy
                    </label>
                    <label style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 6 }}>
                      <input
                        type="checkbox"
                        checked={activeDevice.confirmed_controls.includes('mfa')}
                        onChange={() => toggleControl('mfa')}
                      />
                      mfa
                    </label>
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        </section>
      ) : null}

      {showAddModal ? (
        <div className="tl-modal-backdrop" role="dialog" aria-modal="true" aria-label="Add Device">
          <div className="tl-modal">
            <h2>Add Device (One-Time Enrolment Token)</h2>
            {!issuedToken ? (
              <>
                <label className="tl-field">
                  Device kind
                  <select
                    className="tl-select"
                    value={newDeviceKind}
                    onChange={(e) => setNewDeviceKind(e.target.value as DeviceKind)}
                  >
                    <option value="endpoint">endpoint</option>
                    <option value="simulator">simulator</option>
                  </select>
                </label>
                <div className="tl-filters">
                  <button
                    type="button"
                    className="tl-btn tl-btn--primary tl-btn--sm"
                    disabled={createToken.isPending}
                    onClick={() => createToken.mutate({ data: { kind: newDeviceKind } })}
                  >
                    {createToken.isPending ? 'Generating…' : 'Generate Enrolment Token'}
                  </button>
                  <button
                    type="button"
                    className="tl-btn tl-btn--secondary tl-btn--sm"
                    onClick={() => setShowAddModal(false)}
                  >
                    Cancel
                  </button>
                </div>
              </>
            ) : (
              <>
                <p className="tl-card__meta">
                  Copy this one-time <code>tle_</code> token now. It will not be shown again. Paste
                  it only into the hidden prompt of <code>threatlens-agent enrol</code>.
                </p>
                <div className="tl-code-box" data-testid="enrolment-token-value">
                  {issuedToken.token}
                </div>
                <p className="tl-card__meta">
                  Expires: {new Date(issuedToken.expires_at).toLocaleString()}
                </p>
                <button
                  type="button"
                  className="tl-btn tl-btn--primary tl-btn--sm"
                  onClick={() => {
                    setIssuedToken(null)
                    setShowAddModal(false)
                  }}
                >
                  Done
                </button>
              </>
            )}
          </div>
        </div>
      ) : null}
    </main>
  )
}
