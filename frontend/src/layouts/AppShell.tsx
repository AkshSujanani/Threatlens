import { useQueryClient } from '@tanstack/react-query'
import { Suspense } from 'react'
import { NavLink, Outlet, useNavigate } from 'react-router-dom'
import { useGetMe, useLogout } from '../api/generated/auth/auth'
import { Icon } from '../components/Icon'
import { ROUTES } from '../data/site'
import './AppShell.css'

const LINKS = [
  { label: 'Overview', to: ROUTES.dashboard },
  { label: 'Alerts', to: ROUTES.alerts },
  { label: 'Devices', to: ROUTES.devices },
  { label: 'Incidents', to: ROUTES.incidents },
] as const

/** Signed-in shell exposing strictly the five v0.1 screens plus Logout. */
export function AppShell() {
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const me = useGetMe({ query: { retry: false, staleTime: 30_000 } })
  const logout = useLogout({
    mutation: {
      onSettled: () => {
        queryClient.clear()
        navigate(ROUTES.login, { replace: true })
      },
    },
  })

  return (
    <div className="tl-app">
      <aside className="tl-app__sidebar">
        <div className="tl-app__brand">
          <Icon name="logo" size={20} />
          <span>ThreatLens</span>
        </div>

        <nav className="tl-app__nav" aria-label="Dashboard">
          {LINKS.map(({ label, to }) => (
            <NavLink key={to} to={to} end={to === ROUTES.dashboard} className="tl-app__link">
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="tl-app__footer">
          {me.data ? (
            <div className="tl-app__user">
              <span className="tl-app__user-email">{me.data.email}</span>
              <span className="tl-pill tl-pill--low">{me.data.role}</span>
            </div>
          ) : null}
          <button
            type="button"
            className="tl-btn tl-btn--secondary tl-btn--sm tl-btn--block"
            onClick={() => logout.mutate()}
            disabled={logout.isPending}
          >
            {logout.isPending ? 'Logging out…' : 'Logout'}
          </button>
        </div>
      </aside>

      <div className="tl-app__content">
        <Suspense fallback={<p className="tl-app__loading">Loading…</p>}>
          <Outlet />
        </Suspense>
      </div>
    </div>
  )
}
