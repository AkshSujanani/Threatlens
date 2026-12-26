import { Suspense } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { ROUTES } from '../data/site'
import './AppShell.css'

const LINKS = [
  { label: 'Overview', to: ROUTES.dashboard },
  { label: 'Alerts', to: ROUTES.alerts },
  { label: 'Devices', to: ROUTES.devices },
  { label: 'Incidents', to: ROUTES.incidents },
] as const

/** Signed-in area. Phase 0 stub: Stage 1B designs it. Each page renders its own <main>. */
export function AppShell() {
  return (
    <div className="tl-app">
      <nav className="tl-app__nav" aria-label="Dashboard">
        {LINKS.map(({ label, to }) => (
          <NavLink key={to} to={to} end={to === ROUTES.dashboard} className="tl-app__link">
            {label}
          </NavLink>
        ))}
      </nav>

      <Suspense fallback={<p className="tl-app__loading">Loading…</p>}>
        <Outlet />
      </Suspense>
    </div>
  )
}
