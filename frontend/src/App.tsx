import { lazy } from 'react'
import { Route, Routes } from 'react-router-dom'
import { RequireAuth } from './components/RequireAuth'
import { ScrollManager } from './components/ScrollManager'
import { ROUTES } from './data/site'
import { AppShell } from './layouts/AppShell'
import { MarketingLayout } from './layouts/MarketingLayout'
import DownloadsPage from './pages/DownloadsPage'
import Home from './pages/Home'
import Login from './pages/Login'
import NotFound from './pages/NotFound'

// Lazy, so the public pages never download dashboard code.
const Dashboard = lazy(() => import('./pages/Dashboard'))
const Alerts = lazy(() => import('./pages/Alerts'))
const AlertDetail = lazy(() => import('./pages/AlertDetail'))
const Devices = lazy(() => import('./pages/Devices'))
const Incidents = lazy(() => import('./pages/Incidents'))
const IncidentDetail = lazy(() => import('./pages/IncidentDetail'))

/** Route table. Frozen after Phase 0: fill in the pages and layouts instead of editing this. */
export default function App() {
  return (
    <>
      <a className="tl-skip-link" href="#main-content">
        Skip to main content
      </a>

      <ScrollManager />

      <Routes>
        <Route element={<MarketingLayout />}>
          <Route
            path={ROUTES.home}
            element={
              <main id="main-content">
                <Home />
              </main>
            }
          />
          <Route path={ROUTES.downloads} element={<DownloadsPage />} />
          <Route path={ROUTES.login} element={<Login />} />
          <Route path="*" element={<NotFound />} />
        </Route>

        <Route element={<RequireAuth />}>
          <Route element={<AppShell />}>
            <Route path={ROUTES.dashboard} element={<Dashboard />} />
            <Route path={ROUTES.alerts} element={<Alerts />} />
            <Route path={`${ROUTES.alerts}/:id`} element={<AlertDetail />} />
            <Route path={ROUTES.devices} element={<Devices />} />
            <Route path={ROUTES.incidents} element={<Incidents />} />
            <Route path={`${ROUTES.incidents}/:id`} element={<IncidentDetail />} />
          </Route>
        </Route>
      </Routes>
    </>
  )
}
