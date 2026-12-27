import { Navigate, Outlet, useLocation } from 'react-router-dom'
import { useGetMe } from '../api/generated/auth/auth'
import { ApiError } from '../api/http'
import { ROUTES } from '../data/site'

/**
 * Auth guard around /dashboard routes.
 * - Pending -> "Checking session…"
 * - 401 -> redirects to /login preserving the requested relative path
 * - Network / 5xx -> shows "Backend unavailable" without logging the user out
 *
 * This is UX only; the backend enforces authentication and RBAC on every route.
 */
export function RequireAuth() {
  const location = useLocation()
  const me = useGetMe({
    query: {
      retry: false,
      staleTime: 30_000,
    },
  })

  if (me.isPending) {
    return (
      <main id="main-content" className="tl-app__status" aria-busy="true">
        <p>Checking session…</p>
      </main>
    )
  }

  if (me.isError) {
    const isUnauthorized = me.error instanceof ApiError && me.error.status === 401
    if (isUnauthorized) {
      const from = `${location.pathname}${location.search}`
      return <Navigate to={ROUTES.login} replace state={{ from }} />
    }
    return (
      <main id="main-content" className="tl-app__status" role="alert">
        <h1>Backend unavailable</h1>
        <p>
          ThreatLens could not reach the API server. Your session has not been cleared; retry once
          the backend is reachable.
        </p>
        <button type="button" className="tl-btn tl-btn--secondary" onClick={() => void me.refetch()}>
          Retry connection
        </button>
      </main>
    )
  }

  return <Outlet />
}
