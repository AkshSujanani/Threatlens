import { Outlet } from 'react-router-dom'

/**
 * Guard around every /dashboard route. Phase 0 stub: it lets everyone through, and the pages
 * behind it hold no data. Stage 1B checks `useGetMe` and redirects to /login on a 401.
 *
 * This is only for navigation. The API enforces access on every request.
 */
export function RequireAuth() {
  return <Outlet />
}
