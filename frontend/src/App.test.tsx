import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import App from './App'
import { DEMO_USERS } from './mocks/fixtures'
import { setMockUser } from './mocks/handlers'

function open(path: string) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

const dashboardNav = () => screen.queryByRole('navigation', { name: 'Dashboard' })

describe('routes', () => {
  it.each([
    ['/dashboard', 'ThreatLens Dashboard'],
    ['/dashboard/alerts', 'Alerts'],
    ['/dashboard/alerts/0198f3a5-0000-7000-8000-000000000001', 'Brute force followed by success'],
    ['/dashboard/devices', 'Devices'],
    ['/dashboard/incidents', 'Incidents'],
    [
      '/dashboard/incidents/0198f3a6-0000-7000-8000-000000000001',
      'Incident #101',
    ],
  ])('%s renders inside the app shell when authenticated', async (path, title) => {
    setMockUser(DEMO_USERS.analyst)
    open(path)
    const heading = await screen.findByRole('heading', { level: 1 })
    expect(heading.textContent).toContain(title)
    expect(dashboardNav()).not.toBeNull()
    expect(screen.queryByRole('contentinfo')).toBeNull()
  })

  it.each([
    ['/login', 'Log in to ThreatLens'],
    ['/downloads', 'ThreatLens agents & integrations'],
    ['/signup', 'Page not found'],
    ['/dashboard/nope', 'Page not found'],
  ])('%s renders inside the marketing layout', (path, title) => {
    open(path)
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe(title)
    expect(dashboardNav()).toBeNull()
    expect(screen.queryByRole('contentinfo')).not.toBeNull()
  })

  it('has no sign-up link on the home page', () => {
    const { container } = open('/')
    expect(container.querySelector('a[href="/signup"]')).toBeNull()
    expect(container.querySelector('a[href="/login"]')).not.toBeNull()
  })
})
