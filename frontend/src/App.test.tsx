import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest'
import App from './App'

// jsdom has neither of these.
beforeAll(() => {
  vi.stubGlobal('scrollTo', vi.fn())
  vi.stubGlobal(
    'IntersectionObserver',
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  )
})
afterEach(cleanup)

function open(path: string) {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <App />
    </MemoryRouter>,
  )
}

const dashboardNav = () => screen.queryByRole('navigation', { name: 'Dashboard' })

describe('routes', () => {
  it.each([
    ['/dashboard', 'ThreatLens Dashboard'],
    ['/dashboard/alerts', 'Alerts'],
    ['/dashboard/alerts/42', 'Alert detail'],
    ['/dashboard/devices', 'Devices'],
    ['/dashboard/incidents', 'Incidents'],
    ['/dashboard/incidents/42', 'Incident detail'],
  ])('%s renders inside the app shell', async (path, title) => {
    open(path)
    expect((await screen.findByRole('heading', { level: 1 })).textContent).toBe(title)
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
