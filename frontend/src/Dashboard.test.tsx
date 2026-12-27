import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { HttpResponse, http } from 'msw/http'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { sanitizeReturnPath } from './api/http'
import App from './App'
import { DEMO_USERS, XSS_PAYLOAD } from './mocks/fixtures'
import { setMockUser } from './mocks/handlers'
import { server } from './mocks/server'

function renderApp(initialEntries: (string | { pathname: string; state?: unknown })[]) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  })
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={initialEntries}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>,
  )
}

describe('auth & RequireAuth', () => {
  it('redirects unauthenticated users from /dashboard to /login', async () => {
    renderApp(['/dashboard/alerts'])
    expect(await screen.findByRole('heading', { level: 1, name: 'Log in to ThreatLens' })).toBeVisible()
  })

  it('shows Backend unavailable without redirecting when /auth/me returns 500', async () => {
    server.use(
      http.get('*/api/v1/auth/me', () =>
        HttpResponse.json(
          { code: 'internal_error', detail: 'Boom', errors: [], request_id: 'r1' },
          { status: 500 },
        ),
      ),
    )
    renderApp(['/dashboard'])
    expect(await screen.findByRole('heading', { level: 1, name: 'Backend unavailable' })).toBeVisible()
  })

  it('shows inline 401 error on wrong password and succeeds with valid login', async () => {
    const user = userEvent.setup()
    renderApp(['/login'])

    await user.type(screen.getByLabelText('Email'), 'analyst@threatlens.local')
    await user.type(screen.getByLabelText('Password'), 'wrong-password')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid email or password.')

    await user.clear(screen.getByLabelText('Password'))
    await user.type(screen.getByLabelText('Password'), 'correct-horse-battery')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'ThreatLens Dashboard' })).toBeVisible()
  })

  it('validates return paths to prevent open redirects', () => {
    expect(sanitizeReturnPath('/dashboard/alerts?status=open')).toBe('/dashboard/alerts?status=open')
    expect(sanitizeReturnPath('https://evil.example')).toBe('/dashboard')
    expect(sanitizeReturnPath('//evil.example')).toBe('/dashboard')
    expect(sanitizeReturnPath('/\\evil')).toBe('/dashboard')
  })
})

describe('Alerts & stored XSS defense', () => {
  it('renders severity and risk_level as text labels and escapes XSS payloads', async () => {
    setMockUser(DEMO_USERS.analyst)
    const { container } = renderApp(['/dashboard/alerts'])

    expect((await screen.findAllByText(/Severity: high/)).length).toBeGreaterThanOrEqual(1)
    expect(screen.getByText(/Risk: CRITICAL \(84\.1\)/)).toBeVisible()
    expect(screen.getAllByText('Synthetic').length).toBeGreaterThanOrEqual(1)
    // XSS payload must be rendered strictly as text, never parsed as an <img> element.
    expect(screen.getByText((t) => t.includes(XSS_PAYLOAD))).toBeVisible()
    expect(container.querySelector('img[src="x"]')).toBeNull()
  })

  it('verifies 5-part breakdown sum, ML disclaimer, verdict requirement, and XSS on detail view', async () => {
    setMockUser(DEMO_USERS.analyst)
    const user = userEvent.setup()
    const { container } = renderApp(['/dashboard/alerts/0198f3a5-0000-7000-8000-000000000001'])

    const sum = await screen.findByTestId('risk-breakdown-sum')
    expect(sum.textContent).toBe('84.1')
    expect(screen.getByText(/not a probability of attack/i)).toBeVisible()
    expect(container.querySelector('img[src="x"]')).toBeNull()

    // Closing without selecting a verdict is blocked inline.
    await user.click(screen.getByRole('button', { name: 'Save Alert Update' }))
    expect(await screen.findByRole('alert')).toHaveTextContent(/verdict is required/i)

    await user.selectOptions(screen.getByLabelText(/Verdict/), 'true_positive')
    await user.click(screen.getByRole('button', { name: 'Save Alert Update' }))
    expect(await screen.findByText('Status: closed')).toBeVisible()
  })

  it('hides raw evidence events for user role', async () => {
    setMockUser(DEMO_USERS.user)
    renderApp(['/dashboard/alerts/0198f3a5-0000-7000-8000-000000000001'])
    expect(await screen.findByText(/hidden for your role/i)).toBeVisible()
  })
})

describe('Devices', () => {
  it('shows Synthetic and Offline badges and lets admins generate a one-time tle_ token', async () => {
    setMockUser(DEMO_USERS.administrator)
    const user = userEvent.setup()
    renderApp(['/dashboard/devices'])

    expect(await screen.findByText('SIM-WIN-01')).toBeVisible()
    expect(screen.getByText('Synthetic')).toBeVisible()
    expect(screen.getByText('Offline (>180s)')).toBeVisible()

    await user.click(screen.getByRole('button', { name: 'Add Device' }))
    const dialog = screen.getByRole('dialog', { name: 'Add Device' })
    await user.click(within(dialog).getByRole('button', { name: 'Generate Enrolment Token' }))
    const tokenEl = await within(dialog).findByTestId('enrolment-token-value')
    expect(tokenEl.textContent).toMatch(/^tle_/)
  })
})

describe('Incidents & optimistic locking', () => {
  it('supports allowed state transitions and displays a 409 conflict banner', async () => {
    setMockUser(DEMO_USERS.analyst)
    const user = userEvent.setup()
    renderApp(['/dashboard/incidents/0198f3a6-0000-7000-8000-000000000001'])

    expect(await screen.findByText('State: investigating')).toBeVisible()
    await user.click(screen.getByRole('button', { name: 'Move to resolved' }))
    expect(await screen.findByText('State: resolved')).toBeVisible()

    // Reopening from resolved prompts for a reason.
    await user.click(screen.getByRole('button', { name: 'Move to investigating' }))
    expect(screen.getByLabelText(/Reason for reopening/)).toBeVisible()

    // Simulate a concurrent edit returning 409 Conflict.
    server.use(
      http.patch('*/api/v1/incidents/:id', () =>
        HttpResponse.json(
          {
            code: 'version_conflict',
            detail: 'This incident was updated elsewhere.',
            errors: [],
            request_id: 'r-409',
          },
          { status: 409 },
        ),
      ),
    )
    await user.type(screen.getByLabelText(/Reason for reopening/), 'New indicator observed')
    await user.click(screen.getByRole('button', { name: 'Confirm reopen' }))
    const alert = await screen.findByRole('alert')
    expect(alert).toHaveTextContent(/updated elsewhere/i)
    expect(within(alert).getByRole('button', { name: 'Refresh incident' })).toBeVisible()
  })
})
