import { useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { getGetMeQueryKey, useLogin } from '../api/generated/auth/auth'
import { ApiError, sanitizeReturnPath } from '../api/http'
import { ROUTES } from '../data/site'
import './Console.css'

export default function Login() {
  const navigate = useNavigate()
  const location = useLocation()
  const queryClient = useQueryClient()
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [errorMessage, setErrorMessage] = useState<string | null>(null)

  const state = location.state as { from?: unknown } | null
  const destination = sanitizeReturnPath(state?.from, ROUTES.dashboard)

  const login = useLogin({
    mutation: {
      onSuccess: (user) => {
        setErrorMessage(null)
        queryClient.setQueryData(getGetMeQueryKey(), user)
        navigate(destination, { replace: true })
      },
      onError: (error) => {
        if (error instanceof ApiError && (error.status === 401 || error.status === 422)) {
          setErrorMessage(error.body?.detail ?? 'Invalid email or password.')
        } else {
          setErrorMessage('Unable to reach the ThreatLens server. Please try again.')
        }
      },
    },
  })

  function handleSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setErrorMessage(null)
    login.mutate({
      data: {
        email: email.trim(),
        password,
      },
    })
  }

  return (
    <main id="main-content" className="tl-login">
      <div className="tl-panel tl-card tl-login__card">
        <header>
          <p className="tl-kicker">
            <span className="tl-kicker__dot" aria-hidden="true" />
            ThreatLens Console
          </p>
          <h1 style={{ marginTop: 14, fontSize: '1.65rem' }}>Log in to ThreatLens</h1>
          <p className="tl-console__subtitle">
            Sign in with your provisioned ThreatLens account to review alerts, devices, and
            incidents.
          </p>
        </header>

        {errorMessage ? (
          <div className="tl-banner tl-banner--error" role="alert">
            <span>{errorMessage}</span>
          </div>
        ) : null}

        <form onSubmit={handleSubmit} className="tl-console" style={{ gap: 14 }}>
          <label className="tl-field">
            Email
            <input
              className="tl-input"
              type="email"
              name="email"
              autoComplete="username"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </label>

          <label className="tl-field">
            Password
            <input
              className="tl-input"
              type="password"
              name="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </label>

          <button
            type="submit"
            className="tl-btn tl-btn--primary tl-btn--block"
            disabled={login.isPending}
          >
            {login.isPending ? 'Signing in…' : 'Sign in'}
          </button>
        </form>
      </div>
    </main>
  )
}
