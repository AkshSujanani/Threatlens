import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { StrictMode } from 'react'
import { createRoot } from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import { ApiError } from './api/http'
import App from './App'
import './index.css'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      retry(failureCount, error) {
        if (error instanceof ApiError && [401, 403, 404, 409, 422].includes(error.status)) {
          return false
        }
        return failureCount < 1
      },
    },
  },
})

async function start() {
  if (import.meta.env.DEV && import.meta.env.VITE_API_MOCK === '1') {
    const { network } = await import('virtual:msw')
    const { handlers } = await import('./mocks/handlers')
    network.configure({ handlers, onUnhandledFrame: 'bypass' })
    await network.enable()
  }

  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <BrowserRouter>
          <App />
        </BrowserRouter>
      </QueryClientProvider>
    </StrictMode>,
  )
}

void start()
