import type { ErrorResponse } from './generated/model'

/** Any response outside 2xx. `body` is null when the server did not send the shared shape. */
export class ApiError<T extends ErrorResponse = ErrorResponse> extends Error {
  readonly status: number
  readonly body: T | null

  constructor(status: number, body: T | null) {
    super(body?.detail ?? `Request failed with status ${status}`)
    this.name = 'ApiError'
    this.status = status
    this.body = body
  }
}

/** Orval reads this name and uses it as the error type of every generated hook. */
export type ErrorType<T extends ErrorResponse> = ApiError<T>

/**
 * Transport used by every generated call. Phase 0 stub: Stage 1B adds the
 * `X-ThreatLens-CSRF` header on unsafe methods and its tests.
 */
export async function http<T>(url: string, options?: RequestInit): Promise<T> {
  const response = await fetch(url, { ...options, credentials: 'same-origin' })
  const text = await response.text()
  if (!response.ok) {
    throw new ApiError(response.status, parseError(text))
  }
  return (text ? JSON.parse(text) : undefined) as T
}

function parseError(text: string): ErrorResponse | null {
  try {
    const body: unknown = JSON.parse(text)
    return typeof body === 'object' && body !== null && 'code' in body
      ? (body as ErrorResponse)
      : null
  } catch {
    return null
  }
}
