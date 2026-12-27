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

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE'])

/**
 * Shared transport used by every generated React Query hook.
 * - Uses relative same-origin URLs with `credentials: 'same-origin'`.
 * - Adds `X-ThreatLens-CSRF: 1` on unsafe methods (including login).
 * - Parses the backend `{detail, code, request_id, errors}` error envelope.
 */
export async function http<T>(url: string, options?: RequestInit): Promise<T> {
  const method = (options?.method ?? 'GET').toUpperCase()
  const headers = new Headers(options?.headers)
  if (UNSAFE_METHODS.has(method) && !headers.has('X-ThreatLens-CSRF')) {
    headers.set('X-ThreatLens-CSRF', '1')
  }

  const response = await fetch(url, {
    ...options,
    method,
    headers,
    credentials: 'same-origin',
  })
  const text = await response.text()
  if (!response.ok) {
    throw new ApiError(response.status, parseError(text))
  }
  return (text ? JSON.parse(text) : undefined) as T
}

function parseError(text: string): ErrorResponse | null {
  try {
    const body: unknown = JSON.parse(text)
    if (
      typeof body === 'object' &&
      body !== null &&
      'detail' in body &&
      'code' in body &&
      'request_id' in body &&
      'errors' in body
    ) {
      return body as ErrorResponse
    }
    return null
  } catch {
    return null
  }
}

/** Validate redirect target so post-login navigation stays strictly inside the app. */
export function sanitizeReturnPath(candidate: unknown, fallback = '/dashboard'): string {
  if (typeof candidate !== 'string') return fallback
  if (!candidate.startsWith('/') || candidate.startsWith('//') || candidate.startsWith('/\\')) {
    return fallback
  }
  if (candidate.includes('://')) return fallback
  return candidate
}
