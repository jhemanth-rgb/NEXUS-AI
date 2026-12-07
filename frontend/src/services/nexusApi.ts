import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiHealthResponse,
  ApiValidationResponse,
} from '../types/architectureApi'

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000'
const REQUEST_TIMEOUT_MS = 8000

export const API_BASE_URL: string = (
  import.meta.env.VITE_API_BASE_URL || DEFAULT_API_BASE_URL
).replace(/\/+$/, '')

export class NexusApiError extends Error {
  readonly status: number | null
  readonly isNetworkError: boolean

  constructor(message: string, status: number | null = null, isNetworkError = false) {
    super(message)
    this.name = 'NexusApiError'
    this.status = status
    this.isNetworkError = isNetworkError
  }
}

function extractSafeErrorMessage(payload: unknown, fallback: string): string {
  if (typeof payload === 'object' && payload !== null && 'detail' in payload) {
    const detail = (payload as { detail: unknown }).detail
    if (typeof detail === 'string' && detail.trim()) {
      return detail
    }
    if (Array.isArray(detail) && detail.length > 0) {
      const first = detail[0] as { msg?: unknown }
      if (typeof first?.msg === 'string') {
        return first.msg
      }
    }
  }
  return fallback
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
  externalSignal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController()
  const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)

  const forwardAbort = () => controller.abort()
  externalSignal?.addEventListener('abort', forwardAbort, { once: true })

  try {
    const response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...(init?.headers ?? {}),
      },
      signal: controller.signal,
    })

    if (!response.ok) {
      let parsed: unknown = null
      try {
        parsed = await response.json()
      } catch {
        parsed = null
      }
      const message = extractSafeErrorMessage(
        parsed,
        `Backend request failed with HTTP ${response.status}.`,
      )
      throw new NexusApiError(message, response.status, false)
    }

    return (await response.json()) as T
  } catch (err) {
    if (err instanceof NexusApiError) {
      throw err
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new NexusApiError(
        `Request to ${API_BASE_URL} timed out or was cancelled.`,
        null,
        true,
      )
    }
    throw new NexusApiError(
      `Unable to reach NEXUS AI backend at ${API_BASE_URL}. Ensure FastAPI is running.`,
      null,
      true,
    )
  } finally {
    window.clearTimeout(timeoutId)
    externalSignal?.removeEventListener('abort', forwardAbort)
  }
}

export function fetchHealth(signal?: AbortSignal): Promise<ApiHealthResponse> {
  return requestJson<ApiHealthResponse>('/api/v1/health', { method: 'GET' }, signal)
}

export function fetchSampleArchitecture(
  signal?: AbortSignal,
): Promise<ApiArchitectureSchema> {
  return requestJson<ApiArchitectureSchema>(
    '/api/v1/architectures/sample',
    { method: 'GET' },
    signal,
  )
}

export function validateArchitecture(
  architecture: ApiArchitectureSchema,
  signal?: AbortSignal,
): Promise<ApiValidationResponse> {
  return requestJson<ApiValidationResponse>(
    '/api/v1/architectures/validate',
    {
      method: 'POST',
      body: JSON.stringify(architecture),
    },
    signal,
  )
}

export function analyzeArchitecture(
  architecture: ApiArchitectureSchema,
  signal?: AbortSignal,
): Promise<ApiArchitectureAnalysisResponse> {
  return requestJson<ApiArchitectureAnalysisResponse>(
    '/api/v1/architectures/analyze',
    {
      method: 'POST',
      body: JSON.stringify(architecture),
    },
    signal,
  )
}
