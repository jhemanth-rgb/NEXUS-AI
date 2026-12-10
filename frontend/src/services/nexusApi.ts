import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiAttackPressureResponse,
  ApiAuthenticatedUser,
  ApiDefenseLayerItem,
  ApiDefenseLayersResponse,
  ApiDefenseLayerUpdateRequest,
  ApiDemoStatusResponse,
  ApiHealthResponse,
  ApiIncidentItemResponse,
  ApiIncidentsResponse,
  ApiIncidentStatusUpdateRequest,
  ApiLogoutResponse,
  ApiMetricsEndpointStatus,
  ApiPasswordUpdateResponse,
  ApiQuarantineRequest,
  ApiQuarantineResponse,
  ApiReadinessResponse,
  ApiResilienceResponse,
  ApiRiskMatrixResponse,
  ApiSeverity,
  ApiShadowLeakScanResponse,
  ApiTelemetryEventCreatedResponse,
  ApiTelemetryEventRequest,
  ApiTimeRange,
  ApiTokenResponse,
  ApiUserSummary,
  ApiUsersListResponse,
  ApiAdminResetPasswordRequest,
  ApiAdminUpdateUserRequest,
  ApiChangePasswordRequest,
  ApiCreateUserRequest,
  ApiValidationResponse,
  ApiWhatIfActiveResponse,
  ApiWhatIfClearResponse,
  ApiWhatIfRunRequest,
  ApiWhatIfScenariosResponse,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceArchitectureResponse,
  ApiWorkspaceMembershipAssignRequest,
  ApiWorkspaceMembershipResponse,
  ApiWorkspaceOverviewResponse,
  ApiWorkspacesListResponse,
} from '../types/architectureApi'

const DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000'
const REQUEST_TIMEOUT_MS = 10000
const ACCESS_TOKEN_STORAGE_KEY = 'nexus_ai_access_token'

export const API_BASE_URL: string = (
  import.meta.env.VITE_API_BASE_URL || DEFAULT_API_BASE_URL
).replace(/\/+$/, '')

const authExpiredListeners = new Set<(reason: string) => void>()

export function getStoredAccessToken(): string | null {
  try {
    return window.sessionStorage.getItem(ACCESS_TOKEN_STORAGE_KEY)
  } catch {
    return null
  }
}

export function setStoredAccessToken(token: string): void {
  try {
    window.sessionStorage.setItem(ACCESS_TOKEN_STORAGE_KEY, token)
  } catch {
    // Ignore storage quota errors in restricted sandboxes
  }
}

export function clearStoredAccessToken(): void {
  try {
    window.sessionStorage.removeItem(ACCESS_TOKEN_STORAGE_KEY)
  } catch {
    // Ignore storage removal errors
  }
}

export function onAuthExpired(listener: (reason: string) => void): () => void {
  authExpiredListeners.add(listener)
  return () => {
    authExpiredListeners.delete(listener)
  }
}

function notifyAuthExpired(reason: string): void {
  clearStoredAccessToken()
  for (const listener of authExpiredListeners) {
    listener(reason)
  }
}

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

function extractSafeErrorMessage(
  status: number,
  payload: unknown,
  fallback: string,
): string {
  if (typeof payload === 'object' && payload !== null && 'detail' in payload) {
    const detail = (payload as { detail: unknown }).detail
    if (typeof detail === 'string' && detail.trim()) {
      return detail
    }
    if (Array.isArray(detail) && detail.length > 0) {
      const first = detail[0] as { msg?: unknown; loc?: unknown }
      if (typeof first?.msg === 'string') {
        const loc = Array.isArray(first.loc)
          ? first.loc.filter((part) => part !== 'body').join('.')
          : ''
        return loc ? `Validation error (${loc}): ${first.msg}` : first.msg
      }
    }
  }
  if (status === 404) return 'Requested workspace or security resource was not found.'
  if (status === 422) return 'Request payload failed backend schema validation.'
  if (status >= 500) return 'Backend intelligence engine encountered an internal error.'
  return fallback
}

async function requestJson<T>(
  path: string,
  init?: RequestInit,
  externalSignal?: AbortSignal,
): Promise<T> {
  const controller = new AbortController()
  let didTimeout = false
  const timeoutId = window.setTimeout(() => {
    didTimeout = true
    controller.abort()
  }, REQUEST_TIMEOUT_MS)

  const forwardAbort = () => controller.abort()
  externalSignal?.addEventListener('abort', forwardAbort, { once: true })

  try {
    const token =
      path === '/api/v1/auth/login' || path === '/api/v1/auth/demo'
        ? null
        : getStoredAccessToken()
    const authHeader: Record<string, string> = token
      ? { Authorization: `Bearer ${token}` }
      : {}

    const response = await fetch(`${API_BASE_URL}${path}`, {
      ...init,
      headers: {
        'Content-Type': 'application/json',
        ...authHeader,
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
        response.status,
        parsed,
        `Backend request failed with HTTP ${response.status}.`,
      )
      if (
        response.status === 401 &&
        path !== '/api/v1/auth/login' &&
        path !== '/api/v1/auth/demo'
      ) {
        notifyAuthExpired(message)
      }
      throw new NexusApiError(message, response.status, false)
    }

    return (await response.json()) as T
  } catch (err) {
    if (err instanceof NexusApiError) {
      throw err
    }
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new NexusApiError(
        didTimeout
          ? `Request to ${API_BASE_URL} timed out after ${REQUEST_TIMEOUT_MS / 1000}s. Check backend responsiveness and retry.`
          : `Request to ${API_BASE_URL} was cancelled.`,
        null,
        didTimeout,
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

// --- Authentication Endpoints ---

export async function loginUser(
  email: string,
  password: string,
  signal?: AbortSignal,
): Promise<ApiTokenResponse> {
  const res = await requestJson<ApiTokenResponse>(
    '/api/v1/auth/login',
    { method: 'POST', body: JSON.stringify({ email, password }) },
    signal,
  )
  setStoredAccessToken(res.access_token)
  return res
}

export function fetchDemoStatus(signal?: AbortSignal): Promise<ApiDemoStatusResponse> {
  return requestJson<ApiDemoStatusResponse>('/api/v1/auth/demo', { method: 'GET' }, signal)
}

export async function startDemoSession(signal?: AbortSignal): Promise<ApiTokenResponse> {
  const res = await requestJson<ApiTokenResponse>(
    '/api/v1/auth/demo',
    { method: 'POST' },
    signal,
  )
  setStoredAccessToken(res.access_token)
  return res
}

export async function logoutUser(signal?: AbortSignal): Promise<void> {
  try {
    if (getStoredAccessToken()) {
      await requestJson<ApiLogoutResponse>('/api/v1/auth/logout', { method: 'POST' }, signal)
    }
  } finally {
    clearStoredAccessToken()
  }
}

export function fetchCurrentUser(signal?: AbortSignal): Promise<ApiAuthenticatedUser> {
  return requestJson<ApiAuthenticatedUser>('/api/v1/auth/me', { method: 'GET' }, signal)
}

export function changeOwnPassword(
  payload: ApiChangePasswordRequest,
  signal?: AbortSignal,
): Promise<ApiPasswordUpdateResponse> {
  return requestJson<ApiPasswordUpdateResponse>(
    '/api/v1/auth/change-password',
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

export function fetchAdminUsers(signal?: AbortSignal): Promise<ApiUsersListResponse> {
  return requestJson<ApiUsersListResponse>('/api/v1/auth/users', { method: 'GET' }, signal)
}

export function createAdminUser(
  payload: ApiCreateUserRequest,
  signal?: AbortSignal,
): Promise<ApiUserSummary> {
  return requestJson<ApiUserSummary>(
    '/api/v1/auth/users',
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

export function updateAdminUser(
  userId: string,
  payload: ApiAdminUpdateUserRequest,
  signal?: AbortSignal,
): Promise<ApiUserSummary> {
  return requestJson<ApiUserSummary>(
    `/api/v1/auth/users/${encodeURIComponent(userId)}`,
    { method: 'PATCH', body: JSON.stringify(payload) },
    signal,
  )
}

export function resetAdminUserPassword(
  userId: string,
  payload: ApiAdminResetPasswordRequest,
  signal?: AbortSignal,
): Promise<ApiPasswordUpdateResponse> {
  return requestJson<ApiPasswordUpdateResponse>(
    `/api/v1/auth/users/${encodeURIComponent(userId)}/reset-password`,
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

export function assignWorkspaceMembership(
  workspaceId: string,
  userId: string,
  payload: ApiWorkspaceMembershipAssignRequest,
  signal?: AbortSignal,
): Promise<ApiWorkspaceMembershipResponse> {
  return requestJson<ApiWorkspaceMembershipResponse>(
    `/api/v1/auth/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(userId)}`,
    { method: 'PUT', body: JSON.stringify(payload) },
    signal,
  )
}

export function revokeWorkspaceMembership(
  workspaceId: string,
  userId: string,
  signal?: AbortSignal,
): Promise<{ removed: boolean }> {
  return requestJson<{ removed: boolean }>(
    `/api/v1/auth/workspaces/${encodeURIComponent(workspaceId)}/members/${encodeURIComponent(userId)}`,
    { method: 'DELETE' },
    signal,
  )
}

// --- Phase 1 Endpoints ---

export function fetchHealth(signal?: AbortSignal): Promise<ApiHealthResponse> {
  return requestJson<ApiHealthResponse>('/api/v1/health', { method: 'GET' }, signal)
}

export async function fetchReadiness(signal?: AbortSignal): Promise<ApiReadinessResponse> {
  const controller = new AbortController()
  const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
  const forwardAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) controller.abort()
    else signal.addEventListener('abort', forwardAbort, { once: true })
  }
  try {
    const token = getStoredAccessToken()
    const authHeaders: Record<string, string> = token
      ? { Authorization: `Bearer ${token}` }
      : {}
    const res = await fetch(`${API_BASE_URL}/api/v1/health/ready`, {
      method: 'GET',
      headers: authHeaders,
      signal: controller.signal,
    })
    const payload = (await res.json().catch(() => null)) as ApiReadinessResponse | null
    if (
      payload &&
      typeof payload === 'object' &&
      'database' in payload &&
      'redis' in payload
    ) {
      return payload
    }
    throw new NexusApiError(
      extractSafeErrorMessage(
        res.status,
        payload,
        'Backend readiness endpoint returned an unexpected payload.',
      ),
      res.status,
      false,
    )
  } catch (err) {
    if (err instanceof NexusApiError) throw err
    throw new NexusApiError(
      `Unable to reach readiness endpoint at ${API_BASE_URL}/api/v1/health/ready.`,
      null,
      true,
    )
  } finally {
    window.clearTimeout(timeoutId)
    signal?.removeEventListener('abort', forwardAbort)
  }
}

export async function fetchMetricsEndpointStatus(
  signal?: AbortSignal,
): Promise<ApiMetricsEndpointStatus> {
  const controller = new AbortController()
  const timeoutId = window.setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS)
  const forwardAbort = () => controller.abort()
  if (signal) {
    if (signal.aborted) controller.abort()
    else signal.addEventListener('abort', forwardAbort, { once: true })
  }
  try {
    const token = getStoredAccessToken()
    const authHeaders: Record<string, string> = token
      ? { Authorization: `Bearer ${token}` }
      : {}
    const res = await fetch(`${API_BASE_URL}/metrics`, {
      method: 'GET',
      headers: authHeaders,
      signal: controller.signal,
    })
    if (res.ok) return 'active'
    if (res.status === 401 || res.status === 403) return 'restricted'
    if (res.status === 404) return 'disabled'
    return 'unavailable'
  } catch {
    return 'unavailable'
  } finally {
    window.clearTimeout(timeoutId)
    signal?.removeEventListener('abort', forwardAbort)
  }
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
    { method: 'POST', body: JSON.stringify(architecture) },
    signal,
  )
}

export function analyzeArchitecture(
  architecture: ApiArchitectureSchema,
  signal?: AbortSignal,
): Promise<ApiArchitectureAnalysisResponse> {
  return requestJson<ApiArchitectureAnalysisResponse>(
    '/api/v1/architectures/analyze',
    { method: 'POST', body: JSON.stringify(architecture) },
    signal,
  )
}

// --- Phase 2 Workspace & Intelligence Endpoints ---

export function fetchWorkspaces(
  signal?: AbortSignal,
): Promise<ApiWorkspacesListResponse> {
  return requestJson<ApiWorkspacesListResponse>(
    '/api/v1/workspaces',
    { method: 'GET' },
    signal,
  )
}

export function fetchWorkspaceArchitecture(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiWorkspaceArchitectureResponse> {
  return requestJson<ApiWorkspaceArchitectureResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/architecture`,
    { method: 'GET' },
    signal,
  )
}

export function analyzeWorkspaceArchitecture(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiArchitectureAnalysisResponse> {
  return requestJson<ApiArchitectureAnalysisResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/analyze`,
    { method: 'POST' },
    signal,
  )
}

export function setNodeQuarantine(
  workspaceId: string,
  nodeId: string,
  payload: ApiQuarantineRequest,
  signal?: AbortSignal,
): Promise<ApiQuarantineResponse> {
  return requestJson<ApiQuarantineResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/nodes/${encodeURIComponent(nodeId)}/quarantine`,
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

export function fetchWorkspaceOverview(
  workspaceId: string,
  timeRange: ApiTimeRange,
  signal?: AbortSignal,
): Promise<ApiWorkspaceOverviewResponse> {
  return requestJson<ApiWorkspaceOverviewResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/overview?range=${encodeURIComponent(timeRange)}`,
    { method: 'GET' },
    signal,
  )
}

export function fetchResilience(
  workspaceId: string,
  timeRange: ApiTimeRange,
  signal?: AbortSignal,
): Promise<ApiResilienceResponse> {
  return requestJson<ApiResilienceResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/resilience?range=${encodeURIComponent(timeRange)}`,
    { method: 'GET' },
    signal,
  )
}

export function fetchDefenseLayers(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiDefenseLayersResponse> {
  return requestJson<ApiDefenseLayersResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/defense-layers`,
    { method: 'GET' },
    signal,
  )
}

export function updateDefenseLayerPolicy(
  workspaceId: string,
  layerId: string,
  payload: ApiDefenseLayerUpdateRequest,
  signal?: AbortSignal,
): Promise<ApiDefenseLayerItem> {
  return requestJson<ApiDefenseLayerItem>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/defense-layers/${encodeURIComponent(layerId)}`,
    { method: 'PATCH', body: JSON.stringify(payload) },
    signal,
  )
}

export function fetchRiskMatrix(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiRiskMatrixResponse> {
  return requestJson<ApiRiskMatrixResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/risk-matrix`,
    { method: 'GET' },
    signal,
  )
}

export function fetchAttackPressure(
  workspaceId: string,
  timeRange: ApiTimeRange,
  signal?: AbortSignal,
): Promise<ApiAttackPressureResponse> {
  return requestJson<ApiAttackPressureResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/attack-pressure?range=${encodeURIComponent(timeRange)}`,
    { method: 'GET' },
    signal,
  )
}

export function recordTelemetryEvent(
  workspaceId: string,
  payload: ApiTelemetryEventRequest,
  signal?: AbortSignal,
): Promise<ApiTelemetryEventCreatedResponse> {
  return requestJson<ApiTelemetryEventCreatedResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/telemetry/events`,
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

export function fetchIncidents(
  workspaceId: string,
  params?: { severity?: ApiSeverity; q?: string },
  signal?: AbortSignal,
): Promise<ApiIncidentsResponse> {
  const qs = new URLSearchParams()
  if (params?.severity) qs.set('severity', params.severity)
  if (params?.q) qs.set('q', params.q)
  const suffix = qs.toString() ? `?${qs.toString()}` : ''
  return requestJson<ApiIncidentsResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/incidents${suffix}`,
    { method: 'GET' },
    signal,
  )
}

export function updateIncidentStatus(
  workspaceId: string,
  incidentId: string,
  payload: ApiIncidentStatusUpdateRequest,
  signal?: AbortSignal,
): Promise<ApiIncidentItemResponse> {
  return requestJson<ApiIncidentItemResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/incidents/${encodeURIComponent(incidentId)}`,
    { method: 'PATCH', body: JSON.stringify(payload) },
    signal,
  )
}

export function fetchShadowLeak(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiShadowLeakScanResponse> {
  return requestJson<ApiShadowLeakScanResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/shadowleak`,
    { method: 'GET' },
    signal,
  )
}

export function runShadowLeakScan(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiShadowLeakScanResponse> {
  return requestJson<ApiShadowLeakScanResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/shadowleak/scan`,
    { method: 'POST' },
    signal,
  )
}

export function fetchWhatIfScenarios(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiWhatIfScenariosResponse> {
  return requestJson<ApiWhatIfScenariosResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/whatif/scenarios`,
    { method: 'GET' },
    signal,
  )
}

export function fetchActiveWhatIf(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiWhatIfActiveResponse> {
  return requestJson<ApiWhatIfActiveResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/whatif/active`,
    { method: 'GET' },
    signal,
  )
}

export function runWhatIfSimulation(
  workspaceId: string,
  payload: ApiWhatIfRunRequest,
  signal?: AbortSignal,
): Promise<ApiWhatIfSimulationResponse> {
  return requestJson<ApiWhatIfSimulationResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/whatif/run`,
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

export function previewWhatIfSimulation(
  workspaceId: string,
  payload: ApiWhatIfRunRequest,
  signal?: AbortSignal,
): Promise<ApiWhatIfSimulationResponse> {
  return requestJson<ApiWhatIfSimulationResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/whatif/preview`,
    { method: 'POST', body: JSON.stringify(payload) },
    signal,
  )
}

import type { ApiResearchBenchmarksResponse } from '../types/researchApi'

export function fetchResearchBenchmarks(
  signal?: AbortSignal,
): Promise<ApiResearchBenchmarksResponse> {
  return requestJson<ApiResearchBenchmarksResponse>(
    '/api/v1/research/benchmarks',
    { method: 'GET' },
    signal,
  )
}

export function clearWhatIfSimulation(
  workspaceId: string,
  signal?: AbortSignal,
): Promise<ApiWhatIfClearResponse> {
  return requestJson<ApiWhatIfClearResponse>(
    `/api/v1/workspaces/${encodeURIComponent(workspaceId)}/whatif/active`,
    { method: 'DELETE' },
    signal,
  )
}
