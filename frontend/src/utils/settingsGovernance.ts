import type {
  ApiAuthenticatedUser,
  ApiHealthResponse,
  ApiMetricsEndpointStatus,
  ApiReadinessResponse,
  ApiUserRole,
  ApiUserSummary,
} from '../types/architectureApi'

export interface RoleCapabilitySummary {
  globalRole: ApiUserRole
  isAdmin: boolean
  isDemo: boolean
  isActiveWorkspaceOwner: boolean
  canWriteActiveWorkspace: boolean
  canManageUsers: boolean
  canManageMemberships: boolean
  canRotateOwnPassword: boolean
  canViewDiagnostics: boolean
  assignedWorkspaceCount: number
  summaryText: string
}

export interface UserLifecycleSafeguard {
  canToggleActive: boolean
  canChangeRole: boolean
  restrictionReason: string | null
  isSelf: boolean
  isLastActiveAdmin: boolean
}

export type DependencyTone = 'healthy' | 'warning' | 'critical' | 'neutral'

export interface SystemDependencyRow {
  id: string
  label: string
  statusText: string
  tone: DependencyTone
  detail: string
}

export function getRoleCapabilities(
  user: ApiAuthenticatedUser | null,
  activeWorkspaceId: string,
): RoleCapabilitySummary {
  if (!user) {
    return {
      globalRole: 'VIEWER',
      isAdmin: false,
      isDemo: false,
      isActiveWorkspaceOwner: false,
      canWriteActiveWorkspace: false,
      canManageUsers: false,
      canManageMemberships: false,
      canRotateOwnPassword: false,
      canViewDiagnostics: false,
      assignedWorkspaceCount: 0,
      summaryText: 'Unauthenticated operator session.',
    }
  }

  const isDemo = user.role === 'DEMO'
  const isAdmin = !isDemo && user.role === 'ADMIN'
  const activeWsRole = user.workspace_roles?.[activeWorkspaceId]
  const isActiveWorkspaceOwner = !isDemo && activeWsRole === 'OWNER'
  const canWriteActiveWorkspace = !isDemo && (isAdmin || isActiveWorkspaceOwner)
  const assignedWorkspaceCount = Object.keys(user.workspace_roles ?? {}).length

  let summaryText: string
  if (isDemo) {
    summaryText =
      'Public Demo Mode (DEMO · READ-ONLY SANDBOX): Scoped strictly to isolated synthetic workspaces (ws-demo-*). Read telemetry, topology, ShadowLeak, Risk, Reports, Research Lab, and stateless WhatIf previews; persistent mutations, password rotation, user administration, and internal diagnostics are disabled server-side.'
  } else if (isAdmin) {
    summaryText =
      'Global Administrator (ADMIN): Full read/write authority across all workspaces, user lifecycle management, and workspace RBAC assignments.'
  } else if (isActiveWorkspaceOwner) {
    summaryText = `Workspace Owner (OWNER) on ${activeWorkspaceId}: Authorized to run analyses, scans, simulations, quarantine, policies, incident triage, and telemetry ingestion on assigned OWNER workspaces; user administration and membership grants remain ADMIN-only.`
  } else {
    summaryText =
      'Read-Only Operator (VIEWER): Authorized to inspect assigned workspaces, telemetry, risk matrices, reports, and Research Lab artifacts; all state mutations, user lifecycle actions, and membership changes are disabled and enforced server-side.'
  }

  return {
    globalRole: user.role,
    isAdmin,
    isDemo,
    isActiveWorkspaceOwner,
    canWriteActiveWorkspace,
    canManageUsers: isAdmin,
    canManageMemberships: isAdmin,
    canRotateOwnPassword: user.is_active && !isDemo,
    canViewDiagnostics: !isDemo,
    assignedWorkspaceCount,
    summaryText,
  }
}

export function summarizeUserLifecycleSafeguards(
  actor: ApiAuthenticatedUser,
  target: ApiUserSummary,
  allUsers: ApiUserSummary[],
): UserLifecycleSafeguard {
  const isSelf = actor.id === target.id
  const activeAdminCount = allUsers.filter(
    (u) => u.role === 'ADMIN' && u.is_active,
  ).length
  const isLastActiveAdmin =
    target.role === 'ADMIN' && target.is_active && activeAdminCount <= 1

  if (isSelf) {
    return {
      canToggleActive: false,
      canChangeRole: false,
      isSelf: true,
      isLastActiveAdmin,
      restrictionReason:
        'Administrators cannot deactivate or demote their own active account.',
    }
  }

  if (isLastActiveAdmin) {
    return {
      canToggleActive: false,
      canChangeRole: false,
      isSelf: false,
      isLastActiveAdmin: true,
      restrictionReason:
        'Protected: Cannot deactivate or demote the last active administrator.',
    }
  }

  return {
    canToggleActive: true,
    canChangeRole: true,
    isSelf: false,
    isLastActiveAdmin: false,
    restrictionReason: null,
  }
}

export function validateNewUserInput(params: {
  email: string
  displayName: string
  password: string
}): string | null {
  const email = params.email.trim().toLowerCase()
  const localAndDomain = email.split('@')
  if (
    localAndDomain.length !== 2 ||
    !localAndDomain[0] ||
    !localAndDomain[1].includes('.') ||
    email.length < 3
  ) {
    return 'Enter a valid email address.'
  }
  if (!params.displayName.trim()) {
    return 'Display name cannot be blank.'
  }
  if (params.password.length < 10 || !params.password.trim()) {
    return 'Password must be at least 10 non-whitespace characters.'
  }
  return null
}

export function validatePasswordRotationInput(params: {
  currentPassword: string
  newPassword: string
  confirmPassword: string
}): string | null {
  if (!params.currentPassword) {
    return 'Current password is required.'
  }
  if (params.newPassword.length < 10 || !params.newPassword.trim()) {
    return 'New password must be at least 10 non-whitespace characters.'
  }
  if (params.newPassword === params.currentPassword) {
    return 'New password must differ from current password.'
  }
  if (params.newPassword !== params.confirmPassword) {
    return 'New password and confirmation do not match.'
  }
  return null
}

export function validateAdminPasswordResetInput(
  newPassword: string,
  confirmPassword: string,
): string | null {
  if (newPassword.length < 10 || !newPassword.trim()) {
    return 'Replacement password must be at least 10 non-whitespace characters.'
  }
  if (newPassword !== confirmPassword) {
    return 'Replacement password and confirmation do not match.'
  }
  return null
}

export function maskSessionJti(jti: string | undefined | null): string {
  if (!jti || !jti.trim()) {
    return 'Unavailable in caller claims'
  }
  const trimmed = jti.trim()
  if (trimmed.length <= 10) return trimmed
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`
}

export function classifySystemHealthSummary(params: {
  health: ApiHealthResponse | null
  readiness: ApiReadinessResponse | null
  readinessError: string | null
  metricsStatus: ApiMetricsEndpointStatus | 'checking'
}): SystemDependencyRow[] {
  const { health, readiness, readinessError, metricsStatus } = params

  const backendRow: SystemDependencyRow = health
    ? {
        id: 'backend',
        label: 'FastAPI Intelligence Engine',
        statusText: `OK (${health.version})`,
        tone: 'healthy',
        detail: `${health.service} · graph_engine=${health.graph_engine}`,
      }
    : {
        id: 'backend',
        label: 'FastAPI Intelligence Engine',
        statusText: 'UNAVAILABLE',
        tone: 'critical',
        detail: 'Liveness probe /api/v1/health did not return an OK payload.',
      }

  let dbRow: SystemDependencyRow
  if (!readiness) {
    dbRow = {
      id: 'database',
      label: 'Primary Database Store',
      statusText: 'UNAVAILABLE',
      tone: 'critical',
      detail: readinessError || 'Readiness endpoint /api/v1/health/ready could not be queried.',
    }
  } else if (readiness.database === 'ok') {
    dbRow = {
      id: 'database',
      label: 'Primary Database Store',
      statusText: `OK (schema v${readiness.schema_version ?? '?'})`,
      tone: 'healthy',
      detail: 'Read-only health check and migration version verification succeeded.',
    }
  } else {
    dbRow = {
      id: 'database',
      label: 'Primary Database Store',
      statusText: readiness.database.toUpperCase(),
      tone: 'critical',
      detail:
        readiness.detail ||
        `Database reported '${readiness.database}' (schema v${readiness.schema_version ?? 'unknown'}).`,
    }
  }

  let redisRow: SystemDependencyRow
  if (!readiness) {
    redisRow = {
      id: 'redis',
      label: 'Redis Rate-Limit Coordination',
      statusText: 'UNAVAILABLE',
      tone: 'warning',
      detail: 'Cannot verify Redis state while /api/v1/health/ready is unreachable.',
    }
  } else if (readiness.redis === 'ok') {
    redisRow = {
      id: 'redis',
      label: 'Redis Rate-Limit Coordination',
      statusText: 'CONNECTED',
      tone: 'healthy',
      detail: `Active rate_limit_backend=${readiness.rate_limit_backend}.`,
    }
  } else if (readiness.redis === 'not_configured') {
    redisRow = {
      id: 'redis',
      label: 'Redis Rate-Limit Coordination',
      statusText: 'NOT CONFIGURED',
      tone: 'neutral',
      detail: `Rate limiting is using '${readiness.rate_limit_backend}' backend; Redis is disabled by configuration.`,
    }
  } else {
    redisRow = {
      id: 'redis',
      label: 'Redis Rate-Limit Coordination',
      statusText: 'UNAVAILABLE',
      tone: 'critical',
      detail: `Configured backend '${readiness.rate_limit_backend}' failed Redis ping check.`,
    }
  }

  let metricsRow: SystemDependencyRow
  if (metricsStatus === 'checking') {
    metricsRow = {
      id: 'metrics',
      label: 'Prometheus Metrics Endpoint (/metrics)',
      statusText: 'CHECKING',
      tone: 'neutral',
      detail: 'Probing backend metrics exposition status.',
    }
  } else if (metricsStatus === 'active') {
    metricsRow = {
      id: 'metrics',
      label: 'Prometheus Metrics Endpoint (/metrics)',
      statusText: 'EXPOSED (200)',
      tone: 'healthy',
      detail: 'Backend Prometheus scrape endpoint is enabled. External Prometheus/Grafana/Alertmanager containers are not queried through the FastAPI JSON API.',
    }
  } else if (metricsStatus === 'restricted') {
    metricsRow = {
      id: 'metrics',
      label: 'Prometheus Metrics Endpoint (/metrics)',
      statusText: 'RESTRICTED (ADMIN ONLY)',
      tone: 'neutral',
      detail: 'Prometheus /metrics requires ADMIN authentication while public demo mode is enabled; internal Prometheus scrapes remain active on the private network.',
    }
  } else if (metricsStatus === 'disabled') {
    metricsRow = {
      id: 'metrics',
      label: 'Prometheus Metrics Endpoint (/metrics)',
      statusText: 'BLOCKED / DISABLED (404)',
      tone: 'neutral',
      detail: 'Blocked at public edge proxy or NEXUS_METRICS_ENABLED=false; internal Prometheus scrapes backend:8000/metrics on the internal network.',
    }
  } else {
    metricsRow = {
      id: 'metrics',
      label: 'Prometheus Metrics Endpoint (/metrics)',
      statusText: 'UNAVAILABLE',
      tone: 'warning',
      detail: 'Could not reach /metrics; external monitoring stack status is unavailable from this browser client.',
    }
  }

  return [backendRow, dbRow, redisRow, metricsRow]
}
