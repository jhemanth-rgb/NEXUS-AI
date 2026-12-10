import type {
  ApiAuthenticatedUser,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceOverviewResponse,
} from '../types/architectureApi'

export const DEFAULT_DEMO_WORKSPACE_ID = 'ws-demo-enterprise-mesh'

export const DEMO_SESSION_LOGOUT_NOTICE =
  'Local demo session cleared. Sign in with operator credentials or click Explore Demo to launch a new sandbox session.'

export type WhatIfExecutionMode = 'run' | 'preview' | 'disabled'

export function isDemoUser(user: ApiAuthenticatedUser | null | undefined): boolean {
  return user?.role === 'DEMO'
}

export function resolveWhatIfExecutionMode(
  user: ApiAuthenticatedUser | null | undefined,
  canWriteWorkspace: boolean,
): WhatIfExecutionMode {
  if (isDemoUser(user)) {
    return 'preview'
  }
  if (canWriteWorkspace || user?.role === 'ADMIN') {
    return 'run'
  }
  return 'disabled'
}

export function canTriggerWhatIfExecution(
  user: ApiAuthenticatedUser | null | undefined,
  canWriteWorkspace: boolean,
): boolean {
  return resolveWhatIfExecutionMode(user, canWriteWorkspace) !== 'disabled'
}

export function getDefaultWorkspaceIdForUser(
  user: ApiAuthenticatedUser | null | undefined,
  fallbackWorkspaceId: string,
): string {
  if (!user) return fallbackWorkspaceId
  if (isDemoUser(user)) {
    const assignedIds = Object.keys(user.workspace_roles ?? {})
    if (assignedIds.includes(DEFAULT_DEMO_WORKSPACE_ID)) {
      return DEFAULT_DEMO_WORKSPACE_ID
    }
    return assignedIds[0] ?? DEFAULT_DEMO_WORKSPACE_ID
  }
  return fallbackWorkspaceId
}

export function applyDemoPreviewToOverview(
  overview: ApiWorkspaceOverviewResponse | null,
  previewSimulation: ApiWhatIfSimulationResponse | null | undefined,
  isDemo: boolean,
): ApiWorkspaceOverviewResponse | null {
  if (!overview || !isDemo || previewSimulation === undefined) {
    return overview
  }
  if (previewSimulation === null) {
    return {
      ...overview,
      active_simulation: null,
    }
  }
  if (previewSimulation.workspace_id !== overview.workspace_id) {
    return overview
  }
  return {
    ...overview,
    active_simulation: previewSimulation,
  }
}

export function formatDemoBlockedReason(actionLabel: string): string {
  return `${actionLabel} is unavailable in read-only Public Demo Mode (isolated synthetic sandbox; backend enforces read-only permissions).`
}
