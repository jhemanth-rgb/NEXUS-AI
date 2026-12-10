import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiAuthenticatedUser,
  ApiHealthResponse,
  ApiReadinessResponse,
  ApiUserSummary,
} from '../src/types/architectureApi'
import {
  classifySystemHealthSummary,
  getRoleCapabilities,
  maskSessionJti,
  summarizeUserLifecycleSafeguards,
  validateAdminPasswordResetInput,
  validateNewUserInput,
  validatePasswordRotationInput,
} from '../src/utils/settingsGovernance'

const ADMIN_USER: ApiAuthenticatedUser = {
  id: 'usr-admin-1',
  email: 'admin@nexus.local',
  display_name: 'Platform Admin',
  role: 'ADMIN',
  is_active: true,
  workspace_roles: {},
  session_jti: 'jti-1234567890abcdef',
}

const OWNER_USER: ApiAuthenticatedUser = {
  id: 'usr-owner-1',
  email: 'owner@nexus.local',
  display_name: 'Workspace Owner',
  role: 'OWNER',
  is_active: true,
  workspace_roles: {
    'ws-enterprise-mesh': 'OWNER',
    'ws-finops-swarm': 'VIEWER',
  },
  session_jti: 'jti-owner-abcdef12',
}

const VIEWER_USER: ApiAuthenticatedUser = {
  id: 'usr-viewer-1',
  email: 'viewer@nexus.local',
  display_name: 'Security Viewer',
  role: 'VIEWER',
  is_active: true,
  workspace_roles: {
    'ws-enterprise-mesh': 'VIEWER',
  },
  session_jti: 'jti-viewer-998877',
}

test('getRoleCapabilities enforces ADMIN, OWNER, and VIEWER workspace boundaries accurately', () => {
  const adminCap = getRoleCapabilities(ADMIN_USER, 'ws-enterprise-mesh')
  assert.equal(adminCap.isAdmin, true)
  assert.equal(adminCap.canManageUsers, true)
  assert.equal(adminCap.canManageMemberships, true)
  assert.equal(adminCap.canWriteActiveWorkspace, true)

  const ownerWriteCap = getRoleCapabilities(OWNER_USER, 'ws-enterprise-mesh')
  assert.equal(ownerWriteCap.isAdmin, false)
  assert.equal(ownerWriteCap.isActiveWorkspaceOwner, true)
  assert.equal(ownerWriteCap.canWriteActiveWorkspace, true)
  assert.equal(ownerWriteCap.canManageUsers, false)
  assert.equal(ownerWriteCap.canManageMemberships, false)

  const ownerReadCap = getRoleCapabilities(OWNER_USER, 'ws-finops-swarm')
  assert.equal(ownerReadCap.isActiveWorkspaceOwner, false)
  assert.equal(ownerReadCap.canWriteActiveWorkspace, false)

  const viewerCap = getRoleCapabilities(VIEWER_USER, 'ws-enterprise-mesh')
  assert.equal(viewerCap.isDemo, false)
  assert.equal(viewerCap.canWriteActiveWorkspace, false)
  assert.equal(viewerCap.canManageUsers, false)
  assert.equal(viewerCap.canRotateOwnPassword, true)
  assert.equal(viewerCap.canViewDiagnostics, true)
  assert.equal(viewerCap.assignedWorkspaceCount, 1)

  const demoCap = getRoleCapabilities(
    {
      id: 'demo-principal',
      email: 'demo@nexus-ai.sandbox',
      display_name: 'Public Demo Evaluator',
      role: 'DEMO',
      is_active: true,
      workspace_roles: {
        'ws-demo-enterprise-mesh': 'VIEWER',
        'ws-demo-finops-swarm': 'VIEWER',
      },
      session_jti: 'demo-1234',
    },
    'ws-demo-enterprise-mesh',
  )
  assert.equal(demoCap.globalRole, 'DEMO')
  assert.equal(demoCap.isDemo, true)
  assert.equal(demoCap.isAdmin, false)
  assert.equal(demoCap.isActiveWorkspaceOwner, false)
  assert.equal(demoCap.canWriteActiveWorkspace, false)
  assert.equal(demoCap.canManageUsers, false)
  assert.equal(demoCap.canManageMemberships, false)
  assert.equal(demoCap.canRotateOwnPassword, false)
  assert.equal(demoCap.canViewDiagnostics, false)
  assert.equal(demoCap.assignedWorkspaceCount, 2)
})

test('summarizeUserLifecycleSafeguards blocks self-lockout and last-active-admin demotion', () => {
  const users: ApiUserSummary[] = [
    {
      id: 'usr-admin-1',
      email: 'admin@nexus.local',
      display_name: 'Platform Admin',
      role: 'ADMIN',
      is_active: true,
      workspace_roles: {},
      created_at: '2026-12-08T10:00:00Z',
    },
    {
      id: 'usr-viewer-1',
      email: 'viewer@nexus.local',
      display_name: 'Security Viewer',
      role: 'VIEWER',
      is_active: true,
      workspace_roles: { 'ws-enterprise-mesh': 'VIEWER' },
      created_at: '2026-12-08T10:05:00Z',
    },
  ]

  const selfGuard = summarizeUserLifecycleSafeguards(ADMIN_USER, users[0], users)
  assert.equal(selfGuard.canToggleActive, false)
  assert.equal(selfGuard.canChangeRole, false)
  assert.equal(selfGuard.isSelf, true)

  const viewerGuard = summarizeUserLifecycleSafeguards(ADMIN_USER, users[1], users)
  assert.equal(viewerGuard.canToggleActive, true)
  assert.equal(viewerGuard.canChangeRole, true)

  const secondAdminActor: ApiAuthenticatedUser = {
    ...ADMIN_USER,
    id: 'usr-admin-2',
    email: 'admin2@nexus.local',
  }
  const lastAdminGuard = summarizeUserLifecycleSafeguards(secondAdminActor, users[0], users)
  assert.equal(lastAdminGuard.isLastActiveAdmin, true)
  assert.equal(lastAdminGuard.canToggleActive, false)
})

test('credential and user provisioning validators enforce backend constraints', () => {
  assert.ok(
    validateNewUserInput({
      email: 'bad-email',
      displayName: 'Test',
      password: 'ValidPassword123',
    }),
  )
  assert.ok(
    validateNewUserInput({
      email: 'ok@nexus.local',
      displayName: 'Valid Operator',
      password: 'short',
    }),
  )
  assert.equal(
    validateNewUserInput({
      email: 'ok@nexus.local',
      displayName: 'Valid Operator',
      password: 'StrongPassword!2026',
    }),
    null,
  )

  assert.ok(
    validatePasswordRotationInput({
      currentPassword: 'SamePassword!2026',
      newPassword: 'SamePassword!2026',
      confirmPassword: 'SamePassword!2026',
    }),
  )
  assert.ok(
    validateAdminPasswordResetInput('StrongPassword!2026', 'MismatchPassword!2026'),
  )
  assert.equal(
    validateAdminPasswordResetInput('StrongPassword!2026', 'StrongPassword!2026'),
    null,
  )
  assert.equal(maskSessionJti('jti-1234567890abcdef'), 'jti-1234...cdef')
})

test('classifySystemHealthSummary clearly distinguishes not_configured vs unavailable vs ok', () => {
  const health: ApiHealthResponse = {
    status: 'ok',
    service: 'NEXUS AI',
    version: '0.2.0',
    graph_engine: 'networkx',
  }
  const sqliteReadiness: ApiReadinessResponse = {
    status: 'ready',
    database: 'ok',
    schema_version: 3,
    rate_limit_backend: 'sqlite',
    redis: 'not_configured',
    detail: null,
  }

  const healthyRows = classifySystemHealthSummary({
    health,
    readiness: sqliteReadiness,
    readinessError: null,
    metricsStatus: 'active',
  })
  assert.equal(healthyRows.find((r) => r.id === 'database')?.tone, 'healthy')
  assert.equal(healthyRows.find((r) => r.id === 'redis')?.statusText, 'NOT CONFIGURED')
  assert.equal(healthyRows.find((r) => r.id === 'redis')?.tone, 'neutral')
  assert.equal(healthyRows.find((r) => r.id === 'metrics')?.statusText, 'EXPOSED (200)')

  const degradedRows = classifySystemHealthSummary({
    health: null,
    readiness: {
      status: 'unready',
      database: 'schema_incompatible',
      schema_version: 1,
      rate_limit_backend: 'redis',
      redis: 'unavailable',
      detail: 'Dependency unavailable',
    },
    readinessError: null,
    metricsStatus: 'disabled',
  })
  assert.equal(degradedRows.find((r) => r.id === 'backend')?.statusText, 'UNAVAILABLE')
  assert.equal(degradedRows.find((r) => r.id === 'database')?.statusText, 'SCHEMA_INCOMPATIBLE')
  assert.equal(degradedRows.find((r) => r.id === 'redis')?.tone, 'critical')
  assert.equal(degradedRows.find((r) => r.id === 'metrics')?.statusText, 'BLOCKED / DISABLED (404)')

  const restrictedRows = classifySystemHealthSummary({
    health,
    readiness: sqliteReadiness,
    readinessError: null,
    metricsStatus: 'restricted',
  })
  const restrictedMetrics = restrictedRows.find((r) => r.id === 'metrics')
  assert.equal(restrictedMetrics?.statusText, 'RESTRICTED (ADMIN ONLY)')
  assert.equal(restrictedMetrics?.tone, 'neutral')
  assert.match(restrictedMetrics?.detail ?? '', /ADMIN authentication/i)
})
