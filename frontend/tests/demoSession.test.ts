import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiAuthenticatedUser,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceOverviewResponse,
} from '../src/types/architectureApi'
import {
  applyDemoPreviewToOverview,
  canTriggerWhatIfExecution,
  DEFAULT_DEMO_WORKSPACE_ID,
  DEMO_SESSION_LOGOUT_NOTICE,
  formatDemoBlockedReason,
  getDefaultWorkspaceIdForUser,
  isDemoUser,
  resolveWhatIfExecutionMode,
} from '../src/utils/demoSession'

const DEMO_USER: ApiAuthenticatedUser = {
  id: 'demo-principal',
  email: 'demo@nexus-ai.sandbox',
  display_name: 'Public Demo Evaluator',
  role: 'DEMO',
  is_active: true,
  workspace_roles: {
    'ws-demo-enterprise-mesh': 'VIEWER',
    'ws-demo-finops-swarm': 'VIEWER',
    'ws-demo-support-rag': 'VIEWER',
  },
  session_jti: 'demo-jti-1234',
}

const OWNER_USER: ApiAuthenticatedUser = {
  id: 'usr-owner-1',
  email: 'owner@nexus.local',
  display_name: 'Workspace Owner',
  role: 'OWNER',
  is_active: true,
  workspace_roles: {
    'ws-enterprise-mesh': 'OWNER',
  },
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
}

const ADMIN_USER: ApiAuthenticatedUser = {
  id: 'usr-admin-1',
  email: 'admin@nexus.local',
  display_name: 'Platform Admin',
  role: 'ADMIN',
  is_active: true,
  workspace_roles: {},
}

test('isDemoUser and getDefaultWorkspaceIdForUser isolate DEMO principals to ws-demo-*', () => {
  assert.equal(isDemoUser(DEMO_USER), true)
  assert.equal(isDemoUser(ADMIN_USER), false)
  assert.equal(isDemoUser(OWNER_USER), false)
  assert.equal(isDemoUser(VIEWER_USER), false)
  assert.equal(isDemoUser(null), false)

  assert.equal(
    getDefaultWorkspaceIdForUser(DEMO_USER, 'ws-enterprise-mesh'),
    DEFAULT_DEMO_WORKSPACE_ID,
  )
  assert.equal(
    getDefaultWorkspaceIdForUser(
      { ...DEMO_USER, workspace_roles: { 'ws-demo-support-rag': 'VIEWER' } },
      'ws-enterprise-mesh',
    ),
    'ws-demo-support-rag',
  )
  assert.equal(
    getDefaultWorkspaceIdForUser(OWNER_USER, 'ws-enterprise-mesh'),
    'ws-enterprise-mesh',
  )
  assert.equal(
    getDefaultWorkspaceIdForUser(VIEWER_USER, 'ws-enterprise-mesh'),
    'ws-enterprise-mesh',
  )
})

test('resolveWhatIfExecutionMode routes DEMO to preview while preserving ADMIN/OWNER/VIEWER semantics', () => {
  assert.equal(resolveWhatIfExecutionMode(DEMO_USER, false), 'preview')
  assert.equal(canTriggerWhatIfExecution(DEMO_USER, false), true)

  assert.equal(resolveWhatIfExecutionMode(ADMIN_USER, true), 'run')
  assert.equal(canTriggerWhatIfExecution(ADMIN_USER, true), true)

  assert.equal(resolveWhatIfExecutionMode(OWNER_USER, true), 'run')
  assert.equal(canTriggerWhatIfExecution(OWNER_USER, true), true)

  assert.equal(resolveWhatIfExecutionMode(VIEWER_USER, false), 'disabled')
  assert.equal(canTriggerWhatIfExecution(VIEWER_USER, false), false)
})

test('applyDemoPreviewToOverview overlays and clears stateless preview strictly for matching DEMO workspace', () => {
  const baseOverview = {
    workspace_id: 'ws-demo-enterprise-mesh',
    active_simulation: null,
  } as unknown as ApiWorkspaceOverviewResponse

  const previewSim = {
    simulation_id: 'preview-abc123',
    workspace_id: 'ws-demo-enterprise-mesh',
    provenance: 'SIMULATED',
  } as unknown as ApiWhatIfSimulationResponse

  const applied = applyDemoPreviewToOverview(baseOverview, previewSim, true)
  assert.equal(applied?.active_simulation?.simulation_id, 'preview-abc123')

  const cleared = applyDemoPreviewToOverview(applied, null, true)
  assert.equal(cleared?.active_simulation, null)

  // Non-demo session or mismatched workspace must remain unchanged
  const wrongWorkspace = applyDemoPreviewToOverview(
    baseOverview,
    { ...previewSim, workspace_id: 'ws-demo-finops-swarm' },
    true,
  )
  assert.equal(wrongWorkspace?.active_simulation, null)
  assert.equal(applyDemoPreviewToOverview(baseOverview, previewSim, false)?.active_simulation, null)
})

test('demo session copy avoids false server-revocation claims and explains blocked actions cleanly', () => {
  assert.match(DEMO_SESSION_LOGOUT_NOTICE, /Local demo session cleared/i)
  assert.doesNotMatch(DEMO_SESSION_LOGOUT_NOTICE, /server-side.*revoked/i)
  assert.match(formatDemoBlockedReason('Node Quarantine'), /read-only Public Demo Mode/i)
})
