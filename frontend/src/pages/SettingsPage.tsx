import {
  Activity,
  AlertTriangle,
  Building2,
  CheckCircle2,
  Database,
  KeyRound,
  Lock,
  LogOut,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  UserPlus,
  Users,
} from 'lucide-react'
import { useCallback, useEffect, useMemo, useState, type FormEvent } from 'react'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import {
  API_BASE_URL,
  assignWorkspaceMembership,
  changeOwnPassword,
  createAdminUser,
  fetchAdminUsers,
  fetchHealth,
  fetchMetricsEndpointStatus,
  fetchReadiness,
  NexusApiError,
  resetAdminUserPassword,
  revokeWorkspaceMembership,
  updateAdminUser,
} from '../services/nexusApi'
import type {
  ApiAuthenticatedUser,
  ApiHealthResponse,
  ApiMetricsEndpointStatus,
  ApiPersistentUserRole,
  ApiReadinessResponse,
  ApiUserSummary,
  ApiWorkspaceMembershipRole,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'
import {
  classifySystemHealthSummary,
  getRoleCapabilities,
  maskSessionJti,
  summarizeUserLifecycleSafeguards,
  validateAdminPasswordResetInput,
  validateNewUserInput,
  validatePasswordRotationInput,
  type DependencyTone,
} from '../utils/settingsGovernance'

type SettingsTab =
  | 'profile'
  | 'users'
  | 'workspaces'
  | 'sessions'
  | 'system'
  | 'audit'

interface SettingsPageProps {
  currentUser: ApiAuthenticatedUser | null
  workspaceId: string
  workspaces: ApiWorkspaceSummaryItem[]
  overview: ApiWorkspaceOverviewResponse | null
  health: ApiHealthResponse | null
  connectionStatus: BackendConnectionStatus
  lastAnalysisTimestamp: string | null
  onRefreshWorkspace: () => Promise<void>
  onRefreshCurrentUser: () => Promise<void>
  onSignOut: (reason?: string, skipServerLogout?: boolean) => Promise<void>
}

const TONE_TO_PILL: Record<DependencyTone, 'emerald' | 'violet' | 'critical' | 'neutral'> = {
  healthy: 'emerald',
  warning: 'violet',
  critical: 'critical',
  neutral: 'neutral',
}

export function SettingsPage({
  currentUser,
  workspaceId,
  workspaces,
  overview,
  health: initialHealth,
  connectionStatus,
  lastAnalysisTimestamp,
  onRefreshWorkspace,
  onRefreshCurrentUser,
  onSignOut,
}: SettingsPageProps) {
  const [activeTab, setActiveTab] = useState<SettingsTab>('profile')

  // Account & Password rotation state
  const [currentPassword, setCurrentPassword] = useState('')
  const [newPassword, setNewPassword] = useState('')
  const [confirmPassword, setConfirmPassword] = useState('')
  const [pwSubmitting, setPwSubmitting] = useState(false)
  const [pwFeedback, setPwFeedback] = useState<{ tone: 'error' | 'success'; text: string } | null>(
    null,
  )

  // Admin Users & Memberships state
  const [adminUsers, setAdminUsers] = useState<ApiUserSummary[]>([])
  const [usersLoading, setUsersLoading] = useState(false)
  const [usersError, setUsersError] = useState<string | null>(null)
  const [userSearch, setUserSearch] = useState('')
  const [adminBanner, setAdminBanner] = useState<{ tone: 'error' | 'success'; text: string } | null>(
    null,
  )

  // Create user form
  const [createEmail, setCreateEmail] = useState('')
  const [createName, setCreateName] = useState('')
  const [createPassword, setCreatePassword] = useState('')
  const [createRole, setCreateRole] = useState<ApiPersistentUserRole>('VIEWER')
  const [creatingUser, setCreatingUser] = useState(false)

  // Per-user mutations
  const [mutatingUserId, setMutatingUserId] = useState<string | null>(null)
  const [resetTargetUserId, setResetTargetUserId] = useState<string | null>(null)
  const [resetNewPassword, setResetNewPassword] = useState('')
  const [resetConfirmPassword, setResetConfirmPassword] = useState('')

  // Workspace membership form (ADMIN)
  const [selectedMemberWorkspaceId, setSelectedMemberWorkspaceId] = useState<string | null>(null)
  const [memberUserId, setMemberUserId] = useState('')
  const [memberRole, setMemberRole] = useState<ApiWorkspaceMembershipRole>('VIEWER')
  const [savingMembership, setSavingMembership] = useState(false)

  // System health & readiness state
  const [probedHealth, setProbedHealth] = useState<ApiHealthResponse | null>(null)
  const [readinessPayload, setReadinessPayload] = useState<ApiReadinessResponse | null>(null)
  const [readinessError, setReadinessError] = useState<string | null>(null)
  const [metricsStatus, setMetricsStatus] = useState<ApiMetricsEndpointStatus | 'checking'>(
    'checking',
  )
  const [probingHealth, setProbingHealth] = useState(false)

  const capabilities = useMemo(
    () => getRoleCapabilities(currentUser, workspaceId),
    [currentUser, workspaceId],
  )
  const effectiveMemberWorkspaceId = selectedMemberWorkspaceId ?? workspaceId
  const effectiveHealthPayload = probedHealth ?? initialHealth

  const loadAdminDirectory = useCallback(async () => {
    if (!capabilities.isAdmin) {
      setAdminUsers([])
      setUsersError(null)
      return
    }
    setUsersLoading(true)
    setUsersError(null)
    try {
      const res = await fetchAdminUsers()
      setAdminUsers(res.users)
      setMemberUserId((prev) => prev || res.users[0]?.id || '')
    } catch (err) {
      setUsersError(
        err instanceof NexusApiError ? err.message : 'Unable to load provisioned users.',
      )
    } finally {
      setUsersLoading(false)
    }
  }, [capabilities.isAdmin])

  const runSystemProbes = useCallback(async () => {
    if (!capabilities.canViewDiagnostics) return
    setProbingHealth(true)
    setReadinessError(null)
    setMetricsStatus('checking')
    try {
      const [hRes, rRes, mRes] = await Promise.allSettled([
        fetchHealth(),
        fetchReadiness(),
        fetchMetricsEndpointStatus(),
      ])
      if (hRes.status === 'fulfilled') setProbedHealth(hRes.value)
      if (rRes.status === 'fulfilled') {
        setReadinessPayload(rRes.value)
      } else {
        setReadinessPayload(null)
        setReadinessError(
          rRes.reason instanceof Error
            ? rRes.reason.message
            : 'Unable to contact readiness endpoint.',
        )
      }
      setMetricsStatus(mRes.status === 'fulfilled' ? mRes.value : 'unavailable')
    } finally {
      setProbingHealth(false)
    }
  }, [capabilities.canViewDiagnostics])

  useEffect(() => {
    const controller = new AbortController()
    if (capabilities.isAdmin) {
      fetchAdminUsers(controller.signal)
        .then((res) => {
          if (controller.signal.aborted) return
          setAdminUsers(res.users)
          setMemberUserId((prev) => prev || res.users[0]?.id || '')
          setUsersError(null)
        })
        .catch((err) => {
          if (controller.signal.aborted) return
          setUsersError(
            err instanceof NexusApiError ? err.message : 'Unable to load provisioned users.',
          )
        })
    }

    if (capabilities.canViewDiagnostics) {
      Promise.allSettled([
        fetchHealth(controller.signal),
        fetchReadiness(controller.signal),
        fetchMetricsEndpointStatus(controller.signal),
      ]).then(([hRes, rRes, mRes]) => {
        if (controller.signal.aborted) return
        if (hRes.status === 'fulfilled') setProbedHealth(hRes.value)
        if (rRes.status === 'fulfilled') {
          setReadinessPayload(rRes.value)
          setReadinessError(null)
        } else {
          setReadinessPayload(null)
          setReadinessError(
            rRes.reason instanceof Error
              ? rRes.reason.message
              : 'Unable to contact readiness endpoint.',
          )
        }
        setMetricsStatus(mRes.status === 'fulfilled' ? mRes.value : 'unavailable')
      })
    }

    return () => controller.abort()
  }, [capabilities.isAdmin, capabilities.canViewDiagnostics])

  const filteredUsers = useMemo(() => {
    const q = userSearch.trim().toLowerCase()
    if (!q) return adminUsers
    return adminUsers.filter(
      (u) =>
        u.email.toLowerCase().includes(q) ||
        u.display_name.toLowerCase().includes(q) ||
        u.role.toLowerCase().includes(q),
    )
  }, [adminUsers, userSearch])

  const dependencyRows = useMemo(
    () =>
      classifySystemHealthSummary({
        health: effectiveHealthPayload,
        readiness: readinessPayload,
        readinessError,
        metricsStatus,
      }),
    [effectiveHealthPayload, readinessPayload, readinessError, metricsStatus],
  )

  const handleChangeOwnPassword = async (e: FormEvent) => {
    e.preventDefault()
    const validationErr = validatePasswordRotationInput({
      currentPassword,
      newPassword,
      confirmPassword,
    })
    if (validationErr) {
      setPwFeedback({ tone: 'error', text: validationErr })
      return
    }
    setPwSubmitting(true)
    setPwFeedback(null)
    try {
      const res = await changeOwnPassword({
        current_password: currentPassword,
        new_password: newPassword,
      })
      setCurrentPassword('')
      setNewPassword('')
      setConfirmPassword('')
      setPwFeedback({
        tone: 'success',
        text: `${res.message} (Revoked ${res.sessions_revoked} session(s)). Signing out cleanly...`,
      })
      window.setTimeout(() => {
        void onSignOut(
          `Password rotated (${res.sessions_revoked} session(s) revoked). Please sign in with your new password.`,
          true,
        )
      }, 900)
    } catch (err) {
      setPwFeedback({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Password change failed.',
      })
    } finally {
      setPwSubmitting(false)
    }
  }

  const handleCreateUser = async (e: FormEvent) => {
    e.preventDefault()
    if (!capabilities.isAdmin) return
    const validationErr = validateNewUserInput({
      email: createEmail,
      displayName: createName,
      password: createPassword,
    })
    if (validationErr) {
      setAdminBanner({ tone: 'error', text: validationErr })
      return
    }
    setCreatingUser(true)
    setAdminBanner(null)
    try {
      const created = await createAdminUser({
        email: createEmail.trim().toLowerCase(),
        display_name: createName.trim(),
        password: createPassword,
        role: createRole,
      })
      setCreateEmail('')
      setCreateName('')
      setCreatePassword('')
      setCreateRole('VIEWER')
      setAdminBanner({
        tone: 'success',
        text: `Provisioned ${created.role} account for ${created.email}.`,
      })
      await loadAdminDirectory()
    } catch (err) {
      setAdminBanner({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to create user account.',
      })
    } finally {
      setCreatingUser(false)
    }
  }

  const handleToggleUserActive = async (target: ApiUserSummary) => {
    if (!capabilities.isAdmin) return
    setMutatingUserId(target.id)
    setAdminBanner(null)
    try {
      const updated = await updateAdminUser(target.id, { is_active: !target.is_active })
      setAdminBanner({
        tone: 'success',
        text: `${updated.email} is now ${updated.is_active ? 'ACTIVE' : 'DEACTIVATED'} (existing sessions revoked).`,
      })
      await loadAdminDirectory()
    } catch (err) {
      setAdminBanner({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to update user activation status.',
      })
    } finally {
      setMutatingUserId(null)
    }
  }

  const handleChangeUserRole = async (target: ApiUserSummary, nextRole: ApiPersistentUserRole) => {
    if (!capabilities.isAdmin || target.role === nextRole) return
    setMutatingUserId(target.id)
    setAdminBanner(null)
    try {
      const updated = await updateAdminUser(target.id, { role: nextRole })
      setAdminBanner({
        tone: 'success',
        text: `Updated global role for ${updated.email} to ${updated.role} (sessions revoked).`,
      })
      await loadAdminDirectory()
    } catch (err) {
      setAdminBanner({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to change user role.',
      })
    } finally {
      setMutatingUserId(null)
    }
  }

  const handleAdminResetPassword = async (e: FormEvent, userId: string) => {
    e.preventDefault()
    if (!capabilities.isAdmin) return
    const validationErr = validateAdminPasswordResetInput(
      resetNewPassword,
      resetConfirmPassword,
    )
    if (validationErr) {
      setAdminBanner({ tone: 'error', text: validationErr })
      return
    }
    setMutatingUserId(userId)
    setAdminBanner(null)
    try {
      const res = await resetAdminUserPassword(userId, { new_password: resetNewPassword })
      setResetTargetUserId(null)
      setResetNewPassword('')
      setResetConfirmPassword('')
      setAdminBanner({
        tone: 'success',
        text: `${res.message} (Revoked ${res.sessions_revoked} active session(s)).`,
      })
    } catch (err) {
      setAdminBanner({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Password reset failed.',
      })
    } finally {
      setMutatingUserId(null)
    }
  }

  const handleAssignMembership = async (e: FormEvent) => {
    e.preventDefault()
    if (!capabilities.isAdmin || !effectiveMemberWorkspaceId || !memberUserId) return
    setSavingMembership(true)
    setAdminBanner(null)
    try {
      const assigned = await assignWorkspaceMembership(effectiveMemberWorkspaceId, memberUserId, {
        role: memberRole,
      })
      setAdminBanner({
        tone: 'success',
        text: `Assigned ${assigned.role} role on ${assigned.workspace_id} to user ${assigned.user_id}.`,
      })
      await Promise.all([loadAdminDirectory(), onRefreshCurrentUser(), onRefreshWorkspace()])
    } catch (err) {
      setAdminBanner({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to assign workspace membership.',
      })
    } finally {
      setSavingMembership(false)
    }
  }

  const handleRevokeMembership = async (wsId: string, userId: string) => {
    if (!capabilities.isAdmin) return
    setSavingMembership(true)
    setAdminBanner(null)
    try {
      await revokeWorkspaceMembership(wsId, userId)
      setAdminBanner({
        tone: 'success',
        text: `Revoked membership on ${wsId} for user ${userId}.`,
      })
      await Promise.all([loadAdminDirectory(), onRefreshCurrentUser(), onRefreshWorkspace()])
    } catch (err) {
      setAdminBanner({
        tone: 'error',
        text: err instanceof Error ? err.message : 'Unable to revoke workspace membership.',
      })
    } finally {
      setSavingMembership(false)
    }
  }

  const workspaceEntries = useMemo(() => {
    const rolesMap = currentUser?.workspace_roles ?? {}
    const workspaceById = new Map(workspaces.map((ws) => [ws.id, ws]))
    const allIds = Array.from(new Set([...workspaces.map((w) => w.id), ...Object.keys(rolesMap)]))
    return allIds.map((id) => {
      const summary = workspaceById.get(id)
      const explicitRole = rolesMap[id] ?? null
      const effectivePrivilege = capabilities.isAdmin
        ? 'ADMIN (Global R/W)'
        : explicitRole === 'OWNER'
          ? 'OWNER (Workspace R/W)'
          : explicitRole === 'VIEWER'
            ? 'VIEWER (Read-Only)'
            : 'No Assignment'
      return {
        id,
        name: summary?.name ?? id,
        environment: summary?.environment ?? 'ASSIGNED WORKSPACE',
        explicitRole,
        effectivePrivilege,
      }
    })
  }, [currentUser?.workspace_roles, workspaces, capabilities.isAdmin])

  const effectiveTab: SettingsTab =
    capabilities.isDemo && (activeTab === 'users' || activeTab === 'system')
      ? 'profile'
      : activeTab

  const availableTabs = useMemo(
    () =>
      (
        [
          { id: 'profile', label: '1. Account & Profile', icon: Shield },
          ...(!capabilities.isDemo
            ? [
                {
                  id: 'users' as const,
                  label: capabilities.isAdmin
                    ? `2. User Management (${adminUsers.length})`
                    : '2. User Management (Admin Only)',
                  icon: Users,
                },
              ]
            : []),
          { id: 'workspaces', label: '3. Workspace Access', icon: Building2 },
          { id: 'sessions', label: '4. Sessions & Security', icon: KeyRound },
          ...(capabilities.canViewDiagnostics
            ? [{ id: 'system' as const, label: '5. System & Health', icon: Server }]
            : []),
          { id: 'audit', label: '6. Audit & Activity', icon: Activity },
        ] as const
      ),
    [capabilities.isDemo, capabilities.isAdmin, capabilities.canViewDiagnostics, adminUsers.length],
  )

  return (
    <div className="space-y-4 pb-6">
      {/* Header Banner */}
      <CyberPanel
        title={capabilities.isDemo ? 'Demo Sandbox Settings & Scope' : 'Platform Settings & RBAC Administration'}
        subtitle={
          capabilities.isDemo
            ? 'Public Demo Mode session metadata, isolated sandbox workspaces, and read-only enforcement'
            : 'Authenticated operator controls, access governance, session security, and live dependency readiness'
        }
        badge={capabilities.globalRole}
        accent={capabilities.isDemo ? 'violet' : 'cyan'}
        headerAction={
          <div className="flex max-w-full flex-wrap items-center gap-2">
            <StatusPill
              label={
                capabilities.isDemo
                  ? 'DEMO SANDBOX'
                  : currentUser?.is_active
                    ? 'ACCOUNT ACTIVE'
                    : 'INACTIVE'
              }
              tone={
                capabilities.isDemo
                  ? 'violet'
                  : currentUser?.is_active
                    ? 'emerald'
                    : 'critical'
              }
            />
            <StatusPill
              label={capabilities.canWriteActiveWorkspace ? 'WORKSPACE WRITE ENABLED' : 'READ-ONLY SCOPE'}
              tone={capabilities.canWriteActiveWorkspace ? 'cyan' : 'neutral'}
            />
          </div>
        }
      >
        <div className="space-y-3">
          <div className="rounded-lg border border-[#1E2B52]/80 bg-[#080F22]/90 px-3 py-2 text-xs text-[#AAB6D6]">
            <strong className="font-mono text-[10.5px] text-[#EAF0FF] uppercase">
              Active Authority ({capabilities.globalRole}):{' '}
            </strong>
            {capabilities.summaryText}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {availableTabs.map((tab) => {
              const Icon = tab.icon
              const active = effectiveTab === tab.id
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => {
                    setActiveTab(tab.id)
                    setAdminBanner(null)
                    setPwFeedback(null)
                  }}
                  className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1.5 font-mono text-[10.5px] transition ${
                    active
                      ? 'border-[#22E4FF]/70 bg-[#22E4FF]/15 text-[#22E4FF]'
                      : 'border-[#1E2B52] bg-[#0A1022]/80 text-[#AAB6D6] hover:border-[#22E4FF]/40 hover:text-[#EAF0FF]'
                  }`}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {tab.label}
                </button>
              )
            })}
          </div>
        </div>
      </CyberPanel>

      {/* Section 1: Account & Profile */}
      {effectiveTab === 'profile' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <CyberPanel
            title={capabilities.isDemo ? 'Demo Principal Profile' : 'Account Identity & Role Profile'}
            subtitle="Authenticated caller profile retrieved from GET /api/v1/auth/me"
            badge={capabilities.isDemo ? 'READ-ONLY DEMO' : 'AUTHENTICATED'}
            accent="cyan"
          >
            {!currentUser ? (
              <p className="text-xs text-[#AAB6D6]">No authenticated operator loaded.</p>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 font-mono">
                  <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                    <div className="text-[9px] text-[#7C8DB5]">DISPLAY NAME</div>
                    <div className="mt-1 text-sm font-semibold text-[#EAF0FF]">
                      {currentUser.display_name}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                    <div className="text-[9px] text-[#7C8DB5]">
                      {capabilities.isDemo ? 'SANDBOX PRINCIPAL' : 'EMAIL ADDRESS'}
                    </div>
                    <div className="mt-1 truncate text-sm font-semibold text-[#22E4FF]">
                      {currentUser.email}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                    <div className="text-[9px] text-[#7C8DB5]">GLOBAL ROLE</div>
                    <div className="mt-1 flex items-center gap-2">
                      <StatusPill
                        label={currentUser.role}
                        tone={
                          currentUser.role === 'ADMIN'
                            ? 'cyan'
                            : currentUser.role === 'OWNER'
                              ? 'emerald'
                              : currentUser.role === 'DEMO'
                                ? 'violet'
                                : 'neutral'
                        }
                      />
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                    <div className="text-[9px] text-[#7C8DB5]">ACCOUNT STATUS &amp; ID</div>
                    <div className="mt-1 flex items-center justify-between gap-2">
                      <StatusPill
                        label={currentUser.is_active ? 'ACTIVE' : 'INACTIVE'}
                        tone={currentUser.is_active ? 'emerald' : 'critical'}
                      />
                      <span className="truncate text-[10px] text-[#AAB6D6]">{currentUser.id}</span>
                    </div>
                  </div>
                </div>

                <div className="rounded border border-[#1E2B52]/75 bg-[#070D1D] p-2.5 text-[11px] text-[#AAB6D6]">
                  <strong className="font-mono text-[10px] text-[#EAF0FF]">
                    Profile Editing Boundary:{' '}
                  </strong>
                  {capabilities.isDemo
                    ? 'Demo sessions represent a synthetic unprovisioned sandbox principal without password rotation or persistent account settings.'
                    : 'Display name and email attributes are immutable via the API (PATCH /api/v1/auth/me is intentionally not exposed). Only credential rotation is supported as a self-service account update.'}
                </div>
              </div>
            )}
          </CyberPanel>

          {capabilities.isDemo ? (
            <CyberPanel
              title="Public Demo Security Boundaries"
              subtitle="Backend-enforced isolation for public recruiter evaluation"
              badge="RESTRICTED"
              accent="violet"
            >
              <div className="space-y-3 text-xs text-[#AAB6D6]">
                <div className="flex items-start gap-2.5 rounded-lg border border-[#8B5CF6]/45 bg-[#130C28]/70 p-3 text-[#E9D5FF]">
                  <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#C4B5FD]" />
                  <div>
                    <div className="font-display text-xs font-semibold uppercase">
                      Administrative &amp; Credential Controls Hidden
                    </div>
                    <p className="mt-1 text-[11px] text-[#D8B4FE]/90">
                      Password rotation, user provisioning, membership grants, persistent incident triage, and internal database/Redis/metrics diagnostics are hidden in Demo Mode and blocked on the backend with HTTP 403.
                    </p>
                  </div>
                </div>
                <div className="rounded border border-[#1E2B52] bg-[#070D1D] p-3 font-mono text-[10.5px]">
                  Available in Demo Mode: inspect <code>ws-demo-*</code> architectures, telemetry, ShadowLeak findings, Risk Matrices, Reports, Research Lab benchmarks, and stateless WhatIf Previews (<code>POST /whatif/preview</code>).
                </div>
              </div>
            </CyberPanel>
          ) : (
            <CyberPanel
              title="Self-Service Password Rotation"
              subtitle="Rotate your account credentials via POST /api/v1/auth/change-password"
              badge="SECURITY"
              accent="blue"
            >
            <form onSubmit={(e) => void handleChangeOwnPassword(e)} className="space-y-3 text-xs">
              <div>
                <label
                  htmlFor="settings-cur-pw"
                  className="mb-1 block font-mono text-[10px] text-[#AAB6D6] uppercase"
                >
                  Current Password
                </label>
                <input
                  id="settings-cur-pw"
                  type="password"
                  autoComplete="current-password"
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full rounded border border-[#1E2B52] bg-[#0A1022] px-3 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                  required
                />
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="settings-new-pw"
                    className="mb-1 block font-mono text-[10px] text-[#AAB6D6] uppercase"
                  >
                    New Password (min 10 chars)
                  </label>
                  <input
                    id="settings-new-pw"
                    type="password"
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    className="w-full rounded border border-[#1E2B52] bg-[#0A1022] px-3 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                    required
                  />
                </div>
                <div>
                  <label
                    htmlFor="settings-confirm-pw"
                    className="mb-1 block font-mono text-[10px] text-[#AAB6D6] uppercase"
                  >
                    Confirm New Password
                  </label>
                  <input
                    id="settings-confirm-pw"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    className="w-full rounded border border-[#1E2B52] bg-[#0A1022] px-3 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                    required
                  />
                </div>
              </div>

              <div className="rounded border border-[#F59E0B]/30 bg-[#23190B]/60 px-2.5 py-1.5 font-mono text-[10px] text-[#FDE68A]">
                Rotating your password immediately revokes all active sessions and returns you to sign-in.
              </div>

              {pwFeedback && (
                <div
                  role="alert"
                  className={`rounded border px-3 py-2 font-mono text-[11px] ${
                    pwFeedback.tone === 'error'
                      ? 'border-[#FF4D6A]/50 bg-[#FF4D6A]/12 text-[#FFB3C0]'
                      : 'border-[#10B981]/45 bg-[#10B981]/12 text-[#6EE7B7]'
                  }`}
                >
                  {pwFeedback.text}
                </div>
              )}

              <button
                type="submit"
                disabled={pwSubmitting || !capabilities.canRotateOwnPassword}
                className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/65 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:opacity-50"
              >
                <KeyRound className="h-3.5 w-3.5" />
                {pwSubmitting ? 'Updating Password...' : 'Rotate Password & Revoke Sessions'}
              </button>
            </form>
          </CyberPanel>
          )}
        </div>
      )}

      {/* Section 2: User & Access Management (ADMIN ONLY) */}
      {effectiveTab === 'users' && !capabilities.isDemo && (
        <CyberPanel
          title="User & Access Management"
          subtitle="Provision accounts, update lifecycle status/roles, and reset credentials (ADMIN only)"
          badge={capabilities.isAdmin ? 'ADMIN ONLY' : 'RESTRICTED'}
          accent={capabilities.isAdmin ? 'blue' : 'critical'}
          headerAction={
            capabilities.isAdmin ? (
              <button
                type="button"
                onClick={() => void loadAdminDirectory()}
                disabled={usersLoading}
                className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#0B132B] px-2.5 py-1 font-mono text-[10px] text-[#AAB6D6] hover:border-[#22E4FF]/50 hover:text-[#EAF0FF]"
              >
                <RefreshCw className={`h-3 w-3 ${usersLoading ? 'animate-spin' : ''}`} />
                Refresh Users
              </button>
            ) : undefined
          }
        >
          {!capabilities.isAdmin ? (
            <div className="flex flex-col items-center justify-center gap-2 rounded-lg border border-[#FF4D6A]/35 bg-[#1C0D16]/60 p-8 text-center">
              <Lock className="h-7 w-7 text-[#FF6B84]" />
              <div className="font-display text-sm font-bold text-[#EAF0FF] uppercase">
                Administrator Privileges Required
              </div>
              <p className="max-w-lg text-xs text-[#AAB6D6]">
                Your account holds global role <code>{capabilities.globalRole}</code>. Listing
                accounts, provisioning new operators, changing roles, and resetting user credentials
                are restricted exclusively to <code>ADMIN</code> accounts via{' '}
                <code>require_admin</code>.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {adminBanner && (
                <div
                  role="alert"
                  className={`rounded border px-3 py-2 font-mono text-[11px] ${
                    adminBanner.tone === 'error'
                      ? 'border-[#FF4D6A]/50 bg-[#FF4D6A]/12 text-[#FFB3C0]'
                      : 'border-[#10B981]/45 bg-[#10B981]/12 text-[#6EE7B7]'
                  }`}
                >
                  {adminBanner.text}
                </div>
              )}

              {usersError && (
                <div
                  role="alert"
                  className="rounded border border-[#FF4D6A]/50 bg-[#FF4D6A]/12 px-3 py-2 font-mono text-[11px] text-[#FFB3C0]"
                >
                  {usersError}
                </div>
              )}

              {/* Provision New Account */}
              <form
                onSubmit={(e) => void handleCreateUser(e)}
                className="rounded-lg border border-[#1E2B52] bg-[#070D1D]/90 p-3"
              >
                <div className="mb-2.5 flex items-center gap-1.5 font-mono text-[10.5px] font-semibold text-[#22E4FF] uppercase">
                  <UserPlus className="h-3.5 w-3.5" />
                  Provision User Account (POST /api/v1/auth/users)
                </div>
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
                  <input
                    type="email"
                    aria-label="New user email"
                    placeholder="operator@nexus.local"
                    value={createEmail}
                    onChange={(e) => setCreateEmail(e.target.value)}
                    className="rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                    required
                  />
                  <input
                    type="text"
                    aria-label="New user display name"
                    placeholder="Display Name"
                    value={createName}
                    onChange={(e) => setCreateName(e.target.value)}
                    className="rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                    required
                  />
                  <input
                    type="password"
                    aria-label="Initial password"
                    placeholder="Initial password (min 10 chars)"
                    value={createPassword}
                    onChange={(e) => setCreatePassword(e.target.value)}
                    className="rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                    required
                  />
                  <select
                    aria-label="New user role"
                    value={createRole}
                    onChange={(e) => setCreateRole(e.target.value as ApiPersistentUserRole)}
                    className="rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                  >
                    <option value="VIEWER">VIEWER (Read-Only)</option>
                    <option value="OWNER">OWNER (Assigned Writes)</option>
                    <option value="ADMIN">ADMIN (Full Platform)</option>
                  </select>
                  <button
                    type="submit"
                    disabled={creatingUser}
                    className="inline-flex items-center justify-center gap-1.5 rounded border border-[#22E4FF]/65 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25 disabled:opacity-50"
                  >
                    <UserPlus className="h-3.5 w-3.5" />
                    {creatingUser ? 'Creating...' : 'Create User'}
                  </button>
                </div>
              </form>

              {/* Directory Search */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <input
                  type="text"
                  aria-label="Filter users"
                  placeholder="Filter provisioned accounts by email, name, or role..."
                  value={userSearch}
                  onChange={(e) => setUserSearch(e.target.value)}
                  className="w-full max-w-md rounded border border-[#1E2B52] bg-[#0A1022] px-3 py-1.5 text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                />
                <span className="font-mono text-[10px] text-[#AAB6D6]">
                  Soft lifecycle only (`is_active`); permanent user deletion is not supported by API.
                </span>
              </div>

              {/* Users List */}
              <div className="space-y-2">
                {filteredUsers.map((user) => {
                  const safeguards = currentUser
                    ? summarizeUserLifecycleSafeguards(currentUser, user, adminUsers)
                    : {
                        canToggleActive: false,
                        canChangeRole: false,
                        restrictionReason: null,
                        isSelf: false,
                        isLastActiveAdmin: false,
                      }
                  const busy = mutatingUserId === user.id
                  const membershipList = Object.entries(user.workspace_roles ?? {})

                  return (
                    <div
                      key={user.id}
                      className="rounded-lg border border-[#1E2B52] bg-[#0A1022]/85 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-[#EAF0FF]">
                              {user.display_name}
                            </span>
                            <span className="font-mono text-[11px] text-[#22E4FF]">
                              {user.email}
                            </span>
                            <StatusPill
                              label={user.role}
                              tone={
                                user.role === 'ADMIN'
                                  ? 'cyan'
                                  : user.role === 'OWNER'
                                    ? 'emerald'
                                    : 'neutral'
                              }
                            />
                            <StatusPill
                              label={user.is_active ? 'ACTIVE' : 'DISABLED'}
                              tone={user.is_active ? 'emerald' : 'critical'}
                            />
                            {safeguards.isSelf && <StatusPill label="YOU" tone="blue" />}
                          </div>
                          <div className="font-mono text-[10px] text-[#AAB6D6]">
                            ID: {user.id} · Created: {user.created_at} · Workspaces:{' '}
                            {membershipList.length === 0
                              ? user.role === 'ADMIN'
                                ? 'All (Global ADMIN)'
                                : 'None assigned'
                              : membershipList.map(([ws, r]) => `${ws}:${r}`).join(', ')}
                          </div>
                          {safeguards.restrictionReason && (
                            <div className="font-mono text-[9.5px] text-[#FDE68A]">
                              {safeguards.restrictionReason}
                            </div>
                          )}
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          <select
                            aria-label={`Role for ${user.email}`}
                            value={user.role}
                            disabled={busy || !safeguards.canChangeRole}
                            onChange={(e) =>
                              void handleChangeUserRole(user, e.target.value as ApiPersistentUserRole)
                            }
                            className="rounded border border-[#1E2B52] bg-[#060B18] px-2 py-1 font-mono text-[10.5px] text-[#EAF0FF] disabled:opacity-50"
                          >
                            <option value="ADMIN">ADMIN</option>
                            <option value="OWNER">OWNER</option>
                            <option value="VIEWER">VIEWER</option>
                          </select>

                          <button
                            type="button"
                            disabled={busy || !safeguards.canToggleActive}
                            onClick={() => void handleToggleUserActive(user)}
                            className={`rounded border px-2.5 py-1 font-mono text-[10px] uppercase transition disabled:opacity-45 ${
                              user.is_active
                                ? 'border-[#FF4D6A]/50 bg-[#FF4D6A]/12 text-[#FF8FA3] hover:bg-[#FF4D6A]/22'
                                : 'border-[#10B981]/50 bg-[#10B981]/12 text-[#6EE7B7] hover:bg-[#10B981]/22'
                            }`}
                          >
                            {user.is_active ? 'Deactivate' : 'Reactivate'}
                          </button>

                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => {
                              setResetTargetUserId((prev) => (prev === user.id ? null : user.id))
                              setResetNewPassword('')
                              setResetConfirmPassword('')
                            }}
                            className="rounded border border-[#8B5CF6]/55 bg-[#8B5CF6]/15 px-2.5 py-1 font-mono text-[10px] text-[#E9D5FF] uppercase hover:bg-[#8B5CF6]/25"
                          >
                            Reset Password
                          </button>
                        </div>
                      </div>

                      {resetTargetUserId === user.id && (
                        <form
                          onSubmit={(e) => void handleAdminResetPassword(e, user.id)}
                          className="mt-3 flex flex-wrap items-center gap-2 border-t border-[#1E2B52]/75 pt-2.5"
                        >
                          <input
                            type="password"
                            aria-label="Replacement password"
                            placeholder="New password (min 10 chars)"
                            value={resetNewPassword}
                            onChange={(e) => setResetNewPassword(e.target.value)}
                            className="rounded border border-[#1E2B52] bg-[#060B18] px-2.5 py-1 text-xs text-[#EAF0FF]"
                            required
                          />
                          <input
                            type="password"
                            aria-label="Confirm replacement password"
                            placeholder="Confirm password"
                            value={resetConfirmPassword}
                            onChange={(e) => setResetConfirmPassword(e.target.value)}
                            className="rounded border border-[#1E2B52] bg-[#060B18] px-2.5 py-1 text-xs text-[#EAF0FF]"
                            required
                          />
                          <button
                            type="submit"
                            disabled={busy}
                            className="rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-2.5 py-1 font-mono text-[10px] text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
                          >
                            Confirm Reset &amp; Revoke Sessions
                          </button>
                        </form>
                      )}
                    </div>
                  )
                })}
              </div>
            </div>
          )}
        </CyberPanel>
      )}

      {/* Section 3: Workspace Access */}
      {effectiveTab === 'workspaces' && (
        <div className="space-y-4">
          <CyberPanel
            title="Caller Workspace Access & RBAC Boundaries"
            subtitle="Active workspace privileges and role enforcement guarantees"
            badge={`${workspaceEntries.length} VISIBLE`}
            accent="cyan"
          >
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-2 md:grid-cols-3 font-mono text-[10.5px]">
                <div className="rounded border border-[#22E4FF]/35 bg-[#081523]/80 p-2.5">
                  <div className="font-bold text-[#22E4FF]">ADMIN</div>
                  <div className="mt-1 text-[#AAB6D6]">
                    Global read/write on every workspace plus user &amp; workspace membership
                    administration.
                  </div>
                </div>
                <div className="rounded border border-[#10B981]/35 bg-[#071A19]/80 p-2.5">
                  <div className="font-bold text-[#6EE7B7]">OWNER (Workspace Member)</div>
                  <div className="mt-1 text-[#AAB6D6]">
                    Can execute Analyze, Quarantine, ShadowLeak, WhatIf, Policies, Incidents, and
                    Telemetry only on assigned OWNER workspaces.
                  </div>
                </div>
                <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                  <div className="font-bold text-[#EAF0FF]">VIEWER (Read-Only)</div>
                  <div className="mt-1 text-[#AAB6D6]">
                    Strictly read-only inspection on assigned workspaces; mutation requests fail on
                    the backend with HTTP 403.
                  </div>
                </div>
              </div>

              {workspaceEntries.length === 0 ? (
                <div className="rounded border border-dashed border-[#1E2B52] p-6 text-center text-xs text-[#AAB6D6]">
                  No workspaces are assigned to your account yet. Contact an administrator to
                  receive <code>OWNER</code> or <code>VIEWER</code> membership.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {workspaceEntries.map((ws) => (
                    <div
                      key={ws.id}
                      className={`flex flex-wrap items-center justify-between gap-2 rounded border px-3 py-2 ${
                        ws.id === workspaceId
                          ? 'border-[#22E4FF]/60 bg-[#0A182D]'
                          : 'border-[#1E2B52] bg-[#0A1022]/85'
                      }`}
                    >
                      <div>
                        <div className="flex items-center gap-2 font-semibold text-[#EAF0FF]">
                          <span>{ws.name}</span>
                          {ws.id === workspaceId && <StatusPill label="ACTIVE" tone="cyan" />}
                        </div>
                        <div className="font-mono text-[10px] text-[#AAB6D6]">
                          ID: {ws.id} · {ws.environment}
                        </div>
                      </div>
                      <StatusPill
                        label={ws.effectivePrivilege}
                        tone={
                          capabilities.isAdmin
                            ? 'cyan'
                            : ws.explicitRole === 'OWNER'
                              ? 'emerald'
                              : 'neutral'
                        }
                      />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CyberPanel>

          {!capabilities.isDemo && (
          <CyberPanel
            title="Workspace Membership Assignments"
            subtitle="PUT / DELETE /api/v1/auth/workspaces/{workspace_id}/members/{user_id} (ADMIN only)"
            badge={capabilities.isAdmin ? 'ADMIN WRITE' : 'READ-ONLY VIEW'}
            accent={capabilities.isAdmin ? 'blue' : 'violet'}
          >
            {!capabilities.isAdmin ? (
              <p className="text-xs text-[#AAB6D6]">
                Workspace membership grants and revocations require the global <code>ADMIN</code>{' '}
                role. Non-admin users can view only their own workspace roles listed above.
              </p>
            ) : (
              <div className="space-y-4">
                {adminBanner && (
                  <div
                    role="alert"
                    className={`rounded border px-3 py-2 font-mono text-[11px] ${
                      adminBanner.tone === 'error'
                        ? 'border-[#FF4D6A]/50 bg-[#FF4D6A]/12 text-[#FFB3C0]'
                        : 'border-[#10B981]/45 bg-[#10B981]/12 text-[#6EE7B7]'
                    }`}
                  >
                    {adminBanner.text}
                  </div>
                )}

                <form
                  onSubmit={(e) => void handleAssignMembership(e)}
                  className="grid grid-cols-1 gap-2 rounded-lg border border-[#1E2B52] bg-[#070D1D] p-3 sm:grid-cols-2 lg:grid-cols-4"
                >
                  <select
                    aria-label="Target workspace"
                    value={effectiveMemberWorkspaceId}
                    onChange={(e) => setSelectedMemberWorkspaceId(e.target.value)}
                    className="w-full min-w-0 truncate rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF]"
                  >
                    {workspaces.map((ws) => (
                      <option key={ws.id} value={ws.id}>
                        {ws.name} ({ws.id})
                      </option>
                    ))}
                  </select>

                  <select
                    aria-label="Target user"
                    value={memberUserId}
                    onChange={(e) => setMemberUserId(e.target.value)}
                    className="w-full min-w-0 truncate rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF]"
                  >
                    {adminUsers.map((u) => (
                      <option key={u.id} value={u.id}>
                        {u.email} ({u.role})
                      </option>
                    ))}
                  </select>

                  <select
                    aria-label="Membership role"
                    value={memberRole}
                    onChange={(e) =>
                      setMemberRole(e.target.value as ApiWorkspaceMembershipRole)
                    }
                    className="w-full min-w-0 rounded border border-[#1E2B52] bg-[#0A1022] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF]"
                  >
                    <option value="VIEWER">VIEWER (Read-Only)</option>
                    <option value="OWNER">OWNER (Read/Write)</option>
                  </select>

                  <button
                    type="submit"
                    disabled={savingMembership || !effectiveMemberWorkspaceId || !memberUserId}
                    className="rounded border border-[#22E4FF]/65 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25 disabled:opacity-50"
                  >
                    {savingMembership ? 'Saving...' : 'Assign Membership'}
                  </button>
                </form>

                <div className="space-y-2">
                  {adminUsers.map((user) => {
                    const entries = Object.entries(user.workspace_roles ?? {})
                    if (entries.length === 0) return null
                    return (
                      <div
                        key={user.id}
                        className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5 text-xs"
                      >
                        <div className="mb-1.5 font-mono text-[11px] text-[#EAF0FF]">
                          {user.email}{' '}
                          <span className="text-[#AAB6D6]">(Global: {user.role})</span>
                        </div>
                        <div className="flex flex-wrap gap-2">
                          {entries.map(([wsId, role]) => (
                            <div
                              key={`${user.id}-${wsId}`}
                              className="inline-flex items-center gap-2 rounded border border-[#1E2B52] bg-[#060B18] px-2.5 py-1 font-mono text-[10px]"
                            >
                              <span className="text-[#22E4FF]">{wsId}</span>
                              <StatusPill
                                label={role}
                                tone={role === 'OWNER' ? 'emerald' : 'neutral'}
                              />
                              <button
                                type="button"
                                disabled={savingMembership}
                                onClick={() => void handleRevokeMembership(wsId, user.id)}
                                className="text-[#FF8FA3] hover:text-[#FF4D6A] disabled:opacity-50"
                              >
                                Revoke
                              </button>
                            </div>
                          ))}
                        </div>
                      </div>
                    )
                  })}
                </div>
              </div>
            )}
          </CyberPanel>
          )}
        </div>
      )}

      {/* Section 4: Sessions & Security */}
      {effectiveTab === 'sessions' && (
        <CyberPanel
          title={capabilities.isDemo ? 'Demo Sandbox Session Security' : 'Active Session & Token Security'}
          subtitle="Current session claims, logout behavior, and secret-exposure boundaries"
          badge={capabilities.isDemo ? 'STATELESS DEMO' : 'SESSION HARDENED'}
          accent="violet"
        >
          <div className="space-y-4 text-xs">
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3 font-mono">
              <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-3">
                <div className="text-[9px] text-[#7C8DB5]">SESSION CORRELATION ID (JTI)</div>
                <div className="mt-1 text-sm font-bold text-[#F0ABFC]">
                  {maskSessionJti(currentUser?.session_jti)}
                </div>
                <div className="mt-0.5 text-[9.5px] text-[#AAB6D6]">
                  Masked JTI identifier (raw bearer JWT is never rendered in UI).
                </div>
              </div>
              <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-3">
                <div className="text-[9px] text-[#7C8DB5]">CLIENT TOKEN STORAGE</div>
                <div className="mt-1 text-sm font-bold text-[#6EE7B7]">In-Tab sessionStorage</div>
                <div className="mt-0.5 text-[9.5px] text-[#AAB6D6]">
                  Scoped to browser tab lifetime; auto-cleared on 401 or explicit logout.
                </div>
              </div>
              <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-3">
                <div className="text-[9px] text-[#7C8DB5]">SERVER REVOCATION SUPPORT</div>
                <div className="mt-1 text-sm font-bold text-[#22E4FF]">
                  {capabilities.isDemo ? 'Stateless Short-Lived TTL' : 'DB-Backed Blocklist'}
                </div>
                <div className="mt-0.5 text-[9.5px] text-[#AAB6D6]">
                  {capabilities.isDemo ? (
                    <>
                      Public demo tokens are stateless and expire automatically by server TTL; signing out clears the local browser token immediately.
                    </>
                  ) : (
                    <>
                      <code>POST /auth/logout</code> invalidates current session; password change revokes
                      all sessions.
                    </>
                  )}
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <button
                type="button"
                onClick={() => void onSignOut()}
                className="inline-flex items-center gap-1.5 rounded border border-[#FF4D6A]/55 bg-[#FF4D6A]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#FF8FA3] uppercase hover:bg-[#FF4D6A]/25"
              >
                <LogOut className="h-3.5 w-3.5" />
                {capabilities.isDemo
                  ? 'Exit Demo & Clear Local Session'
                  : 'Revoke Current Session (Sign Out)'}
              </button>
              {capabilities.canRotateOwnPassword && (
                <button
                  type="button"
                  onClick={() => setActiveTab('profile')}
                  className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/55 bg-[#22E4FF]/12 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/22"
                >
                  <KeyRound className="h-3.5 w-3.5" />
                  Rotate Password (Revoke All Sessions)
                </button>
              )}
            </div>

            <div className="rounded border border-[#1E2B52] bg-[#070D1D] p-3 text-[11px] text-[#AAB6D6]">
              <strong className="font-mono text-[10px] text-[#EAF0FF]">
                Unsupported Session Enumeration Boundary:{' '}
              </strong>
              The backend does not expose a multi-device session inventory endpoint (no{' '}
              <code>GET /api/v1/auth/sessions</code> route). Only the caller&apos;s active{' '}
              <code>session_jti</code> is surfaced here, and security secrets/passwords are never
              returned or stored in plaintext.
            </div>
          </div>
        </CyberPanel>
      )}

      {/* Section 5: System Configuration & Health */}
      {effectiveTab === 'system' && capabilities.canViewDiagnostics && (
        <CyberPanel
          title="System Configuration & Dependency Readiness"
          subtitle={`Live checks against /api/v1/health, /api/v1/health/ready, and /metrics (${API_BASE_URL})`}
          badge={
            readinessPayload?.status === 'ready'
              ? 'READY'
              : connectionStatus === 'connected'
                ? 'DEGRADED'
                : 'OFFLINE'
          }
          accent={readinessPayload?.status === 'ready' ? 'cyan' : 'critical'}
          headerAction={
            <button
              type="button"
              onClick={() => void runSystemProbes()}
              disabled={probingHealth}
              className="inline-flex items-center gap-1 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/12 px-2.5 py-1 font-mono text-[10px] text-[#22E4FF] uppercase hover:bg-[#22E4FF]/22 disabled:opacity-50"
            >
              <RefreshCw className={`h-3 w-3 ${probingHealth ? 'animate-spin' : ''}`} />
              Re-Probe Health
            </button>
          }
        >
          <div className="space-y-3 text-xs">
            <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
              {dependencyRows.map((row) => (
                <div
                  key={row.id}
                  className="rounded-lg border border-[#1E2B52] bg-[#0A1022]/85 p-3"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 font-semibold text-[#EAF0FF]">
                      {row.id === 'database' ? (
                        <Database className="h-3.5 w-3.5 text-[#22E4FF]" />
                      ) : row.id === 'backend' ? (
                        <CheckCircle2 className="h-3.5 w-3.5 text-[#34D399]" />
                      ) : (
                        <Server className="h-3.5 w-3.5 text-[#C4B5FD]" />
                      )}
                      {row.label}
                    </span>
                    <StatusPill label={row.statusText} tone={TONE_TO_PILL[row.tone]} />
                  </div>
                  <p className="mt-1.5 font-mono text-[10.5px] text-[#AAB6D6]">{row.detail}</p>
                </div>
              ))}
            </div>

            <div className="rounded-lg border border-[#1E2B52] bg-[#070D1D] p-3 font-mono text-[10.5px] text-[#AAB6D6]">
              <div className="mb-1 flex items-center gap-1.5 font-semibold text-[#EAF0FF]">
                <ShieldCheck className="h-3.5 w-3.5 text-[#34D399]" />
                READ-ONLY ENVIRONMENT &amp; SECURITY BOUNDARIES
              </div>
              <div>
                API Origin: <span className="text-[#22E4FF]">{API_BASE_URL}</span> · Active Workspace:{' '}
                <span className="text-[#EAF0FF]">{workspaceId}</span> · Rate-Limit Store:{' '}
                <span className="text-[#EAF0FF]">
                  {readinessPayload?.rate_limit_backend ?? 'Unavailable'}
                </span>
              </div>
              <div className="mt-1 text-[#AAB6D6]/90">
                Security-critical runtime configuration (<code>NEXUS_AUTH_SECRET</code>,{' '}
                <code>NEXUS_CORS_ORIGINS</code>, DB paths/URLs, Redis credentials, rate-limit
                thresholds) is immutable from the web UI and governed strictly via server
                environment variables.
              </div>
            </div>
          </div>
        </CyberPanel>
      )}

      {/* Section 6: Audit & Activity */}
      {effectiveTab === 'audit' && (
        <CyberPanel
          title="Security Audit Log & Workspace Activity"
          subtitle="Honest boundary between server log streams and authorized workspace incident records"
          badge="API BOUNDARY"
          accent="blue"
        >
          <div className="space-y-4 text-xs">
            <div className="flex items-start gap-2.5 rounded-lg border border-[#F59E0B]/40 bg-[#23190B]/65 p-3 text-[#FDE68A]">
              <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <div className="space-y-1 text-[11px]">
                <div className="font-mono font-bold uppercase">
                  Centralized Auth Audit Logs Are Not Exposed Over HTTP
                </div>
                <p>
                  Security audit events (<code>auth.login.success</code>,{' '}
                  <code>auth.login.failure</code>, <code>auth.logout</code>,{' '}
                  <code>auth.user.*</code>, <code>auth.password.*</code>,{' '}
                  <code>auth.membership.*</code>) are written server-side to the{' '}
                  <code>nexus.audit</code> structured JSON logger for external log aggregation
                  (Loki/Promtail). No backend endpoint exists to query raw authentication audit logs
                  in the UI, so no authentication log entries are fabricated here.
                </p>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3 font-mono text-[10.5px]">
              <div className="min-w-0 rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                <div className="text-[9px] text-[#7C8DB5]">WORKSPACE ANALYSIS SYNC</div>
                <div
                  title={lastAnalysisTimestamp ?? 'None yet'}
                  className="mt-1 truncate font-semibold text-[#EAF0FF]"
                >
                  {lastAnalysisTimestamp ?? 'None yet'}
                </div>
              </div>
              <div className="min-w-0 rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                <div className="text-[9px] text-[#7C8DB5]">SHADOWLEAK SCAN TIMESTAMP</div>
                <div
                  title={overview?.shadowleak.scanned_at ?? 'Unavailable'}
                  className="mt-1 truncate font-semibold text-[#F0ABFC]"
                >
                  {overview?.shadowleak.scanned_at ?? 'Unavailable'}
                </div>
              </div>
              <div className="min-w-0 rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                <div className="text-[9px] text-[#7C8DB5]">ACTIVE WORKSPACE INCIDENTS</div>
                <div className="mt-1 truncate font-semibold text-[#22E4FF]">
                  {overview?.incidents.incidents.length ?? 0} authorized items
                </div>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="font-mono text-[10px] text-[#AAB6D6]">
                AUTHORIZED WORKSPACE INCIDENT ACTIVITY ({workspaceId} · NOT AUTH AUDIT LOGS)
              </div>
              {!overview || overview.incidents.incidents.length === 0 ? (
                <div className="flex items-center gap-2 rounded border border-[#1E2B52] bg-[#0A1022]/80 px-3 py-3 text-[#AAB6D6]">
                  <AlertTriangle className="h-4 w-4 text-[#AAB6D6]" />
                  No workspace incident activity available for this workspace.
                </div>
              ) : (
                <div className="space-y-1.5">
                  {overview.incidents.incidents.slice(0, 10).map((inc) => (
                    <div
                      key={inc.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52] bg-[#0A1022]/85 px-3 py-2"
                    >
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <StatusPill label={inc.severity} severity={inc.severity} />
                          <StatusPill
                            label={
                              inc.source_type === 'telemetry'
                                ? 'OBSERVED'
                                : inc.source_type === 'whatif'
                                  ? 'SIMULATED'
                                  : 'COMPUTED'
                            }
                            tone={
                              inc.source_type === 'telemetry'
                                ? 'cyan'
                                : inc.source_type === 'whatif'
                                  ? 'violet'
                                  : 'emerald'
                            }
                          />
                          <span className="font-semibold text-[#EAF0FF]">{inc.title}</span>
                        </div>
                        <div className="mt-0.5 font-mono text-[10px] text-[#AAB6D6]">
                          Component: {inc.affected_component} · Source: {inc.source_type} · Created:{' '}
                          {inc.created_at}
                        </div>
                      </div>
                      <StatusPill label={inc.status} tone="neutral" />
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </CyberPanel>
      )}
    </div>
  )
}
