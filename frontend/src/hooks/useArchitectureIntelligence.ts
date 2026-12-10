import { useCallback, useEffect, useRef, useState } from 'react'
import {
  analyzeWorkspaceArchitecture,
  API_BASE_URL,
  clearStoredAccessToken,
  clearWhatIfSimulation,
  fetchCurrentUser,
  fetchDemoStatus,
  fetchHealth,
  fetchWhatIfScenarios,
  fetchWorkspaceArchitecture,
  fetchWorkspaceOverview,
  fetchWorkspaces,
  getStoredAccessToken,
  loginUser,
  logoutUser,
  NexusApiError,
  onAuthExpired,
  previewWhatIfSimulation,
  recordTelemetryEvent,
  runShadowLeakScan,
  runWhatIfSimulation,
  setNodeQuarantine,
  startDemoSession,
  updateDefenseLayerPolicy,
  updateIncidentStatus,
} from '../services/nexusApi'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiAuthenticatedUser,
  ApiDemoStatusResponse,
  ApiHealthResponse,
  ApiIncidentStatusUpdateRequest,
  ApiShadowLeakScanResponse,
  ApiSimulationScenarioSpec,
  ApiTelemetryEventRequest,
  ApiTimeRange,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'
import {
  applyDemoPreviewToOverview,
  DEMO_SESSION_LOGOUT_NOTICE,
  getDefaultWorkspaceIdForUser,
  isDemoUser,
  resolveWhatIfExecutionMode,
} from '../utils/demoSession'

export type BackendConnectionStatus = 'checking' | 'connected' | 'disconnected'
export type AuthStatus = 'checking' | 'unauthenticated' | 'authenticated'

export interface ArchitectureBannerNotification {
  id: string
  tone: 'success' | 'error' | 'info'
  title: string
  message: string
  isConnectionError?: boolean
}

export function useArchitectureIntelligence(initialWorkspaceId = 'ws-enterprise-mesh') {
  const [authStatus, setAuthStatus] = useState<AuthStatus>('checking')
  const [currentUser, setCurrentUser] = useState<ApiAuthenticatedUser | null>(null)
  const [authError, setAuthError] = useState<string | null>(null)
  const [authNotice, setAuthNotice] = useState<string | null>(null)
  const [isAuthenticating, setIsAuthenticating] = useState(false)
  const [demoStatus, setDemoStatus] = useState<ApiDemoStatusResponse | null>(null)
  const [demoPreviewByWs, setDemoPreviewByWs] = useState<
    Record<string, ApiWhatIfSimulationResponse | null>
  >({})

  const [connectionStatus, setConnectionStatus] =
    useState<BackendConnectionStatus>('checking')
  const [health, setHealth] = useState<ApiHealthResponse | null>(null)
  const [workspaces, setWorkspaces] = useState<ApiWorkspaceSummaryItem[]>([])
  const [workspaceId, setWorkspaceId] = useState<string>(initialWorkspaceId)
  const [timeRange, setTimeRange] = useState<ApiTimeRange>('24H')

  const [architecture, setArchitecture] = useState<ApiArchitectureSchema | null>(null)
  const [overview, setOverview] = useState<ApiWorkspaceOverviewResponse | null>(null)
  const [savedAnalysis, setSavedAnalysis] =
    useState<ApiArchitectureAnalysisResponse | null>(null)
  const [scenarios, setScenarios] = useState<ApiSimulationScenarioSpec[]>([])
  const [selectedScenarioId, setSelectedScenarioId] = useState<string | null>(null)

  const [isLoadingWorkspace, setIsLoadingWorkspace] = useState(false)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [analysisProgress, setAnalysisProgress] = useState(0)
  const [analysisStepLabel, setAnalysisStepLabel] = useState('Idle')
  const [lastAnalysisTimestamp, setLastAnalysisTimestamp] = useState<string | null>(null)

  const [mutatingNodeId, setMutatingNodeId] = useState<string | null>(null)
  const [updatingLayerId, setUpdatingLayerId] = useState<string | null>(null)
  const [updatingIncidentId, setUpdatingIncidentId] = useState<string | null>(null)
  const [isScanningShadowLeak, setIsScanningShadowLeak] = useState(false)
  const [isRunningWhatIf, setIsRunningWhatIf] = useState(false)
  const [isRecordingTelemetry, setIsRecordingTelemetry] = useState(false)

  const [notification, setNotification] =
    useState<ArchitectureBannerNotification | null>(null)

  const loadAbortRef = useRef<AbortController | null>(null)

  const clearCachedWorkspaceState = useCallback(() => {
    setHealth(null)
    setWorkspaces([])
    setWorkspaceId(initialWorkspaceId)
    setArchitecture(null)
    setOverview(null)
    setSavedAnalysis(null)
    setScenarios([])
    setSelectedScenarioId(null)
    setLastAnalysisTimestamp(null)
    setDemoPreviewByWs({})
  }, [initialWorkspaceId])

  const handleApiError = useCallback((err: unknown, fallbackTitle: string) => {
    const apiErr =
      err instanceof NexusApiError
        ? err
        : new NexusApiError(`Unable to reach backend at ${API_BASE_URL}.`, null, true)

    if (apiErr.status === 401) {
      return
    }

    if (apiErr.isNetworkError) {
      setConnectionStatus('disconnected')
      setHealth(null)
      setArchitecture(null)
      setOverview(null)
      setSavedAnalysis(null)
      setScenarios([])
    }

    setNotification({
      id: `err-${Date.now()}`,
      tone: 'error',
      title: apiErr.isNetworkError ? 'Backend Disconnected' : fallbackTitle,
      message: apiErr.message,
      isConnectionError: apiErr.isNetworkError,
    })
  }, [])

  const loadWorkspaceBundle = useCallback(
    async (
      targetWorkspaceId: string,
      targetRange: ApiTimeRange,
      options?: { clearOnSwitch?: boolean },
    ) => {
      if (!getStoredAccessToken()) {
        return
      }
      loadAbortRef.current?.abort()
      const controller = new AbortController()
      loadAbortRef.current = controller

      if (options?.clearOnSwitch) {
        setArchitecture(null)
        setOverview(null)
        setSavedAnalysis(null)
        setLastAnalysisTimestamp(null)
        setScenarios([])
      }

      setConnectionStatus((prev) => (prev === 'disconnected' ? 'checking' : prev))
      setIsLoadingWorkspace(true)

      try {
        const [healthPayload, workspacesPayload] = await Promise.all([
          fetchHealth(controller.signal),
          fetchWorkspaces(controller.signal),
        ])

        const permittedIds = workspacesPayload.workspaces.map((ws) => ws.id)
        const resolvedWorkspaceId = permittedIds.includes(targetWorkspaceId)
          ? targetWorkspaceId
          : (permittedIds[0] ?? '')

        setHealth(healthPayload)
        setWorkspaces(workspacesPayload.workspaces)

        if (!resolvedWorkspaceId) {
          setArchitecture(null)
          setOverview(null)
          setSavedAnalysis(null)
          setScenarios([])
          setConnectionStatus('connected')
          setNotification({
            id: `no-ws-${Date.now()}`,
            tone: 'info',
            title: 'No Assigned Workspaces',
            message: 'Your account has no workspace assignments yet. Contact an administrator.',
          })
          return
        }

        if (resolvedWorkspaceId !== targetWorkspaceId) {
          setWorkspaceId(resolvedWorkspaceId)
        }

        const [archPayload, overviewPayload, scenariosPayload] = await Promise.all([
          fetchWorkspaceArchitecture(resolvedWorkspaceId, controller.signal),
          fetchWorkspaceOverview(resolvedWorkspaceId, targetRange, controller.signal),
          fetchWhatIfScenarios(resolvedWorkspaceId, controller.signal),
        ])

        setArchitecture(archPayload.architecture)
        setOverview(overviewPayload)
        setSavedAnalysis(archPayload.effective_analysis)
        if (archPayload.latest_saved_at) {
          setLastAnalysisTimestamp(
            new Date(archPayload.latest_saved_at).toLocaleTimeString(),
          )
        } else {
          setLastAnalysisTimestamp(null)
        }

        setScenarios(scenariosPayload.scenarios)
        setSelectedScenarioId((prev) =>
          prev && scenariosPayload.scenarios.some((s) => s.id === prev)
            ? prev
            : (scenariosPayload.scenarios[0]?.id ?? null),
        )
        setConnectionStatus('connected')
        setNotification((prev) => (prev?.tone === 'error' ? null : prev))
      } catch (err) {
        if (controller.signal.aborted) return
        handleApiError(err, 'Workspace Load Error')
      } finally {
        if (!controller.signal.aborted) {
          setIsLoadingWorkspace(false)
        }
      }
    },
    [handleApiError],
  )

  const refreshWorkspace = useCallback(async () => {
    await loadWorkspaceBundle(workspaceId, timeRange)
  }, [loadWorkspaceBundle, workspaceId, timeRange])

  const selectWorkspace = useCallback(
    async (nextWorkspaceId: string) => {
      setWorkspaceId(nextWorkspaceId)
      setSelectedScenarioId(null)
      await loadWorkspaceBundle(nextWorkspaceId, timeRange, { clearOnSwitch: true })
    },
    [loadWorkspaceBundle, timeRange],
  )

  const selectTimeRange = useCallback(
    async (nextRange: ApiTimeRange) => {
      setTimeRange(nextRange)
      await loadWorkspaceBundle(workspaceId, nextRange)
    },
    [loadWorkspaceBundle, workspaceId],
  )

  const runAnalyzeWorkspace = useCallback(async () => {
    if (isAnalyzing) return
    setIsAnalyzing(true)
    setAnalysisProgress(30)
    setAnalysisStepLabel(`Running NetworkX structural analysis on ${workspaceId}...`)

    try {
      const analysisResult = await analyzeWorkspaceArchitecture(workspaceId)
      setAnalysisProgress(80)
      setAnalysisStepLabel('Refreshing workspace security posture...')

      await loadWorkspaceBundle(workspaceId, timeRange)
      setSavedAnalysis(analysisResult)
      setAnalysisProgress(100)
      setAnalysisStepLabel('Structural analysis saved')
      setLastAnalysisTimestamp(new Date().toLocaleTimeString())
      setNotification({
        id: `ok-${Date.now()}`,
        tone: 'success',
        title: 'Workspace Analysis Saved',
        message: `Analyzed ${analysisResult.node_count} nodes and ${analysisResult.edge_count} edges (${analysisResult.critical_components.length} critical, ${analysisResult.single_points_of_failure.length} SPOF).`,
      })
    } catch (err) {
      setAnalysisProgress(0)
      setAnalysisStepLabel('Analysis failed')
      handleApiError(err, 'Architecture Analysis Error')
    } finally {
      setIsAnalyzing(false)
    }
  }, [isAnalyzing, workspaceId, timeRange, loadWorkspaceBundle, handleApiError])

  const toggleNodeQuarantine = useCallback(
    async (nodeId: string, currentlyIsolated: boolean): Promise<boolean> => {
      setMutatingNodeId(nodeId)
      try {
        const res = await setNodeQuarantine(workspaceId, nodeId, {
          isolated: !currentlyIsolated,
          reason: !currentlyIsolated
            ? 'Isolated from NEXUS Command Center'
            : 'Released from NEXUS Command Center',
        })
        await loadWorkspaceBundle(workspaceId, timeRange)
        setNotification({
          id: `quar-${Date.now()}`,
          tone: 'success',
          title: res.isolated ? 'Node Isolated' : 'Quarantine Released',
          message: `${nodeId} ${res.isolated ? 'quarantined' : 'restored'} in SQLite; resilience & risk recalculated (${res.resilience.overall_score}%).`,
        })
        return true
      } catch (err) {
        handleApiError(err, 'Quarantine Action Failed')
        return false
      } finally {
        setMutatingNodeId(null)
      }
    },
    [workspaceId, timeRange, loadWorkspaceBundle, handleApiError],
  )

  const saveDefensePolicy = useCallback(
    async (layerId: string, policyNote: string): Promise<boolean> => {
      setUpdatingLayerId(layerId)
      try {
        const updated = await updateDefenseLayerPolicy(workspaceId, layerId, {
          policy_note: policyNote,
        })
        await loadWorkspaceBundle(workspaceId, timeRange)
        setNotification({
          id: `dl-${Date.now()}`,
          tone: 'success',
          title: 'Defense Policy Saved',
          message: `Updated ${updated.name} policy note in SQLite.`,
        })
        return true
      } catch (err) {
        handleApiError(err, 'Defense Layer Update Failed')
        return false
      } finally {
        setUpdatingLayerId(null)
      }
    },
    [workspaceId, timeRange, loadWorkspaceBundle, handleApiError],
  )

  const transitionIncidentStatus = useCallback(
    async (
      incidentId: string,
      status: ApiIncidentStatusUpdateRequest['status'],
    ): Promise<boolean> => {
      setUpdatingIncidentId(incidentId)
      try {
        const updated = await updateIncidentStatus(workspaceId, incidentId, { status })
        await loadWorkspaceBundle(workspaceId, timeRange)
        setNotification({
          id: `inc-${Date.now()}`,
          tone: 'success',
          title: 'Incident Updated',
          message: `${updated.id} transitioned to ${updated.status}.`,
        })
        return true
      } catch (err) {
        handleApiError(err, 'Incident Update Failed')
        return false
      } finally {
        setUpdatingIncidentId(null)
      }
    },
    [workspaceId, timeRange, loadWorkspaceBundle, handleApiError],
  )

  const triggerShadowLeakScan = useCallback(async (): Promise<ApiShadowLeakScanResponse | null> => {
    if (isScanningShadowLeak) return null
    setIsScanningShadowLeak(true)
    try {
      const scan = await runShadowLeakScan(workspaceId)
      await loadWorkspaceBundle(workspaceId, timeRange)
      setNotification({
        id: `sl-${Date.now()}`,
        tone: 'success',
        title: 'ShadowLeak Scan Complete',
        message: `Scanned ${scan.vectors.length} sensitive channels (${scan.flagged_count} flagged, ${scan.overall_exposure_percent}% overall exposure).`,
      })
      return scan
    } catch (err) {
      handleApiError(err, 'ShadowLeak Scan Failed')
      return null
    } finally {
      setIsScanningShadowLeak(false)
    }
  }, [isScanningShadowLeak, workspaceId, timeRange, loadWorkspaceBundle, handleApiError])

  const canWriteWorkspace =
    !isDemoUser(currentUser) &&
    (currentUser?.role === 'ADMIN' ||
      (workspaceId ? currentUser?.workspace_roles?.[workspaceId] === 'OWNER' : false))

  const isDemoSession = isDemoUser(currentUser)

  const executeWhatIf = useCallback(
    async (
      scenarioId?: string,
      targetNodeId?: string,
    ): Promise<ApiWhatIfSimulationResponse | null> => {
      if (isRunningWhatIf) return null
      const mode = resolveWhatIfExecutionMode(currentUser, canWriteWorkspace)
      if (mode === 'disabled') return null

      setIsRunningWhatIf(true)
      try {
        if (mode === 'preview') {
          const sim = await previewWhatIfSimulation(workspaceId, {
            scenario_id: scenarioId ?? selectedScenarioId,
            target_node_id: targetNodeId ?? null,
          })
          setDemoPreviewByWs((prev) => ({ ...prev, [workspaceId]: sim }))
          setNotification({
            id: `whatif-preview-${Date.now()}`,
            tone: 'info',
            title: 'WhatIf Preview Computed (SIMULATED · STATELESS)',
            message: `${sim.scenario.code}: Resilience delta ${sim.delta.resilience_delta >= 0 ? '+' : ''}${sim.delta.resilience_delta}%, Privacy delta ${sim.delta.privacy_exposure_delta >= 0 ? '+' : ''}${sim.delta.privacy_exposure_delta}% (sandbox preview only; nothing saved to database).`,
          })
          return sim
        }

        const sim = await runWhatIfSimulation(workspaceId, {
          scenario_id: scenarioId ?? selectedScenarioId,
          target_node_id: targetNodeId ?? null,
        })
        await loadWorkspaceBundle(workspaceId, timeRange)
        setNotification({
          id: `whatif-${Date.now()}`,
          tone: 'info',
          title: 'WhatIf Simulation Applied (SIMULATED)',
          message: `${sim.scenario.code}: Resilience delta ${sim.delta.resilience_delta >= 0 ? '+' : ''}${sim.delta.resilience_delta}%, Privacy delta ${sim.delta.privacy_exposure_delta >= 0 ? '+' : ''}${sim.delta.privacy_exposure_delta}%.`,
        })
        return sim
      } catch (err) {
        handleApiError(err, 'WhatIf Simulation Failed')
        return null
      } finally {
        setIsRunningWhatIf(false)
      }
    },
    [
      isRunningWhatIf,
      currentUser,
      canWriteWorkspace,
      workspaceId,
      selectedScenarioId,
      timeRange,
      loadWorkspaceBundle,
      handleApiError,
    ],
  )

  const resetWhatIf = useCallback(async () => {
    if (isDemoSession) {
      setDemoPreviewByWs((prev) => ({ ...prev, [workspaceId]: null }))
      setNotification({
        id: `whatif-clr-${Date.now()}`,
        tone: 'info',
        title: 'Stateless WhatIf Preview Cleared',
        message: 'Cleared in-session WhatIf preview overlay (demo workspaces remain unmodified).',
      })
      return
    }
    setIsRunningWhatIf(true)
    try {
      const res = await clearWhatIfSimulation(workspaceId)
      await loadWorkspaceBundle(workspaceId, timeRange)
      setNotification({
        id: `whatif-clr-${Date.now()}`,
        tone: 'success',
        title: 'WhatIf Simulation Cleared',
        message: res.message,
      })
    } catch (err) {
      handleApiError(err, 'Clear Simulation Failed')
    } finally {
      setIsRunningWhatIf(false)
    }
  }, [isDemoSession, workspaceId, timeRange, loadWorkspaceBundle, handleApiError])

  const submitTelemetryEvent = useCallback(
    async (payload: ApiTelemetryEventRequest): Promise<boolean> => {
      setIsRecordingTelemetry(true)
      try {
        const created = await recordTelemetryEvent(workspaceId, payload)
        await loadWorkspaceBundle(workspaceId, timeRange)
        setNotification({
          id: `tel-${Date.now()}`,
          tone: 'success',
          title: 'Telemetry Event Recorded (OBSERVED)',
          message: `Recorded ${created.category} (${created.blocked ? 'BLOCKED' : 'UNBLOCKED'}) as event #${created.event_id}.`,
        })
        return true
      } catch (err) {
        handleApiError(err, 'Telemetry Ingestion Failed')
        return false
      } finally {
        setIsRecordingTelemetry(false)
      }
    },
    [workspaceId, timeRange, loadWorkspaceBundle, handleApiError],
  )

  const dismissNotification = useCallback(() => {
    setNotification(null)
  }, [])

  const signIn = useCallback(
    async (email: string, password: string) => {
      setIsAuthenticating(true)
      setAuthError(null)
      setAuthNotice(null)
      try {
        const tokenRes = await loginUser(email, password)
        const targetWs = getDefaultWorkspaceIdForUser(tokenRes.user, initialWorkspaceId)
        setCurrentUser(tokenRes.user)
        setAuthStatus('authenticated')
        setWorkspaceId(targetWs)
        setNotification(null)
        await loadWorkspaceBundle(targetWs, timeRange)
      } catch (err) {
        clearStoredAccessToken()
        setCurrentUser(null)
        setAuthStatus('unauthenticated')
        const message =
          err instanceof NexusApiError
            ? err.message
            : 'Unable to sign in. Check credentials and backend connectivity.'
        setAuthError(message)
      } finally {
        setIsAuthenticating(false)
      }
    },
    [initialWorkspaceId, timeRange, loadWorkspaceBundle],
  )

  const signInDemo = useCallback(async () => {
    setIsAuthenticating(true)
    setAuthError(null)
    setAuthNotice(null)
    try {
      const tokenRes = await startDemoSession()
      if (!isDemoUser(tokenRes.user)) {
        clearStoredAccessToken()
        setCurrentUser(null)
        setAuthStatus('unauthenticated')
        setAuthError('Received unexpected principal role from public demo endpoint.')
        return
      }
      const targetWs = getDefaultWorkspaceIdForUser(tokenRes.user, initialWorkspaceId)
      setCurrentUser(tokenRes.user)
      setAuthStatus('authenticated')
      setWorkspaceId(targetWs)
      setNotification(null)
      await loadWorkspaceBundle(targetWs, timeRange)
    } catch (err) {
      clearStoredAccessToken()
      setCurrentUser(null)
      setAuthStatus('unauthenticated')
      const message =
        err instanceof NexusApiError
          ? err.message
          : 'Unable to launch Public Demo session. Check backend connectivity.'
      setAuthError(message)
    } finally {
      setIsAuthenticating(false)
    }
  }, [initialWorkspaceId, timeRange, loadWorkspaceBundle])

  const signOut = useCallback(
    async (noticeReason?: string, skipServerLogout = false) => {
      loadAbortRef.current?.abort()
      const wasDemo = isDemoUser(currentUser)
      try {
        if (skipServerLogout) {
          clearStoredAccessToken()
        } else {
          await logoutUser()
        }
      } catch {
        clearStoredAccessToken()
      } finally {
        clearCachedWorkspaceState()
        setCurrentUser(null)
        setAuthStatus('unauthenticated')
        setAuthError(null)
        setAuthNotice(
          noticeReason ?? (wasDemo ? DEMO_SESSION_LOGOUT_NOTICE : null),
        )
        setNotification(null)
      }
    },
    [clearCachedWorkspaceState, currentUser],
  )

  const refreshCurrentUser = useCallback(async () => {
    try {
      const user = await fetchCurrentUser()
      setCurrentUser(user)
    } catch (err) {
      handleApiError(err, 'Session Refresh Failed')
    }
  }, [handleApiError])

  useEffect(() => {
    return onAuthExpired((reason) => {
      loadAbortRef.current?.abort()
      clearCachedWorkspaceState()
      setCurrentUser(null)
      setAuthStatus('unauthenticated')
      setAuthNotice(null)
      setAuthError(reason || 'Your session expired. Please sign in again.')
      setNotification(null)
    })
  }, [clearCachedWorkspaceState])

  useEffect(() => {
    let cancelled = false
    const bootstrapAuth = async () => {
      const existingToken = getStoredAccessToken()
      if (!existingToken) {
        if (!cancelled) {
          setAuthStatus('unauthenticated')
        }
        return
      }
      try {
        const user = await fetchCurrentUser()
        if (cancelled) return
        const targetWs = getDefaultWorkspaceIdForUser(user, initialWorkspaceId)
        setCurrentUser(user)
        setAuthStatus('authenticated')
        setWorkspaceId(targetWs)
        await loadWorkspaceBundle(targetWs, '24H')
      } catch (err) {
        if (cancelled) return
        clearStoredAccessToken()
        setCurrentUser(null)
        setAuthStatus('unauthenticated')
        if (err instanceof NexusApiError && err.status !== 401) {
          setAuthError(err.message)
        }
      }
    }

    void bootstrapAuth()
    return () => {
      cancelled = true
      loadAbortRef.current?.abort()
    }
  }, [loadWorkspaceBundle, initialWorkspaceId])

  useEffect(() => {
    if (authStatus !== 'unauthenticated') return
    const controller = new AbortController()
    fetchDemoStatus(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setDemoStatus(res)
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setDemoStatus(null)
        }
      })
    return () => controller.abort()
  }, [authStatus])

  const effectiveOverview = applyDemoPreviewToOverview(
    overview,
    demoPreviewByWs[workspaceId],
    isDemoSession,
  )

  return {
    authStatus,
    currentUser,
    isDemoSession,
    demoStatus,
    authError,
    authNotice,
    isAuthenticating,
    canWriteWorkspace,
    signIn,
    signInDemo,
    signOut,
    refreshCurrentUser,
    connectionStatus,
    health,
    workspaces,
    workspaceId,
    timeRange,
    architecture,
    overview: effectiveOverview,
    savedAnalysis,
    scenarios,
    selectedScenarioId,
    setSelectedScenarioId,
    isLoadingWorkspace,
    isAnalyzing,
    analysisProgress,
    analysisStepLabel,
    lastAnalysisTimestamp,
    mutatingNodeId,
    updatingLayerId,
    updatingIncidentId,
    isScanningShadowLeak,
    isRunningWhatIf,
    isRecordingTelemetry,
    notification,
    selectWorkspace,
    selectTimeRange,
    refreshWorkspace,
    runAnalyzeWorkspace,
    toggleNodeQuarantine,
    saveDefensePolicy,
    transitionIncidentStatus,
    triggerShadowLeakScan,
    executeWhatIf,
    resetWhatIf,
    submitTelemetryEvent,
    dismissNotification,
  }
}
