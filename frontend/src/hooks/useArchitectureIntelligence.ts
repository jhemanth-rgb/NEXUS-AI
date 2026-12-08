import { useCallback, useEffect, useRef, useState } from 'react'
import {
  analyzeWorkspaceArchitecture,
  API_BASE_URL,
  clearStoredAccessToken,
  clearWhatIfSimulation,
  fetchCurrentUser,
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
  recordTelemetryEvent,
  runShadowLeakScan,
  runWhatIfSimulation,
  setNodeQuarantine,
  updateDefenseLayerPolicy,
  updateIncidentStatus,
} from '../services/nexusApi'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiAuthenticatedUser,
  ApiHealthResponse,
  ApiIncidentStatusUpdateRequest,
  ApiSimulationScenarioSpec,
  ApiTelemetryEventRequest,
  ApiTimeRange,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'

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
  const [isAuthenticating, setIsAuthenticating] = useState(false)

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
    setArchitecture(null)
    setOverview(null)
    setSavedAnalysis(null)
    setScenarios([])
    setSelectedScenarioId(null)
    setLastAnalysisTimestamp(null)
  }, [])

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
    async (nodeId: string, currentlyIsolated: boolean) => {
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
      } catch (err) {
        handleApiError(err, 'Quarantine Action Failed')
      } finally {
        setMutatingNodeId(null)
      }
    },
    [workspaceId, timeRange, loadWorkspaceBundle, handleApiError],
  )

  const saveDefensePolicy = useCallback(
    async (layerId: string, policyNote: string) => {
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
      } catch (err) {
        handleApiError(err, 'Defense Layer Update Failed')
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
    ) => {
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
      } catch (err) {
        handleApiError(err, 'Incident Update Failed')
      } finally {
        setUpdatingIncidentId(null)
      }
    },
    [workspaceId, timeRange, loadWorkspaceBundle, handleApiError],
  )

  const triggerShadowLeakScan = useCallback(async () => {
    if (isScanningShadowLeak) return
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
    } catch (err) {
      handleApiError(err, 'ShadowLeak Scan Failed')
    } finally {
      setIsScanningShadowLeak(false)
    }
  }, [isScanningShadowLeak, workspaceId, timeRange, loadWorkspaceBundle, handleApiError])

  const executeWhatIf = useCallback(
    async (scenarioId?: string, targetNodeId?: string) => {
      if (isRunningWhatIf) return
      setIsRunningWhatIf(true)
      try {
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
      } catch (err) {
        handleApiError(err, 'WhatIf Simulation Failed')
      } finally {
        setIsRunningWhatIf(false)
      }
    },
    [
      isRunningWhatIf,
      workspaceId,
      selectedScenarioId,
      timeRange,
      loadWorkspaceBundle,
      handleApiError,
    ],
  )

  const resetWhatIf = useCallback(async () => {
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
  }, [workspaceId, timeRange, loadWorkspaceBundle, handleApiError])

  const submitTelemetryEvent = useCallback(
    async (payload: ApiTelemetryEventRequest) => {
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
      } catch (err) {
        handleApiError(err, 'Telemetry Ingestion Failed')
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
      try {
        const tokenRes = await loginUser(email, password)
        setCurrentUser(tokenRes.user)
        setAuthStatus('authenticated')
        setNotification(null)
        await loadWorkspaceBundle(initialWorkspaceId, timeRange)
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

  const signOut = useCallback(async () => {
    loadAbortRef.current?.abort()
    try {
      await logoutUser()
    } catch {
      clearStoredAccessToken()
    } finally {
      clearCachedWorkspaceState()
      setCurrentUser(null)
      setAuthStatus('unauthenticated')
      setAuthError(null)
      setNotification(null)
    }
  }, [clearCachedWorkspaceState])

  useEffect(() => {
    return onAuthExpired((reason) => {
      loadAbortRef.current?.abort()
      clearCachedWorkspaceState()
      setCurrentUser(null)
      setAuthStatus('unauthenticated')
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
        setCurrentUser(user)
        setAuthStatus('authenticated')
        await loadWorkspaceBundle(initialWorkspaceId, '24H')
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

  const canWriteWorkspace =
    currentUser?.role === 'ADMIN' ||
    (workspaceId ? currentUser?.workspace_roles?.[workspaceId] === 'OWNER' : false)

  return {
    authStatus,
    currentUser,
    authError,
    isAuthenticating,
    canWriteWorkspace,
    signIn,
    signOut,
    connectionStatus,
    health,
    workspaces,
    workspaceId,
    timeRange,
    architecture,
    overview,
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
