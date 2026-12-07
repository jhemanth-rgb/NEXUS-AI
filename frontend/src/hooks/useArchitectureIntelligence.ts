import { useCallback, useEffect, useRef, useState } from 'react'
import {
  analyzeArchitecture,
  API_BASE_URL,
  fetchHealth,
  fetchSampleArchitecture,
  NexusApiError,
} from '../services/nexusApi'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiHealthResponse,
} from '../types/architectureApi'

export type BackendConnectionStatus = 'checking' | 'connected' | 'disconnected'

export interface ArchitectureBannerNotification {
  id: string
  tone: 'success' | 'error' | 'info'
  title: string
  message: string
  isConnectionError?: boolean
}

export function useArchitectureIntelligence() {
  const [connectionStatus, setConnectionStatus] =
    useState<BackendConnectionStatus>('checking')
  const [health, setHealth] = useState<ApiHealthResponse | null>(null)
  const [architecture, setArchitecture] = useState<ApiArchitectureSchema | null>(null)
  const [analysis, setAnalysis] = useState<ApiArchitectureAnalysisResponse | null>(null)
  const [isLoadingArchitecture, setIsLoadingArchitecture] = useState(false)
  const [isAnalyzing, setIsAnalyzing] = useState(false)
  const [analysisProgress, setAnalysisProgress] = useState(0)
  const [analysisStepLabel, setAnalysisStepLabel] = useState('Idle')
  const [lastAnalysisTimestamp, setLastAnalysisTimestamp] = useState<string | null>(null)
  const [notification, setNotification] =
    useState<ArchitectureBannerNotification | null>(null)

  const abortRef = useRef<AbortController | null>(null)

  const refreshArchitecture = useCallback(async () => {
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller

    setConnectionStatus('checking')
    setIsLoadingArchitecture(true)

    try {
      const [healthPayload, samplePayload] = await Promise.all([
        fetchHealth(controller.signal),
        fetchSampleArchitecture(controller.signal),
      ])

      setHealth(healthPayload)
      setArchitecture(samplePayload)
      setConnectionStatus('connected')
      setNotification((prev) => (prev?.tone === 'error' ? null : prev))
    } catch (err) {
      if (controller.signal.aborted) return
      const apiErr =
        err instanceof NexusApiError
          ? err
          : new NexusApiError(`Failed to reach backend at ${API_BASE_URL}.`, null, true)

      setConnectionStatus('disconnected')
      setHealth(null)
      setNotification({
        id: `err-${Date.now()}`,
        tone: 'error',
        title: 'Backend Connection Error',
        message: apiErr.message,
        isConnectionError: apiErr.isNetworkError,
      })
    } finally {
      if (!controller.signal.aborted) {
        setIsLoadingArchitecture(false)
      }
    }
  }, [])

  const runAnalyzeArchitecture = useCallback(async () => {
    if (isAnalyzing) return
    abortRef.current?.abort()
    const controller = new AbortController()
    abortRef.current = controller

    setIsAnalyzing(true)
    setAnalysisProgress(20)
    setAnalysisStepLabel('Checking FastAPI health & fetching sample architecture...')

    try {
      const [healthPayload, samplePayload] = await Promise.all([
        fetchHealth(controller.signal),
        fetchSampleArchitecture(controller.signal),
      ])
      setHealth(healthPayload)
      setArchitecture(samplePayload)
      setConnectionStatus('connected')

      setAnalysisProgress(65)
      setAnalysisStepLabel('Running NetworkX graph intelligence analysis...')

      const analysisResult = await analyzeArchitecture(samplePayload, controller.signal)

      setAnalysis(analysisResult)
      setAnalysisProgress(100)
      setAnalysisStepLabel('Structural analysis complete')
      setLastAnalysisTimestamp(new Date().toLocaleTimeString())
      setNotification({
        id: `ok-${Date.now()}`,
        tone: 'success',
        title: 'Architecture Analysis Complete',
        message: `Analyzed ${analysisResult.node_count} nodes and ${analysisResult.edge_count} edges (${analysisResult.critical_components.length} critical, ${analysisResult.single_points_of_failure.length} SPOF).`,
      })
    } catch (err) {
      if (controller.signal.aborted) return
      const apiErr =
        err instanceof NexusApiError
          ? err
          : new NexusApiError('Architecture analysis failed.', null, true)

      if (apiErr.isNetworkError) {
        setConnectionStatus('disconnected')
        setHealth(null)
      }
      setAnalysisProgress(0)
      setAnalysisStepLabel('Analysis failed')
      setNotification({
        id: `err-${Date.now()}`,
        tone: 'error',
        title: apiErr.isNetworkError
          ? 'Backend Disconnected'
          : 'Architecture Analysis Error',
        message: apiErr.message,
        isConnectionError: apiErr.isNetworkError,
      })
    } finally {
      if (!controller.signal.aborted) {
        setIsAnalyzing(false)
      }
    }
  }, [isAnalyzing])

  const dismissNotification = useCallback(() => {
    setNotification(null)
  }, [])

  useEffect(() => {
    void refreshArchitecture()
    return () => {
      abortRef.current?.abort()
    }
  }, [refreshArchitecture])

  return {
    connectionStatus,
    health,
    architecture,
    analysis,
    isLoadingArchitecture,
    isAnalyzing,
    analysisProgress,
    analysisStepLabel,
    lastAnalysisTimestamp,
    notification,
    refreshArchitecture,
    runAnalyzeArchitecture,
    dismissNotification,
  }
}
