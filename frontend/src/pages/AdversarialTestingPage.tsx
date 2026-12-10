import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ExternalLink,
  FlaskConical,
  GitBranch,
  Lock,
  Play,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Wrench,
  X,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import { AttackPressureChart } from '../components/overview/AttackPressureChart'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import { analyzeArchitecture, validateArchitecture } from '../services/nexusApi'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiSeverity,
  ApiShadowLeakScanResponse,
  ApiSimulationScenarioSpec,
  ApiTelemetryCategory,
  ApiTelemetryEventRequest,
  ApiTimeRange,
  ApiValidationResponse,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'
import {
  applyScratchHardeningPresets,
  buildAdversarialProbeMatrix,
  compareArchitectureAnalyses,
  DEFAULT_HARDENING_OPTIONS,
  evaluateGuardrailAudit,
  type AdversarialProbeSpec,
  type HardeningComparisonSummary,
  type ScratchHardeningOptions,
} from '../utils/adversarialTesting'

interface AdversarialTestingPageProps {
  workspaceId: string
  workspaces: ApiWorkspaceSummaryItem[]
  timeRange: ApiTimeRange
  canWriteWorkspace: boolean
  isDemo?: boolean
  connectionStatus: BackendConnectionStatus
  architecture: ApiArchitectureSchema | null
  overview: ApiWorkspaceOverviewResponse | null
  savedAnalysis: ApiArchitectureAnalysisResponse | null
  scenarios: ApiSimulationScenarioSpec[]
  isLoadingWorkspace: boolean
  isScanningShadowLeak: boolean
  isRunningWhatIf: boolean
  isRecordingTelemetry: boolean
  errorMessage: string | null
  onRefreshWorkspace: () => Promise<void>
  onRunShadowLeakScan: () => Promise<ApiShadowLeakScanResponse | null>
  onRunSimulation: (
    scenarioId?: string,
    targetNodeId?: string,
  ) => Promise<ApiWhatIfSimulationResponse | null>
  onClearSimulation: () => Promise<void>
  onRecordTelemetry: (payload: ApiTelemetryEventRequest) => Promise<boolean>
}

type AdversarialTab = 'probes' | 'guardrails' | 'paths' | 'hardening' | 'telemetry'

interface ProbeSessionExecution {
  runId: string
  probeCode: string
  probeTitle: string
  category: ApiTelemetryCategory
  mode: 'COMPUTED' | 'SIMULATED'
  targetNodeId: string | null
  summary: string
  detail: string
  executedAt: string
}

interface ScratchComparisonState {
  workspaceId: string
  hardenedSchema: ApiArchitectureSchema
  validation: ApiValidationResponse
  hardenedAnalysis: ApiArchitectureAnalysisResponse
  comparison: HardeningComparisonSummary
}

export function AdversarialTestingPage({
  workspaceId,
  workspaces,
  timeRange,
  canWriteWorkspace,
  isDemo = false,
  connectionStatus,
  architecture,
  overview,
  savedAnalysis,
  scenarios,
  isLoadingWorkspace,
  isScanningShadowLeak,
  isRunningWhatIf,
  isRecordingTelemetry,
  errorMessage,
  onRefreshWorkspace,
  onRunShadowLeakScan,
  onRunSimulation,
  onClearSimulation,
  onRecordTelemetry,
}: AdversarialTestingPageProps) {
  const navigate = useNavigate()
  const [activeTab, setActiveTab] = useState<AdversarialTab>('probes')
  const [categoryFilter, setCategoryFilter] = useState<ApiTelemetryCategory | 'ALL'>('ALL')
  const [selectedProbeId, setSelectedProbeId] = useState<string>('probe-prompt-injection')
  const [probeRunsByWs, setProbeRunsByWs] = useState<Record<string, ProbeSessionExecution[]>>({})
  const [guardrailSearch, setGuardrailSearch] = useState('')
  const [guardrailSeverity, setGuardrailSeverity] = useState<ApiSeverity | 'ALL'>('ALL')

  const [hardeningOptions, setHardeningOptions] = useState<ScratchHardeningOptions>(
    DEFAULT_HARDENING_OPTIONS,
  )
  const [scratchState, setScratchState] = useState<ScratchComparisonState | null>(null)
  const [isComparingScratch, setIsComparingScratch] = useState(false)
  const [scratchError, setScratchError] = useState<string | null>(null)
  const [showScratchJson, setShowScratchJson] = useState(false)

  const [telemetryCategory, setTelemetryCategory] =
    useState<ApiTelemetryCategory>('prompt_injection')
  const [telemetryBlocked, setTelemetryBlocked] = useState(true)
  const [telemetryContainmentMs, setTelemetryContainmentMs] = useState('140')
  const [telemetrySourceNode, setTelemetrySourceNode] = useState('')
  const [telemetryTargetNode, setTelemetryTargetNode] = useState('')
  const [actionBanner, setActionBanner] = useState<{
    tone: 'success' | 'error'
    text: string
  } | null>(null)

  const workspaceMeta = workspaces.find((w) => w.id === workspaceId) ?? null
  const effectiveAnalysis = overview?.effective_analysis ?? savedAnalysis
  const shadowleak = overview?.shadowleak ?? null
  const defenseLayers = overview?.defense_layers.layers ?? []
  const quarantinedIds = useMemo(
    () => overview?.quarantined_node_ids ?? [],
    [overview?.quarantined_node_ids],
  )
  const attackPressure = overview?.attack_pressure ?? null
  const incidents = useMemo(
    () => overview?.incidents.incidents ?? [],
    [overview?.incidents.incidents],
  )
  const activeSimulation = overview?.active_simulation ?? null

  const probeMatrix = useMemo(
    () =>
      buildAdversarialProbeMatrix(
        architecture,
        effectiveAnalysis,
        shadowleak,
        scenarios,
        quarantinedIds,
      ),
    [architecture, effectiveAnalysis, shadowleak, scenarios, quarantinedIds],
  )

  const filteredProbes = useMemo(
    () =>
      categoryFilter === 'ALL'
        ? probeMatrix
        : probeMatrix.filter((p) => p.category === categoryFilter),
    [probeMatrix, categoryFilter],
  )

  const selectedProbe = useMemo<AdversarialProbeSpec | null>(
    () =>
      filteredProbes.find((p) => p.id === selectedProbeId) ??
      probeMatrix.find((p) => p.id === selectedProbeId) ??
      filteredProbes[0] ??
      probeMatrix[0] ??
      null,
    [filteredProbes, probeMatrix, selectedProbeId],
  )

  const guardrailGaps = useMemo(
    () => evaluateGuardrailAudit(architecture, effectiveAnalysis, quarantinedIds),
    [architecture, effectiveAnalysis, quarantinedIds],
  )

  const filteredGaps = useMemo(() => {
    const q = guardrailSearch.trim().toLowerCase()
    return guardrailGaps.filter((g) => {
      if (guardrailSeverity !== 'ALL' && g.severity !== guardrailSeverity) return false
      if (!q) return true
      return [g.componentName, g.componentId, g.domain, g.evidence, ...g.missingControls]
        .join(' ')
        .toLowerCase()
        .includes(q)
    })
  }, [guardrailGaps, guardrailSeverity, guardrailSearch])

  const criticalGapCount = useMemo(
    () => guardrailGaps.filter((g) => g.severity === 'CRITICAL').length,
    [guardrailGaps],
  )

  const observedTelemetryIncidents = useMemo(
    () => incidents.filter((inc) => inc.source_type === 'telemetry'),
    [incidents],
  )

  const workspaceProbeRuns = probeRunsByWs[workspaceId] ?? []
  const activeScratch =
    scratchState && scratchState.workspaceId === workspaceId ? scratchState : null

  const appendProbeRun = (entry: ProbeSessionExecution) => {
    setProbeRunsByWs((prev) => ({
      ...prev,
      [workspaceId]: [entry, ...(prev[workspaceId] ?? [])].slice(0, 15),
    }))
  }

  const handleRunStructuralProbe = async (probe: AdversarialProbeSpec) => {
    if (!canWriteWorkspace || isScanningShadowLeak) return
    setActionBanner(null)
    const scan = await onRunShadowLeakScan()
    if (!scan) {
      setActionBanner({
        tone: 'error',
        text: `Failed to execute structural ShadowLeak scan for probe ${probe.code}.`,
      })
      return
    }
    appendProbeRun({
      runId: `${probe.code}-comp-${Date.now()}`,
      probeCode: probe.code,
      probeTitle: probe.title,
      category: probe.category,
      mode: 'COMPUTED',
      targetNodeId: probe.primaryTargetNodeId,
      summary: `ShadowLeak scan completed: ${scan.flagged_count} flagged vector(s), ${scan.overall_exposure_percent}% exposure.`,
      detail: `${probe.structuralFindingsCount} structural gap/path indicator(s) audited across ${scan.vectors.length} channels.`,
      executedAt: new Date().toLocaleTimeString(),
    })
    setActionBanner({
      tone: 'success',
      text: `Executed ${probe.code} structural inspection via ShadowLeak (COMPUTED).`,
    })
  }

  const canSimulate = canWriteWorkspace || isDemo
  const handleRunSimulatedStress = async (probe: AdversarialProbeSpec) => {
    if (!canSimulate || isRunningWhatIf) return
    setActionBanner(null)
    const sim = await onRunSimulation(
      probe.mappedScenarioId ?? undefined,
      probe.primaryTargetNodeId ?? undefined,
    )
    if (!sim) {
      setActionBanner({
        tone: 'error',
        text: `Counterfactual stress run failed for probe ${probe.code}.`,
      })
      return
    }
    appendProbeRun({
      runId: sim.simulation_id,
      probeCode: probe.code,
      probeTitle: probe.title,
      category: probe.category,
      mode: 'SIMULATED',
      targetNodeId: sim.scenario.target_node_id,
      summary: `${sim.scenario.code} on '${sim.scenario.target_node_id}': Resilience ${sim.delta.resilience_delta >= 0 ? '+' : ''}${sim.delta.resilience_delta}%, Privacy ${sim.delta.privacy_exposure_delta >= 0 ? '+' : ''}${sim.delta.privacy_exposure_delta}%.`,
      detail: `${sim.delta.cascading_affected_count ?? sim.cascade_impacts?.length ?? 0} cascading component(s) modeled (counterfactual only).`,
      executedAt: new Date().toLocaleTimeString(),
    })
    setActionBanner({
      tone: 'success',
      text: `Executed ${probe.code} counterfactual stress via WhatIf Engine (SIMULATED).`,
    })
  }

  const handleRunScratchHardening = async () => {
    if (!architecture || !effectiveAnalysis || isComparingScratch) return
    setIsComparingScratch(true)
    setScratchError(null)
    try {
      const validSeverId =
        hardeningOptions.severNodeId &&
        architecture.nodes.some((n) => n.id === hardeningOptions.severNodeId)
          ? hardeningOptions.severNodeId
          : null
      const hardenedSchema = applyScratchHardeningPresets(architecture, {
        ...hardeningOptions,
        severNodeId: validSeverId,
      })
      const validation = await validateArchitecture(hardenedSchema)
      if (!validation.valid) {
        setScratchError(validation.message || 'Hardened scratch schema failed validation.')
        return
      }
      const hardenedAnalysis = await analyzeArchitecture(hardenedSchema)
      const comparison = compareArchitectureAnalyses(
        architecture,
        effectiveAnalysis,
        hardenedSchema,
        hardenedAnalysis,
        quarantinedIds,
      )
      setScratchState({
        workspaceId,
        hardenedSchema,
        validation,
        hardenedAnalysis,
        comparison,
      })
      setActionBanner({
        tone: 'success',
        text: `Scratch hardening comparison completed statelessly (${comparison.gapsResolvedCount} guardrail gaps resolved, active workspace unchanged).`,
      })
    } catch (err) {
      setScratchError(
        err instanceof Error ? err.message : 'Scratch hardening analysis failed.',
      )
    } finally {
      setIsComparingScratch(false)
    }
  }

  const handleSubmitObservedTelemetry = async () => {
    if (!canWriteWorkspace || isRecordingTelemetry) return
    setActionBanner(null)
    const parsedMs = Number(telemetryContainmentMs)
    const ok = await onRecordTelemetry({
      category: telemetryCategory,
      blocked: telemetryBlocked,
      containment_ms: telemetryBlocked && Number.isFinite(parsedMs) ? Math.max(0, parsedMs) : 0,
      source_node_id:
        telemetrySourceNode &&
        architecture?.nodes.some((n) => n.id === telemetrySourceNode)
          ? telemetrySourceNode
          : null,
      target_node_id:
        telemetryTargetNode &&
        architecture?.nodes.some((n) => n.id === telemetryTargetNode)
          ? telemetryTargetNode
          : null,
    })
    setActionBanner(
      ok
        ? {
            tone: 'success',
            text: `Recorded OBSERVED telemetry event (${telemetryCategory}, ${telemetryBlocked ? 'BLOCKED' : 'UNBLOCKED'}) in SQLite.`,
          }
        : {
            tone: 'error',
            text: 'Failed to submit observed telemetry event.',
          },
    )
  }

  if (connectionStatus === 'disconnected' && !overview) {
    return (
      <div className="space-y-4 pb-6">
        <CyberPanel
          title="Adversarial Testing Unavailable"
          subtitle="Unable to reach FastAPI intelligence and telemetry endpoints"
          badge="OFFLINE"
          accent="critical"
        >
          <div className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <AlertTriangle className="h-8 w-8 text-[#FF4D6A]" />
            <p className="max-w-md font-mono text-xs text-[#FFB3C0]">
              {errorMessage || 'Backend connection lost while loading adversarial testing workspace.'}
            </p>
            <button
              type="button"
              onClick={() => {
                void onRefreshWorkspace()
              }}
              className="rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
            >
              Retry Connection
            </button>
          </div>
        </CyberPanel>
      </div>
    )
  }

  return (
    <div className="space-y-4 pb-6">
      {/* Honest Scope & Provenance Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#8B5CF6]/45 bg-[#100B22]/90 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <StatusPill label="COMPUTED" tone="cyan" />
          <StatusPill label="SIMULATED" tone="violet" />
          <StatusPill label="OBSERVED" tone="emerald" />
          <span className="text-[#EAF0FF]">
            Red-Team Workbench · <strong>{workspaceMeta?.name ?? workspaceId}</strong>
          </span>
          <span className="text-[#AAB6D6]">
            · Structural & counterfactual testing only (no live external LLM exploitation; simulated
            probes never create OBSERVED telemetry).
          </span>
        </div>
        {!canWriteWorkspace && (
          <StatusPill label={isDemo ? 'DEMO · READ-ONLY' : 'READ-ONLY (VIEWER)'} tone="neutral" />
        )}
      </div>

      {actionBanner && (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-2 font-mono text-xs ${
            actionBanner.tone === 'success'
              ? 'border-[#10B981]/55 bg-[#081F1A]/90 text-[#A7F3D0]'
              : 'border-[#FF4D6A]/55 bg-[#1B0D1D]/90 text-[#FFD1D9]'
          }`}
        >
          <span>{actionBanner.text}</span>
          <button
            type="button"
            aria-label="Dismiss adversarial action message"
            onClick={() => setActionBanner(null)}
            className="rounded p-0.5 opacity-80 hover:opacity-100"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* 5 KPI Cards */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Adversarial Probes
            </span>
            <StatusPill label="COMPUTED" tone="cyan" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {probeMatrix.length}
            </span>
            <span className="font-mono text-[11px] text-[#FFB3C0]">
              {probeMatrix.filter((p) => p.structuralFindingsCount > 0).length} flagged
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Guardrail Gaps
            </span>
            <StatusPill label="COMPUTED" tone={criticalGapCount > 0 ? 'critical' : 'cyan'} />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {guardrailGaps.length}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {criticalGapCount} critical
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Exposure Paths
            </span>
            <StatusPill label={shadowleak?.provenance ?? 'COMPUTED'} tone="violet" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {shadowleak?.flagged_count ?? 0}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              / {effectiveAnalysis?.sensitive_data_flow_paths.length ?? 0} sensitive paths
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Scratch Hardening
            </span>
            <StatusPill
              label={activeScratch ? 'COMPUTED' : 'NOT RUN'}
              tone={activeScratch ? 'emerald' : 'neutral'}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {activeScratch ? `-${activeScratch.comparison.gapsResolvedCount}` : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {activeScratch
                ? `gaps (blast ${activeScratch.comparison.maxBlastDelta >= 0 ? '+' : ''}${activeScratch.comparison.maxBlastDelta})`
                : 'Stateless sandbox'}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Observed Telemetry
            </span>
            <StatusPill label="OBSERVED" tone="emerald" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {attackPressure?.totals.total_events ?? 0}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {attackPressure ? `${attackPressure.totals.block_rate_percent}% blocked (${timeRange})` : timeRange}
            </span>
          </div>
        </div>
      </div>

      {/* Workbench Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 p-2 font-mono text-xs">
        {(
          [
            ['probes', `1. Probe Matrix (${probeMatrix.length})`],
            ['guardrails', `2. Guardrail Testing (${guardrailGaps.length})`],
            ['paths', `3. Attack Path Analysis (${shadowleak?.vectors.length ?? 0})`],
            ['hardening', '4. Hardening Comparator'],
            ['telemetry', `5. Observed Telemetry (${attackPressure?.totals.total_events ?? 0})`],
          ] as const
        ).map(([tabKey, label]) => (
          <button
            key={tabKey}
            type="button"
            onClick={() => setActiveTab(tabKey)}
            className={`rounded-lg border px-3 py-1.5 transition ${
              activeTab === tabKey
                ? 'border-[#22E4FF]/70 bg-[#111A36] text-[#22E4FF] shadow-[0_0_12px_rgba(34,228,255,0.16)]'
                : 'border-transparent text-[#AAB6D6] hover:border-[#1E2B52] hover:text-[#EAF0FF]'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: Adversarial Probe Matrix & Execution */}
      {activeTab === 'probes' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-5 space-y-3">
            <CyberPanel
              title="Adversarial Probe Matrix"
              subtitle="Deterministic structural probes organized by adversarial attack vector"
              badge="COMPUTED MATRIX"
              accent="blue"
            >
              <div className="space-y-3">
                <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                  {(
                    [
                      ['ALL', 'All Categories'],
                      ['prompt_injection', 'Prompt Injection'],
                      ['tool_hijack', 'Tool Hijack'],
                      ['shadow_exfil', 'Shadow Exfil'],
                      ['memory_poisoning', 'Memory Poisoning'],
                    ] as const
                  ).map(([catKey, catLabel]) => (
                    <button
                      key={catKey}
                      type="button"
                      onClick={() => setCategoryFilter(catKey)}
                      className={`rounded border px-2 py-1 transition ${
                        categoryFilter === catKey
                          ? 'border-[#22E4FF] bg-[#22E4FF]/15 text-[#22E4FF]'
                          : 'border-[#1E2B52] bg-[#060B18] text-[#AAB6D6]'
                      }`}
                    >
                      {catLabel}
                    </button>
                  ))}
                </div>

                {isLoadingWorkspace && probeMatrix.length === 0 ? (
                  <div className="space-y-2">
                    {[0, 1, 2, 3].map((i) => (
                      <div key={i} className="h-20 animate-pulse rounded bg-[#111A36]/60" />
                    ))}
                  </div>
                ) : filteredProbes.length === 0 ? (
                  <div className="rounded border border-dashed border-[#1E2B52] p-6 text-center font-mono text-xs text-[#AAB6D6]">
                    No structural probes match the active category filter.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {filteredProbes.map((probe) => {
                      const active = selectedProbe?.id === probe.id
                      return (
                        <button
                          key={probe.id}
                          type="button"
                          onClick={() => setSelectedProbeId(probe.id)}
                          className={`w-full rounded-lg border p-3 text-left transition ${
                            active
                              ? 'border-[#22E4FF]/75 bg-[#111A36] shadow-[0_0_14px_rgba(34,228,255,0.18)]'
                              : 'border-[#1E2B52] bg-[#060B18] hover:border-[#2F6BFF]/70'
                          }`}
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-[10px] text-[#22E4FF]">
                              {probe.code} · {probe.category.toUpperCase()}
                            </span>
                            <StatusPill
                              label={probe.structuralSeverity}
                              severity={probe.structuralSeverity}
                            />
                          </div>
                          <div className="mt-1 font-display text-xs font-semibold text-[#EAF0FF]">
                            {probe.title}
                          </div>
                          <div className="mt-1 flex items-center justify-between font-mono text-[10px] text-[#AAB6D6]">
                            <span>{probe.structuralFindingsCount} findings</span>
                            <span>{probe.targetNodeIds.length} target node(s)</span>
                          </div>
                        </button>
                      )
                    })}
                  </div>
                )}
              </div>
            </CyberPanel>
          </div>

          <div className="xl:col-span-7 space-y-4">
            <CyberPanel
              title={selectedProbe ? `${selectedProbe.code} · ${selectedProbe.title}` : 'Probe Details'}
              subtitle="Execute structural ShadowLeak scan (COMPUTED) or counterfactual stress (SIMULATED)"
              badge={selectedProbe ? selectedProbe.structuralSeverity : 'SELECT'}
              accent="violet"
            >
              {!selectedProbe ? (
                <div className="p-6 text-center font-mono text-xs text-[#AAB6D6]">
                  Select a probe from the matrix to inspect structural evidence.
                </div>
              ) : (
                <div className="space-y-3 text-xs">
                  <p className="text-[12px] leading-relaxed text-[#EAF0FF]/90">
                    {selectedProbe.summary}
                  </p>

                  {/* Target Nodes */}
                  <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1.5">
                    <div className="font-mono text-[10px] text-[#AAB6D6] uppercase">
                      Target Scope Components ({selectedProbe.targetNodeIds.length})
                    </div>
                    {selectedProbe.targetNodeIds.length === 0 ? (
                      <div className="font-mono text-[10px] text-[#34D399]">
                        No vulnerable targets flagged in this category.
                      </div>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {selectedProbe.targetNodeIds.map((nid) => {
                          const nodeObj = architecture?.nodes.find((n) => n.id === nid)
                          return (
                            <button
                              key={nid}
                              type="button"
                              onClick={() => navigate(`/topology?node=${encodeURIComponent(nid)}`)}
                              className="inline-flex items-center gap-1 rounded border border-[#22E4FF]/45 bg-[#22E4FF]/10 px-2 py-0.5 font-mono text-[10px] text-[#22E4FF] hover:bg-[#22E4FF]/20"
                            >
                              {nodeObj?.name ?? nid}
                              <ExternalLink className="h-2.5 w-2.5" />
                            </button>
                          )
                        })}
                      </div>
                    )}
                  </div>

                  {/* Execution Actions */}
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={!canWriteWorkspace || isScanningShadowLeak}
                      title={
                        !canWriteWorkspace
                          ? 'Read-only VIEWER role cannot execute backend scans'
                          : undefined
                      }
                      onClick={() => {
                        void handleRunStructuralProbe(selectedProbe)
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-2 font-display text-[11px] font-semibold text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {isScanningShadowLeak ? (
                        <Sparkles className="h-3.5 w-3.5 animate-spin" />
                      ) : !canWriteWorkspace ? (
                        <Lock className="h-3.5 w-3.5" />
                      ) : (
                        <Play className="h-3.5 w-3.5" />
                      )}
                      Run Structural Scan (COMPUTED)
                    </button>

                    <button
                      type="button"
                      disabled={!canSimulate || isRunningWhatIf || !selectedProbe.mappedScenarioId}
                      title={
                        isDemo
                          ? 'Run stateless WhatIf preview stress test (non-persisting)'
                          : !canWriteWorkspace
                            ? 'Read-only VIEWER role cannot execute counterfactual stress tests'
                            : undefined
                      }
                      onClick={() => {
                        void handleRunSimulatedStress(selectedProbe)
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[#8B5CF6]/65 bg-[#8B5CF6]/20 px-3 py-2 font-display text-[11px] font-semibold text-[#DDD6FE] uppercase transition hover:bg-[#8B5CF6]/30 disabled:cursor-not-allowed disabled:opacity-45"
                    >
                      {isRunningWhatIf ? (
                        <Sparkles className="h-3.5 w-3.5 animate-spin" />
                      ) : !canSimulate ? (
                        <Lock className="h-3.5 w-3.5" />
                      ) : (
                        <FlaskConical className="h-3.5 w-3.5" />
                      )}
                      {isDemo
                        ? 'Preview Counterfactual Stress (SIMULATED)'
                        : 'Run Counterfactual Stress (SIMULATED)'}
                    </button>

                    {activeSimulation && canSimulate && (
                      <button
                        type="button"
                        disabled={isRunningWhatIf}
                        onClick={() => {
                          void onClearSimulation()
                        }}
                        className="inline-flex items-center gap-1 rounded-lg border border-[#1E2B52] bg-[#0A1022] px-2.5 py-2 font-mono text-[10px] text-[#AAB6D6] hover:border-[#22E4FF] hover:text-[#22E4FF]"
                      >
                        <RotateCcw className="h-3 w-3" />
                        Clear Simulated State
                      </button>
                    )}
                  </div>

                  {/* Evidence, Paths, Recommendations & Limitations */}
                  <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-1.5">
                      <div className="font-mono text-[10px] text-[#22E4FF] uppercase">
                        Structural Evidence (COMPUTED)
                      </div>
                      <ul className="list-disc space-y-1 pl-4 font-mono text-[10px] text-[#AAB6D6]">
                        {selectedProbe.evidenceSummary.map((item, idx) => (
                          <li key={idx}>{item}</li>
                        ))}
                      </ul>
                      {selectedProbe.affectedPaths.length > 0 && (
                        <div className="border-t border-[#1E2B52]/70 pt-2">
                          <div className="font-mono text-[10px] text-[#F0ABFC] uppercase">
                            Affected Paths
                          </div>
                          <ul className="mt-1 space-y-1 font-mono text-[10px] text-[#EAF0FF]/90">
                            {selectedProbe.affectedPaths.map((p, idx) => (
                              <li key={idx}>• {p}</li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>

                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-2">
                      <div>
                        <div className="font-mono text-[10px] text-[#34D399] uppercase">
                          Grounded Recommendations
                        </div>
                        <ul className="mt-1 list-disc space-y-1 pl-4 font-mono text-[10px] text-[#A7F3D0]">
                          {selectedProbe.recommendations.map((rec, idx) => (
                            <li key={idx}>{rec}</li>
                          ))}
                        </ul>
                      </div>
                      <div className="border-t border-[#1E2B52]/70 pt-2">
                        <div className="font-mono text-[10px] text-[#FBBF24] uppercase">
                          Engine Scope & Limitations
                        </div>
                        <p className="mt-1 font-mono text-[10px] text-[#AAB6D6]">
                          {selectedProbe.limitations}
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </CyberPanel>

            {/* Probe Session Log */}
            <CyberPanel
              title="Probe Execution History"
              subtitle="Client-session record of structural scans (COMPUTED) and counterfactual stress runs (SIMULATED)"
              badge={`${workspaceProbeRuns.length} RUNS`}
              accent="cyan"
            >
              {workspaceProbeRuns.length === 0 ? (
                <div className="rounded border border-dashed border-[#1E2B52] p-4 font-mono text-xs text-[#AAB6D6]">
                  No probes executed in this browser session yet. Run a structural scan or counterfactual stress test above.
                </div>
              ) : (
                <div className="space-y-2 max-h-56 overflow-y-auto pr-1">
                  {workspaceProbeRuns.map((run) => (
                    <div
                      key={run.runId}
                      className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-2.5 font-mono text-[10px]"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-semibold text-[#EAF0FF]">
                          {run.probeCode} · {run.probeTitle}
                        </span>
                        <div className="flex items-center gap-2">
                          <StatusPill
                            label={run.mode}
                            tone={run.mode === 'SIMULATED' ? 'violet' : 'cyan'}
                          />
                          <span className="text-[#AAB6D6]">{run.executedAt}</span>
                        </div>
                      </div>
                      <div className="mt-1 text-[#22E4FF]">{run.summary}</div>
                      <div className="mt-0.5 text-[#AAB6D6]">{run.detail}</div>
                    </div>
                  ))}
                </div>
              )}
            </CyberPanel>
          </div>
        </div>
      )}

      {/* TAB 2: Guardrail Testing */}
      {activeTab === 'guardrails' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
            {defenseLayers.map((layer) => (
              <div
                key={layer.id}
                className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 p-3.5 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[10px] text-[#22E4FF]">{layer.code}</span>
                  <StatusPill
                    label={layer.status}
                    tone={
                      layer.status === 'STRESSED'
                        ? 'critical'
                        : layer.status === 'HARDENED'
                          ? 'cyan'
                          : 'blue'
                    }
                  />
                </div>
                <div className="flex items-baseline justify-between">
                  <span className="font-display text-sm font-bold text-[#EAF0FF]">
                    {layer.name}
                  </span>
                  <span className="font-display text-lg font-bold text-[#EAF0FF]">
                    {layer.effectiveness}%
                  </span>
                </div>
                <p className="font-mono text-[10px] text-[#AAB6D6]">{layer.policy_note}</p>
                <div className="flex items-center justify-between border-t border-[#1E2B52]/60 pt-2 font-mono text-[10px] text-[#AAB6D6]">
                  <span>{layer.blocked_count} blocked</span>
                  <span>{layer.evaluated_components.length} scoped nodes</span>
                </div>
              </div>
            ))}
          </div>

          <CyberPanel
            title="Component Guardrail Gap Auditor"
            subtitle="Inspects declared permissions, sandboxing metadata, storage isolation, egress DLP & trust boundaries"
            badge={`${filteredGaps.length} GAPS · COMPUTED`}
            accent="critical"
            headerAction={
              <button
                type="button"
                onClick={() => navigate('/risk-intelligence')}
                className="inline-flex items-center gap-1 rounded border border-[#22E4FF]/50 bg-[#22E4FF]/10 px-2.5 py-1 font-mono text-[10px] text-[#22E4FF] hover:bg-[#22E4FF]/20"
              >
                Edit Layer Policies
                <ExternalLink className="h-3 w-3" />
              </button>
            }
          >
            <div className="space-y-3">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
                  <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#AAB6D6]/70" />
                  <input
                    id="adv-guardrail-search"
                    type="text"
                    value={guardrailSearch}
                    onChange={(e) => setGuardrailSearch(e.target.value)}
                    placeholder="Filter guardrail gaps by component, domain, control..."
                    aria-label="Filter guardrail gaps"
                    className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] py-1.5 pr-3 pl-8 font-mono text-xs text-[#EAF0FF] placeholder:text-[#AAB6D6]/50 focus:border-[#22E4FF] focus:outline-none"
                  />
                </div>

                <select
                  aria-label="Filter guardrail gaps by severity"
                  value={guardrailSeverity}
                  onChange={(e) => setGuardrailSeverity(e.target.value as ApiSeverity | 'ALL')}
                  className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF]"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="HIGH">HIGH</option>
                  <option value="MEDIUM">MEDIUM</option>
                </select>
              </div>

              {filteredGaps.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-6 text-center font-mono text-xs text-[#34D399]">
                  {guardrailGaps.length === 0
                    ? 'Zero guardrail token gaps detected in active workspace declarations.'
                    : 'No guardrail gaps match your current filter.'}
                </div>
              ) : (
                <div className="space-y-2">
                  {filteredGaps.map((gap) => (
                    <div
                      key={gap.gapId}
                      className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 text-xs space-y-1.5"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusPill label={gap.severity} severity={gap.severity} />
                          <span className="font-mono text-[10px] text-[#22E4FF]">
                            {gap.domain}
                          </span>
                          <button
                            type="button"
                            onClick={() =>
                              navigate(`/topology?node=${encodeURIComponent(gap.componentId)}`)
                            }
                            className="inline-flex items-center gap-1 font-display font-semibold text-[#EAF0FF] hover:text-[#22E4FF]"
                          >
                            {gap.componentName}
                            <ExternalLink className="h-3 w-3" />
                          </button>
                        </div>
                        <span className="font-mono text-[10px] text-[#AAB6D6]">
                          Affects {gap.affectedPathCount} sensitive path(s)
                        </span>
                      </div>
                      <p className="font-mono text-[11px] text-[#AAB6D6]">{gap.evidence}</p>
                      <div className="flex flex-wrap items-center gap-2 font-mono text-[10px]">
                        <span className="text-[#FF8FA3]">
                          Missing: {gap.missingControls.join(', ')}
                        </span>
                        <span className="text-[#34D399]">
                          · Fix: {gap.recommendation}
                        </span>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          </CyberPanel>
        </div>
      )}

      {/* TAB 3: Attack Path Analysis */}
      {activeTab === 'paths' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-7">
            <CyberPanel
              title="Hypothetical Exfiltration & Sensitive Attack Paths"
              subtitle="Graph-computed exposure chains & ShadowLeak read-then-exfiltrate bridges (NOT observed attacks)"
              badge={`${shadowleak?.vectors.length ?? 0} VECTORS · COMPUTED`}
              accent="violet"
              headerAction={
                <button
                  type="button"
                  onClick={() => navigate('/shadowleak')}
                  className="inline-flex items-center gap-1 rounded border border-[#8B5CF6]/55 bg-[#8B5CF6]/15 px-2.5 py-1 font-mono text-[10px] text-[#DDD6FE] hover:bg-[#8B5CF6]/25"
                >
                  Open ShadowLeak View
                  <ExternalLink className="h-3 w-3" />
                </button>
              }
            >
              <div className="space-y-3">
                {(shadowleak?.vectors ?? []).length === 0 ? (
                  <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-6 text-center font-mono text-xs text-[#AAB6D6]">
                    No ShadowLeak attack paths currently flagged for this workspace.
                  </div>
                ) : (
                  (shadowleak?.vectors ?? []).map((vec) => (
                    <div
                      key={vec.id}
                      className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <StatusPill
                            label={`${vec.status} (${vec.leak_risk_percent}%)`}
                            tone={vec.status === 'FLAGGED' ? 'critical' : vec.status === 'GUARDED' ? 'violet' : 'emerald'}
                          />
                          <span className="font-mono text-[10px] text-[#22E4FF] uppercase">
                            {vec.bridge_type ?? 'directed_flow'} · {vec.highest_classification}
                          </span>
                        </div>
                        {vec.reaches_external && (
                          <StatusPill label="EXTERNAL EGRESS" tone="critical" />
                        )}
                      </div>

                      <div className="font-display text-sm font-semibold text-[#EAF0FF]">
                        {vec.channel}
                      </div>

                      <div className="flex flex-wrap items-center gap-1 font-mono text-[10px]">
                        {vec.path.map((stepId, idx) => (
                          <span key={`${stepId}-${idx}`} className="inline-flex items-center gap-1">
                            {idx > 0 && <ArrowRight className="h-3 w-3 text-[#C026D3]" />}
                            <button
                              type="button"
                              onClick={() => navigate(`/topology?node=${encodeURIComponent(stepId)}`)}
                              className="rounded border border-[#1E2B52] bg-[#0A1022] px-1.5 py-0.5 text-[#22E4FF] hover:border-[#22E4FF]"
                            >
                              {stepId}
                            </button>
                          </span>
                        ))}
                      </div>

                      {vec.unprotected_hops && vec.unprotected_hops.length > 0 && (
                        <div className="font-mono text-[10px] text-[#FFB3C0]">
                          Unprotected hops: {vec.unprotected_hops.join(' · ')}
                        </div>
                      )}
                      {vec.explanation && (
                        <div className="rounded border border-[#1E2B52]/70 bg-[#0A1022] p-2 font-mono text-[10px] text-[#AAB6D6]">
                          <strong className="text-[#F0ABFC]">
                            Evidence {vec.explanation.evidence_strength.toFixed(2)} ({vec.explanation.evidence_strength_label}):
                          </strong>{' '}
                          {vec.explanation.evidence_note}
                        </div>
                      )}
                    </div>
                  ))
                )}
              </div>
            </CyberPanel>
          </div>

          <div className="xl:col-span-5">
            <CyberPanel
              title="Observed Incidents vs Hypothetical Paths"
              subtitle="Strictly separates actual OBSERVED telemetry events from hypothetical structural paths"
              badge={`${observedTelemetryIncidents.length} OBSERVED`}
              accent="cyan"
            >
              <div className="space-y-3 text-xs">
                <div className="rounded-lg border border-[#10B981]/40 bg-[#081F1A]/75 p-3 font-mono text-[11px] text-[#A7F3D0]">
                  Structural attack paths on the left represent theoretical topology capacity (<strong className="text-[#22E4FF]">COMPUTED</strong>). Only telemetry-derived incidents below indicate actual observed attack traffic (<strong className="text-[#34D399]">OBSERVED</strong>).
                </div>

                {observedTelemetryIncidents.length === 0 ? (
                  <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-5 text-center font-mono text-xs text-[#AAB6D6]">
                    Zero unblocked OBSERVED telemetry incidents recorded in this workspace. All ShadowLeak/SPOF entries remain preventive structural findings.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {observedTelemetryIncidents.map((inc) => (
                      <div
                        key={inc.id}
                        className="rounded-lg border border-[#FF4D6A]/45 bg-[#1B0D1D] p-2.5 font-mono text-[10px]"
                      >
                        <div className="flex items-center justify-between">
                          <StatusPill label="OBSERVED" tone="emerald" />
                          <span className="text-[#FFB3C0]">{inc.status}</span>
                        </div>
                        <div className="mt-1 font-semibold text-[#EAF0FF]">{inc.title}</div>
                        <div className="mt-0.5 text-[#AAB6D6]">
                          Component: {inc.affected_component} · Vector: {inc.vector}
                        </div>
                      </div>
                    ))}
                  </div>
                )}

                {effectiveAnalysis && effectiveAnalysis.sensitive_data_flow_paths.length > 0 && (
                  <div className="border-t border-[#1E2B52] pt-3 space-y-2">
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-[#22E4FF] uppercase">
                      <GitBranch className="h-3.5 w-3.5" />
                      NetworkX Sensitive Flow Chains ({effectiveAnalysis.sensitive_data_flow_paths.length})
                    </div>
                    <div className="max-h-52 space-y-1.5 overflow-y-auto pr-1">
                      {effectiveAnalysis.sensitive_data_flow_paths.slice(0, 6).map((flow, idx) => (
                        <div
                          key={idx}
                          className="rounded border border-[#1E2B52] bg-[#060B18] px-2.5 py-1.5 font-mono text-[10px] text-[#AAB6D6]"
                        >
                          <span className="text-[#F0ABFC] uppercase">
                            [{flow.highest_classification}]
                          </span>{' '}
                          {flow.path_names.join(' → ')}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            </CyberPanel>
          </div>
        </div>
      )}

      {/* TAB 4: Isolated Scratch Hardening Comparator */}
      {activeTab === 'hardening' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-5">
            <CyberPanel
              title="Scratch Hardening Controls"
              subtitle="Stateless sandbox via POST /architectures/validate & /analyze (never mutates workspace)"
              badge="ISOLATED SANDBOX"
              accent="violet"
            >
              <div className="space-y-3 text-xs">
                <div className="rounded-lg border border-[#8B5CF6]/45 bg-[#120A20] p-3 font-mono text-[11px] text-[#DDD6FE]">
                  Applies selected guardrails to an ephemeral clone of{' '}
                  <strong>{architecture?.name ?? workspaceId}</strong>. The live workspace database
                  and active posture remain completely untouched.
                </div>

                <div className="space-y-2 font-mono text-xs">
                  {(
                    [
                      [
                        'enforceEgressDlp',
                        'Enforce Egress DLP & Allowlists on external tools',
                      ],
                      [
                        'sandboxAgents',
                        'Isolate Agents in Sandbox & Enforce Schema Verification',
                      ],
                      [
                        'isolateStores',
                        'Tokenize & Encrypt Memory / Vector / DB Stores',
                      ],
                      [
                        'declareBoundaryCrossings',
                        'Explicitly Declare Cross-Trust Boundary Edges',
                      ],
                    ] as const
                  ).map(([key, label]) => (
                    <label
                      key={key}
                      className="flex cursor-pointer items-center gap-2.5 rounded-lg border border-[#1E2B52] bg-[#060B18] px-3 py-2 text-[#EAF0FF] hover:border-[#22E4FF]/60"
                    >
                      <input
                        type="checkbox"
                        checked={hardeningOptions[key]}
                        onChange={(e) =>
                          setHardeningOptions((prev) => ({
                            ...prev,
                            [key]: e.target.checked,
                          }))
                        }
                        className="accent-[#22E4FF]"
                      />
                      <span className="text-[11px]">{label}</span>
                    </label>
                  ))}
                </div>

                <div className="space-y-1">
                  <label
                    htmlFor="adv-scratch-sever-node"
                    className="block font-mono text-[10px] text-[#AAB6D6] uppercase"
                  >
                    Optional: Sever Component Edges in Scratch Copy
                  </label>
                  <select
                    id="adv-scratch-sever-node"
                    value={hardeningOptions.severNodeId ?? ''}
                    onChange={(e) =>
                      setHardeningOptions((prev) => ({
                        ...prev,
                        severNodeId: e.target.value || null,
                      }))
                    }
                    className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-2 font-mono text-xs text-[#EAF0FF]"
                  >
                    <option value="">Keep all topology edges connected</option>
                    {(architecture?.nodes ?? []).map((node) => (
                      <option key={node.id} value={node.id}>
                        Sever edges touching: {node.name} ({node.type})
                      </option>
                    ))}
                  </select>
                </div>

                {scratchError && (
                  <div
                    role="alert"
                    className="rounded-lg border border-[#FF4D6A]/55 bg-[#FF4D6A]/10 p-2.5 font-mono text-[11px] text-[#FFB3C0]"
                  >
                    {scratchError}
                  </div>
                )}

                <button
                  type="button"
                  disabled={!architecture || !effectiveAnalysis || isComparingScratch}
                  onClick={() => {
                    void handleRunScratchHardening()
                  }}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#22E4FF]/65 bg-[#22E4FF]/15 px-3 py-2 font-display text-[11px] font-semibold tracking-[0.06em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:opacity-50"
                >
                  {isComparingScratch ? (
                    <Sparkles className="h-3.5 w-3.5 animate-spin" />
                  ) : (
                    <Wrench className="h-3.5 w-3.5" />
                  )}
                  {isComparingScratch
                    ? 'Validating & Analyzing Scratch Copy...'
                    : 'Validate & Compare Hardened Scratch Topology'}
                </button>
              </div>
            </CyberPanel>
          </div>

          <div className="xl:col-span-7">
            <CyberPanel
              title="Baseline vs Hardened Structural Comparison"
              subtitle="Deterministic NetworkX structural metrics & guardrail gap reduction (COMPUTED)"
              badge={activeScratch ? 'COMPARISON READY' : 'NOT RUN'}
              accent="cyan"
            >
              {!activeScratch ? (
                <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-8 text-center font-mono text-xs text-[#AAB6D6]">
                  Configure scratch hardening presets on the left and click Validate & Compare Hardened Scratch Topology to measure impact safely without modifying workspace state.
                </div>
              ) : (
                <div className="space-y-4 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#10B981]/45 bg-[#081F1A]/80 px-3 py-2 font-mono text-[11px] text-[#A7F3D0]">
                    <span className="flex items-center gap-1.5">
                      <CheckCircle2 className="h-4 w-4 text-[#10B981]" />
                      {activeScratch.validation.message} ({activeScratch.validation.node_count} nodes,{' '}
                      {activeScratch.validation.edge_count} edges)
                    </span>
                    <button
                      type="button"
                      onClick={() => setShowScratchJson((prev) => !prev)}
                      className="rounded border border-[#10B981]/50 px-2 py-0.5 text-[10px] hover:bg-[#10B981]/20"
                    >
                      {showScratchJson ? 'Hide Hardened JSON' : 'Inspect Hardened JSON'}
                    </button>
                  </div>

                  <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 font-mono text-[11px]">
                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">MAX BLAST RADIUS</div>
                      <div className="mt-1 flex items-center gap-2 text-sm font-bold text-[#EAF0FF]">
                        <span>{activeScratch.comparison.baselineMaxBlast}</span>
                        <ArrowRight className="h-3.5 w-3.5 text-[#22E4FF]" />
                        <span className="text-[#34D399]">
                          {activeScratch.comparison.hardenedMaxBlast}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-[#AAB6D6]">
                        Δ {activeScratch.comparison.maxBlastDelta >= 0 ? '+' : ''}
                        {activeScratch.comparison.maxBlastDelta}
                      </div>
                    </div>

                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">MEAN ARCH BLAST</div>
                      <div className="mt-1 flex items-center gap-2 text-sm font-bold text-[#EAF0FF]">
                        <span>{activeScratch.comparison.baselineMeanBlast}</span>
                        <ArrowRight className="h-3.5 w-3.5 text-[#22E4FF]" />
                        <span className="text-[#34D399]">
                          {activeScratch.comparison.hardenedMeanBlast}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-[#AAB6D6]">
                        Δ {activeScratch.comparison.meanBlastDelta >= 0 ? '+' : ''}
                        {activeScratch.comparison.meanBlastDelta}
                      </div>
                    </div>

                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">GUARDRAIL GAPS</div>
                      <div className="mt-1 flex items-center gap-2 text-sm font-bold text-[#EAF0FF]">
                        <span>{activeScratch.comparison.baselineGapCount}</span>
                        <ArrowRight className="h-3.5 w-3.5 text-[#22E4FF]" />
                        <span className="text-[#34D399]">
                          {activeScratch.comparison.hardenedGapCount}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[10px] text-[#34D399]">
                        {activeScratch.comparison.gapsResolvedCount} resolved
                      </div>
                    </div>

                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">CRITICAL COMPONENTS</div>
                      <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                        {activeScratch.comparison.baselineCriticalCount} →{' '}
                        {activeScratch.comparison.hardenedCriticalCount}
                      </div>
                    </div>

                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">UNDECLARED CROSSINGS</div>
                      <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                        {activeScratch.comparison.undeclaredCrossingBaseline} →{' '}
                        <span className="text-[#34D399]">
                          {activeScratch.comparison.undeclaredCrossingHardened}
                        </span>
                      </div>
                    </div>

                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                      <div className="text-[10px] text-[#AAB6D6]">EXTERNAL SENSITIVE PATHS</div>
                      <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                        {activeScratch.comparison.baselineSensitiveExternalPaths} →{' '}
                        {activeScratch.comparison.hardenedSensitiveExternalPaths}
                      </div>
                    </div>
                  </div>

                  {showScratchJson && (
                    <pre className="max-h-64 overflow-auto rounded-lg border border-[#1E2B52] bg-[#040814] p-3 font-mono text-[10px] text-[#AAB6D6]">
                      {JSON.stringify(activeScratch.hardenedSchema, null, 2)}
                    </pre>
                  )}
                </div>
              )}
            </CyberPanel>
          </div>
        </div>
      )}

      {/* TAB 5: Observed Telemetry */}
      {activeTab === 'telemetry' && (
        <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
          <div className="xl:col-span-5">
            <CyberPanel
              title="Record Observed Telemetry Event"
              subtitle="Explicit operator ingestion endpoint (POST /telemetry/events · OBSERVED provenance only)"
              badge="OBSERVED ONLY"
              accent="cyan"
            >
              <div className="space-y-3 text-xs">
                <div className="rounded-lg border border-[#10B981]/45 bg-[#081F1A]/80 p-3 font-mono text-[10px] text-[#A7F3D0]">
                  <div className="flex items-center gap-1.5 font-semibold uppercase">
                    <Shield className="h-3.5 w-3.5 text-[#10B981]" />
                    Strict Provenance Isolation
                  </div>
                  <p className="mt-1 text-[#A7F3D0]/85">
                    Submit events here only when an actual runtime probe or defense observation occurred. Unblocked telemetry updates Attack Pressure and creates an OBSERVED security incident.
                  </p>
                </div>

                <div className="space-y-2.5 font-mono text-xs">
                  <label className="block space-y-1">
                    <span className="text-[10px] text-[#AAB6D6] uppercase">Attack Category</span>
                    <select
                      aria-label="Observed telemetry category"
                      value={telemetryCategory}
                      onChange={(e) =>
                        setTelemetryCategory(e.target.value as ApiTelemetryCategory)
                      }
                      className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-2 text-[#EAF0FF]"
                    >
                      <option value="prompt_injection">prompt_injection</option>
                      <option value="tool_hijack">tool_hijack</option>
                      <option value="shadow_exfil">shadow_exfil</option>
                      <option value="memory_poisoning">memory_poisoning</option>
                    </select>
                  </label>

                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span className="text-[10px] text-[#AAB6D6] uppercase">Outcome</span>
                      <select
                        aria-label="Observed telemetry outcome"
                        value={telemetryBlocked ? 'blocked' : 'unblocked'}
                        onChange={(e) => setTelemetryBlocked(e.target.value === 'blocked')}
                        className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-2 text-[#EAF0FF]"
                      >
                        <option value="blocked">BLOCKED by Guardrail</option>
                        <option value="unblocked">UNBLOCKED (Incident)</option>
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[10px] text-[#AAB6D6] uppercase">
                        Containment (ms)
                      </span>
                      <input
                        type="number"
                        min={0}
                        max={300000}
                        disabled={!telemetryBlocked}
                        value={telemetryContainmentMs}
                        onChange={(e) => setTelemetryContainmentMs(e.target.value)}
                        aria-label="Containment milliseconds"
                        className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-2 text-[#EAF0FF] disabled:opacity-45"
                      />
                    </label>
                  </div>

                  <div className="grid grid-cols-2 gap-2">
                    <label className="block space-y-1">
                      <span className="text-[10px] text-[#AAB6D6] uppercase">
                        Source Component (opt)
                      </span>
                      <select
                        aria-label="Source component"
                        value={telemetrySourceNode}
                        onChange={(e) => setTelemetrySourceNode(e.target.value)}
                        className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-2 py-2 text-[11px] text-[#EAF0FF]"
                      >
                        <option value="">Unspecified</option>
                        {(architecture?.nodes ?? []).map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.name}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block space-y-1">
                      <span className="text-[10px] text-[#AAB6D6] uppercase">
                        Target Component (opt)
                      </span>
                      <select
                        aria-label="Target component"
                        value={telemetryTargetNode}
                        onChange={(e) => setTelemetryTargetNode(e.target.value)}
                        className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-2 py-2 text-[11px] text-[#EAF0FF]"
                      >
                        <option value="">Unspecified</option>
                        {(architecture?.nodes ?? []).map((n) => (
                          <option key={n.id} value={n.id}>
                            {n.name}
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                </div>

                <button
                  type="button"
                  disabled={!canWriteWorkspace || isRecordingTelemetry}
                  title={
                    !canWriteWorkspace
                      ? 'Read-only VIEWER role cannot ingest telemetry events'
                      : undefined
                  }
                  onClick={() => {
                    void handleSubmitObservedTelemetry()
                  }}
                  className="inline-flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#10B981]/60 bg-[#10B981]/15 px-3 py-2 font-display text-[11px] font-semibold tracking-[0.06em] text-[#34D399] uppercase transition hover:bg-[#10B981]/25 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  {!canWriteWorkspace ? (
                    <Lock className="h-3.5 w-3.5" />
                  ) : telemetryBlocked ? (
                    <ShieldCheck className="h-3.5 w-3.5" />
                  ) : (
                    <ShieldAlert className="h-3.5 w-3.5" />
                  )}
                  {isRecordingTelemetry
                    ? 'Recording Telemetry...'
                    : !canWriteWorkspace
                      ? 'Read-Only (VIEWER)'
                      : 'Submit Observed Telemetry Event'}
                </button>
              </div>
            </CyberPanel>
          </div>

          <div className="xl:col-span-7">
            <AttackPressureChart
              attackPressure={attackPressure}
              timeRange={timeRange}
              isLoading={isLoadingWorkspace}
              isRecording={isRecordingTelemetry}
              canWriteWorkspace={canWriteWorkspace}
              onRecordTelemetry={async (payload) => {
                await onRecordTelemetry(payload)
              }}
            />
          </div>
        </div>
      )}
    </div>
  )
}
