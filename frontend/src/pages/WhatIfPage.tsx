import {
  Activity,
  AlertTriangle,
  ArrowRight,
  GitBranch,
  History,
  Layers,
  Lock,
  Play,
  RotateCcw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import { WhatIfBlastGraph } from '../components/whatif/WhatIfBlastGraph'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiSimulationScenarioSpec,
  ApiWhatIfSimulationResponse,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'
import {
  compareWhatIfRuns,
  describeScenarioMechanics,
  resolveSimulationTargetLabel,
  type WhatIfHistoryEntry,
} from '../utils/whatIfSimulation'

interface WhatIfPageProps {
  workspaceId: string
  workspaces: ApiWorkspaceSummaryItem[]
  canWriteWorkspace: boolean
  isDemo?: boolean
  connectionStatus: BackendConnectionStatus
  architecture: ApiArchitectureSchema | null
  overview: ApiWorkspaceOverviewResponse | null
  savedAnalysis: ApiArchitectureAnalysisResponse | null
  scenarios: ApiSimulationScenarioSpec[]
  selectedScenarioId: string | null
  isLoadingWorkspace: boolean
  isRunningWhatIf: boolean
  mutatingNodeId: string | null
  errorMessage: string | null
  onSelectScenario: (scenarioId: string) => void
  onRunSimulation: (
    scenarioId?: string,
    targetNodeId?: string,
  ) => Promise<ApiWhatIfSimulationResponse | null>
  onClearSimulation: () => Promise<void>
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => Promise<boolean>
}

export function WhatIfPage({
  workspaceId,
  workspaces,
  canWriteWorkspace,
  isDemo = false,
  connectionStatus,
  architecture,
  overview,
  savedAnalysis,
  scenarios,
  selectedScenarioId,
  isLoadingWorkspace,
  isRunningWhatIf,
  mutatingNodeId,
  errorMessage,
  onSelectScenario,
  onRunSimulation,
  onClearSimulation,
  onToggleQuarantine,
}: WhatIfPageProps) {
  const [targetOverrideByWs, setTargetOverrideByWs] = useState<Record<string, string>>({})
  const [selectedGraphNodeId, setSelectedGraphNodeId] = useState<string | null>(null)
  const [historyByWs, setHistoryByWs] = useState<Record<string, WhatIfHistoryEntry[]>>({})
  const [compareSelectionByWs, setCompareSelectionByWs] = useState<
    Record<string, { runAId: string | null; runBId: string | null }>
  >({})
  const [actionError, setActionError] = useState<string | null>(null)
  const [mitigationBusyTarget, setMitigationBusyTarget] = useState<string | null>(null)

  const canSimulate = canWriteWorkspace || isDemo
  const activeSimulation = overview?.active_simulation ?? null
  const effectiveAnalysis = overview?.effective_analysis ?? savedAnalysis
  const quarantinedIds = overview?.quarantined_node_ids ?? []
  const defenseLayers = overview?.defense_layers.layers ?? []
  const workspaceMeta = workspaces.find((ws) => ws.id === workspaceId) ?? null

  const activeScenario = useMemo(
    () =>
      scenarios.find((s) => s.id === selectedScenarioId) ??
      activeSimulation?.scenario ??
      scenarios[0] ??
      null,
    [scenarios, selectedScenarioId, activeSimulation],
  )

  const selectedTargetOverride = targetOverrideByWs[workspaceId] ?? ''
  const validTargetOverride =
    selectedTargetOverride &&
    architecture?.nodes.some((n) => n.id === selectedTargetOverride)
      ? selectedTargetOverride
      : ''
  const effectiveTargetNodeId =
    validTargetOverride || activeScenario?.target_node_id || null

  const resolvedGraphNodeId =
    selectedGraphNodeId &&
    architecture?.nodes.some((n) => n.id === selectedGraphNodeId)
      ? selectedGraphNodeId
      : null

  const history = useMemo<WhatIfHistoryEntry[]>(() => {
    const stored = historyByWs[workspaceId] ?? []
    if (!activeSimulation) return stored
    if (stored.some((item) => item.simulation.simulation_id === activeSimulation.simulation_id)) {
      return stored
    }
    const hydrated: WhatIfHistoryEntry = {
      runNumber: stored.length + 1,
      simulation: activeSimulation,
      resolvedTargetLabel: resolveSimulationTargetLabel(activeSimulation, architecture),
      mitigationContext:
        activeSimulation.quarantined_nodes_applied.length > 0
          ? `Quarantined at execution: ${activeSimulation.quarantined_nodes_applied.join(', ')}`
          : null,
    }
    return [hydrated, ...stored]
  }, [historyByWs, workspaceId, activeSimulation, architecture])

  const recordSimulationToHistory = (
    sim: ApiWhatIfSimulationResponse,
    mitigationContext: string | null,
  ) => {
    setHistoryByWs((prev) => {
      const current = prev[workspaceId] ?? []
      if (current.some((item) => item.simulation.simulation_id === sim.simulation_id)) {
        return prev
      }
      const nextEntry: WhatIfHistoryEntry = {
        runNumber: current.length + 1,
        simulation: sim,
        resolvedTargetLabel: resolveSimulationTargetLabel(sim, architecture),
        mitigationContext,
      }
      return {
        ...prev,
        [workspaceId]: [nextEntry, ...current].slice(0, 12),
      }
    })
  }

  const handleExecuteSimulation = async () => {
    if (!canSimulate || isRunningWhatIf || mitigationBusyTarget || !activeScenario) return
    setActionError(null)
    const sim = await onRunSimulation(
      activeScenario.id,
      validTargetOverride || undefined,
    )
    if (!sim) {
      setActionError(
        'Simulation request failed or was rejected by the backend. Verify backend status and selected parameters.',
      )
      return
    }
    recordSimulationToHistory(
      sim,
      isDemo
        ? 'Stateless Demo Preview (SIMULATED · non-persisting)'
        : sim.quarantined_nodes_applied.length > 0
          ? `Quarantined at execution: ${sim.quarantined_nodes_applied.join(', ')}`
          : 'Unmitigated baseline state (no quarantine applied)',
    )
  }

  const handleDeployQuarantineAndRerun = async (
    nodeId: string,
    currentlyIsolated: boolean,
  ) => {
    if (!canWriteWorkspace || isRunningWhatIf || mitigationBusyTarget || !activeScenario) return
    setActionError(null)
    setMitigationBusyTarget(nodeId)
    try {
      const mutationOk = await onToggleQuarantine(nodeId, currentlyIsolated)
      if (!mutationOk) {
        setActionError(`Quarantine mutation failed for component '${nodeId}'.`)
        return
      }
      const actionVerb = currentlyIsolated ? 'Released quarantine on' : 'Quarantined'
      const sim = await onRunSimulation(
        activeScenario.id,
        validTargetOverride || activeSimulation?.scenario.target_node_id || undefined,
      )
      if (!sim) {
        setActionError(
          `${actionVerb} '${nodeId}', but counterfactual re-simulation failed.`,
        )
        return
      }
      const nextQuarantined = sim.quarantined_nodes_applied
      recordSimulationToHistory(
        sim,
        `${actionVerb} '${nodeId}' via POST /nodes/${nodeId}/quarantine (${nextQuarantined.length} isolated)`,
      )
    } finally {
      setMitigationBusyTarget(null)
    }
  }

  const compareSelection = compareSelectionByWs[workspaceId] ?? {
    runAId: null,
    runBId: null,
  }
  const compareRunB =
    history.find((h) => h.simulation.simulation_id === compareSelection.runBId) ??
    history[0] ??
    null
  const compareRunA =
    history.find((h) => h.simulation.simulation_id === compareSelection.runAId) ??
    history[1] ??
    null
  const runComparison =
    compareRunA && compareRunB
      ? compareWhatIfRuns(compareRunA.simulation, compareRunB.simulation)
      : null

  const d = activeSimulation?.delta ?? null
  const cascadeImpacts = useMemo(
    () => activeSimulation?.cascade_impacts ?? [],
    [activeSimulation?.cascade_impacts],
  )
  const layerStresses = activeSimulation?.defense_layer_stresses ?? []
  const rankedMitigations = activeSimulation?.ranked_mitigations ?? []
  const explanation = activeSimulation?.explanation ?? null
  const activeTargetLabel = activeSimulation
    ? resolveSimulationTargetLabel(activeSimulation, architecture)
    : effectiveTargetNodeId
      ? architecture?.nodes.find((n) => n.id === effectiveTargetNodeId)?.name ??
        effectiveTargetNodeId
      : 'None'

  const affectedComponents = useMemo(() => {
    if (!effectiveAnalysis || !activeSimulation) return []
    const affectedIds = new Set(
      cascadeImpacts
        .filter((c) => c.propagated_impact_score > 0)
        .map((c) => c.node_id),
    )
    return effectiveAnalysis.component_analysis.filter((c) => affectedIds.has(c.id))
  }, [effectiveAnalysis, activeSimulation, cascadeImpacts])

  const consequenceStyle = (type: string) => {
    switch (type) {
      case 'DIRECT_COMPROMISE':
        return 'border-[#FF4D6A]/65 bg-[#FF4D6A]/14 text-[#FFD1D9]'
      case 'SENSITIVE_DATA_EXPOSURE':
        return 'border-[#C026D3]/65 bg-[#C026D3]/14 text-[#F5D0FE]'
      case 'CONTAINED_BY_CONTROL':
        return 'border-[#10B981]/60 bg-[#10B981]/14 text-[#A7F3D0]'
      default:
        return 'border-[#2F6BFF]/60 bg-[#2F6BFF]/14 text-[#BFDBFE]'
    }
  }

  return (
    <div className="space-y-4 pb-6">
      {/* Top Provenance Banner */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#C026D3]/45 bg-[#120A20]/90 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2.5">
          <StatusPill label={activeSimulation ? 'SIMULATED' : 'STANDBY'} tone="violet" />
          <span className="font-mono text-[11px] text-[#EAF0FF]">
            Counterfactual Workspace:{' '}
            <strong>{workspaceMeta?.name ?? workspaceId}</strong>
          </span>
          <span className="font-mono text-[11px] text-[#AAB6D6]">
            {isDemo
              ? '· Demo Mode uses stateless WhatIf Previews (POST /whatif/preview; hypothetical only, nothing persisted to database).'
              : '· All simulation deltas are hypothetical NetworkX graph models (not live attacks).'}
          </span>
        </div>
        <div className="flex items-center gap-2 font-mono text-[10px] text-[#AAB6D6]">
          <StatusPill label={`${architecture?.nodes.length ?? 0} NODES`} tone="cyan" />
          <StatusPill label={`${quarantinedIds.length} QUARANTINED`} tone="emerald" />
        </div>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Target Component
            </span>
            <StatusPill
              label={activeSimulation ? 'SIMULATED' : 'CONFIGURED'}
              tone={activeSimulation ? 'violet' : 'cyan'}
            />
          </div>
          <div className="mt-1.5 truncate font-display text-base font-bold text-[#EAF0FF]">
            {activeTargetLabel}
          </div>
          <div className="mt-0.5 font-mono text-[10px] text-[#AAB6D6]">
            {activeScenario ? `${activeScenario.code} · ${activeScenario.category}` : 'No scenario'}
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Resilience Impact
            </span>
            <StatusPill label={d ? 'SIMULATED' : 'NOT RUN'} tone={d ? 'violet' : 'neutral'} />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {d ? `${d.resilience_delta >= 0 ? '+' : ''}${d.resilience_delta}%` : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {d ? `${d.baseline_resilience_score}% → ${d.counterfactual_resilience_score}%` : 'Run simulation'}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Target Blast Radius
            </span>
            <StatusPill label={d ? 'SIMULATED' : 'NOT RUN'} tone={d ? 'critical' : 'neutral'} />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {d ? `${d.counterfactual_target_blast_radius ?? 0}` : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {d
                ? `base ${d.baseline_target_blast_radius ?? 0} (${(d.target_blast_radius_delta ?? 0) >= 0 ? '+' : ''}${d.target_blast_radius_delta ?? 0})`
                : 'Awaiting run'}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Cascading Impact
            </span>
            <StatusPill label={d ? 'SIMULATED' : 'NOT RUN'} tone={d ? 'violet' : 'neutral'} />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {d ? (d.cascading_affected_count ?? cascadeImpacts.length) : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {d ? `${d.exposed_trust_boundaries_count ?? 0} boundary crossings` : 'Components impacted'}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Privacy Exposure Δ
            </span>
            <StatusPill label={d ? 'SIMULATED' : 'NOT RUN'} tone={d ? 'critical' : 'neutral'} />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {d ? `${d.privacy_exposure_delta >= 0 ? '+' : ''}${d.privacy_exposure_delta}%` : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {d ? `${d.newly_exposed_sensitive_paths.length} new paths` : 'ShadowLeak delta'}
            </span>
          </div>
        </div>
      </div>

      {/* Main Row: Configuration Sidebar + Blast Radius Interactive Graph */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="min-w-0 xl:col-span-4">
          <CyberPanel
            title="Scenario Configuration"
            subtitle="Select scenario template, target component (target_node_id) & execute counterfactual engine"
            badge={activeSimulation ? 'SIMULATED' : 'READY'}
            accent="violet"
          >
            {connectionStatus === 'disconnected' ? (
              <div className="rounded-lg border border-[#FF4D6A]/50 bg-[#FF4D6A]/10 p-4 text-xs text-[#FFB3C0]">
                {errorMessage || 'Backend connection unavailable. Cannot load WhatIf scenarios.'}
              </div>
            ) : isLoadingWorkspace && scenarios.length === 0 ? (
              <div className="space-y-3">
                <div className="h-16 animate-pulse rounded bg-[#111A36]/70" />
                <div className="h-24 animate-pulse rounded bg-[#111A36]/50" />
                <div className="h-12 animate-pulse rounded bg-[#111A36]/40" />
              </div>
            ) : scenarios.length === 0 ? (
              <div className="rounded-lg border border-dashed border-[#1E2B52] p-4 font-mono text-xs text-[#AAB6D6]">
                No WhatIf scenarios returned for workspace {workspaceId}.
              </div>
            ) : (
              <div className="space-y-4 text-xs">
                {/* 1. Scenario Selector */}
                <div className="space-y-1.5">
                  <div className="font-mono text-[10px] tracking-[0.08em] text-[#AAB6D6] uppercase">
                    1. Counterfactual Scenario ({scenarios.length})
                  </div>
                  <div className="space-y-1.5">
                    {scenarios.map((scenario) => {
                      const isSelected = activeScenario?.id === scenario.id
                      return (
                        <button
                          key={scenario.id}
                          type="button"
                          onClick={() => onSelectScenario(scenario.id)}
                          className={`w-full rounded-lg border p-2.5 text-left transition ${
                            isSelected
                              ? 'border-[#22E4FF]/75 bg-[#111A36] shadow-[0_0_12px_rgba(34,228,255,0.18)]'
                              : 'border-[#1E2B52] bg-[#060B18]/90 hover:border-[#2F6BFF]/70'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                            <span className="text-[#22E4FF]">{scenario.code}</span>
                            <span className="text-[#C026D3] uppercase">{scenario.category}</span>
                          </div>
                          <div className="mt-0.5 font-display text-xs font-semibold text-[#EAF0FF]">
                            {scenario.name}
                          </div>
                        </button>
                      )
                    })}
                  </div>
                </div>

                {/* 2. Backend-Supported Parameters (Target Component Override) */}
                <div className="space-y-1.5">
                  <label
                    htmlFor="whatif-target-node-select"
                    className="block font-mono text-[10px] tracking-[0.08em] text-[#AAB6D6] uppercase"
                  >
                    2. Target Component (target_node_id)
                  </label>
                  <select
                    id="whatif-target-node-select"
                    aria-label="Target component for simulation"
                    value={validTargetOverride}
                    onChange={(e) =>
                      setTargetOverrideByWs((prev) => ({
                        ...prev,
                        [workspaceId]: e.target.value,
                      }))
                    }
                    className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] px-3 py-2 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                  >
                    <option value="">
                      Scenario Default ({activeScenario?.target_node_label ?? 'Auto'})
                    </option>
                    {(architecture?.nodes ?? []).map((node) => {
                      const isQuar = quarantinedIds.includes(node.id)
                      return (
                        <option key={node.id} value={node.id}>
                          {node.name} ({node.type} · {node.trust_level})
                          {isQuar ? ' [QUARANTINED]' : ''}
                        </option>
                      )
                    })}
                  </select>
                  <p className="font-mono text-[10px] text-[#AAB6D6]/80">
                    Workspace controls applied at runtime: {quarantinedIds.length} quarantined node(s).
                  </p>
                </div>

                {/* 3. Pre-Execution Explanation */}
                {activeScenario && (
                  <div className="space-y-2 rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                    <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                      <span className="flex items-center gap-1.5 text-[#22E4FF]">
                        <GitBranch className="h-3.5 w-3.5" />
                        Scenario Mechanics
                      </span>
                      <span className="text-[#AAB6D6]">Layer: {activeScenario.affected_layer_id}</span>
                    </div>
                    <p className="text-[11px] leading-relaxed text-[#EAF0FF]/90">
                      {activeScenario.summary}
                    </p>
                    <p className="font-mono text-[10px] leading-relaxed text-[#AAB6D6]">
                      {describeScenarioMechanics(activeScenario.category)}
                    </p>
                    <div className="border-t border-[#1E2B52]/70 pt-2 font-mono text-[10px] text-[#F0ABFC]">
                      Expected verification scope: {activeScenario.expected_impact}
                    </div>
                  </div>
                )}

                {actionError && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-lg border border-[#FF4D6A]/55 bg-[#FF4D6A]/10 px-3 py-2 font-mono text-[11px] text-[#FFB3C0]"
                  >
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#FF4D6A]" />
                    <span>{actionError}</span>
                  </div>
                )}

                {/* 4. Execution Controls */}
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <button
                    type="button"
                    disabled={
                      isRunningWhatIf ||
                      mitigationBusyTarget !== null ||
                      !canSimulate ||
                      !activeScenario
                    }
                    title={
                      isDemo
                        ? 'Execute stateless counterfactual preview on synthetic demo workspace'
                        : !canWriteWorkspace
                          ? 'Read-only VIEWER role cannot execute counterfactual simulations'
                          : undefined
                    }
                    onClick={() => {
                      void handleExecuteSimulation()
                    }}
                    className="inline-flex min-w-0 flex-1 items-center justify-center gap-1.5 rounded-lg border border-[#22E4FF]/65 bg-[#22E4FF]/15 px-3 py-2 text-center font-display text-[11px] font-semibold leading-tight tracking-[0.06em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:cursor-not-allowed disabled:opacity-45"
                  >
                    {isRunningWhatIf ? (
                      <Sparkles className="h-3.5 w-3.5 animate-spin" />
                    ) : !canSimulate ? (
                      <Lock className="h-3.5 w-3.5" />
                    ) : (
                      <Play className="h-3.5 w-3.5" />
                    )}
                    {isRunningWhatIf
                      ? 'Simulating...'
                      : isDemo
                        ? 'Preview WhatIf (Stateless)'
                        : !canWriteWorkspace
                          ? 'Read-Only (VIEWER)'
                          : 'Execute WhatIf Simulation'}
                  </button>

                  {activeSimulation && canSimulate && (
                    <button
                      type="button"
                      disabled={isRunningWhatIf || mitigationBusyTarget !== null}
                      onClick={() => {
                        setActionError(null)
                        void onClearSimulation()
                      }}
                      className="inline-flex items-center gap-1 rounded-lg border border-[#1E2B52] bg-[#0A1022] px-3 py-2 font-mono text-[11px] text-[#AAB6D6] transition hover:border-[#22E4FF] hover:text-[#22E4FF] disabled:opacity-45"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      Clear
                    </button>
                  )}
                </div>
              </div>
            )}
          </CyberPanel>
        </div>

        <div className="min-w-0 xl:col-span-8">
          <WhatIfBlastGraph
            architecture={architecture}
            analysis={effectiveAnalysis}
            activeSimulation={activeSimulation}
            previewTargetNodeId={effectiveTargetNodeId}
            quarantinedIds={quarantinedIds}
            selectedNodeId={resolvedGraphNodeId}
            canWriteWorkspace={canWriteWorkspace}
            mutatingNodeId={mutatingNodeId}
            isLoading={isLoadingWorkspace}
            onSelectNode={setSelectedGraphNodeId}
            onToggleQuarantine={onToggleQuarantine}
          />
        </div>
      </div>

      {/* Impact Analysis & Cascade Findings */}
      <CyberPanel
        title="Counterfactual Impact Analysis"
        subtitle="Multi-hop propagation, affected downstream dependencies, newly exposed sensitive paths & defense layer stress"
        badge={activeSimulation ? 'SIMULATED' : 'NOT RUN'}
        accent={activeSimulation ? 'critical' : 'cyan'}
      >
        {!activeSimulation || !d ? (
          <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-6 text-center font-mono text-xs text-[#AAB6D6]">
            No active WhatIf simulation for {workspaceMeta?.name ?? workspaceId}. Select a scenario and target component above, then click Execute WhatIf Simulation to inspect blast deltas and cascade paths.
          </div>
        ) : (
          <div className="space-y-4">
            {/* Baseline vs Counterfactual Metric Comparisons */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3 font-mono text-xs">
              <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                <div className="flex items-center justify-between text-[10px] text-[#AAB6D6]">
                  <span>RESILIENCE SCORE (SIMULATED)</span>
                  <span className="font-bold text-[#F0ABFC]">
                    {d.resilience_delta >= 0 ? '+' : ''}
                    {d.resilience_delta}%
                  </span>
                </div>
                <div className="mt-1.5 flex items-center justify-between text-sm font-semibold text-[#EAF0FF]">
                  <span>{d.baseline_resilience_score}%</span>
                  <ArrowRight className="h-3.5 w-3.5 text-[#AAB6D6]" />
                  <span className="text-[#F0ABFC]">{d.counterfactual_resilience_score}%</span>
                </div>
                <div className="mt-2 space-y-1.5">
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                    <div
                      className="h-full bg-[#10B981]"
                      style={{ width: `${Math.min(100, d.baseline_resilience_score)}%` }}
                    />
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                    <div
                      className="h-full bg-[#C026D3]"
                      style={{ width: `${Math.min(100, d.counterfactual_resilience_score)}%` }}
                    />
                  </div>
                </div>
              </div>

              <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                <div className="flex items-center justify-between text-[10px] text-[#AAB6D6]">
                  <span>MAX & MEAN BLAST RADIUS</span>
                  <span className="font-bold text-[#FF8FA3]">
                    {d.blast_radius_delta >= 0 ? '+' : ''}
                    {d.blast_radius_delta}
                  </span>
                </div>
                <div className="mt-1.5 flex items-center justify-between text-sm font-semibold text-[#EAF0FF]">
                  <span>Max {d.baseline_max_blast_radius}</span>
                  <ArrowRight className="h-3.5 w-3.5 text-[#AAB6D6]" />
                  <span className="text-[#FF8FA3]">{d.counterfactual_max_blast_radius}</span>
                </div>
                <div className="mt-2 text-[10px] text-[#AAB6D6]">
                  Mean arch blast: {d.baseline_mean_blast_radius ?? 0} →{' '}
                  <strong className="text-[#EAF0FF]">{d.counterfactual_mean_blast_radius ?? 0}</strong>{' '}
                  ({(d.mean_blast_radius_delta ?? 0) >= 0 ? '+' : ''}
                  {d.mean_blast_radius_delta ?? 0})
                </div>
              </div>

              <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3">
                <div className="flex items-center justify-between text-[10px] text-[#AAB6D6]">
                  <span>CONTAINMENT & RECOVERY Δ</span>
                  <span className="font-bold text-[#F0ABFC]">
                    {d.containment_delta >= 0 ? '+' : ''}
                    {d.containment_delta}%
                  </span>
                </div>
                <div className="mt-1.5 text-sm font-semibold text-[#EAF0FF]">
                  Recovery {d.recovery_delta >= 0 ? '+' : ''}
                  {d.recovery_delta}%
                </div>
                <div className="mt-2 text-[10px] text-[#FFD1D9]">
                  Newly critical: {d.newly_critical_components.length} · Counterfactual SPOFs:{' '}
                  {activeSimulation.counterfactual_spofs.length}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
              {/* Multi-Hop Cascade Propagation Table */}
              <div className="space-y-2 lg:col-span-7">
                <div className="flex items-center justify-between font-mono text-[10px] text-[#AAB6D6] uppercase">
                  <span className="flex items-center gap-1.5">
                    <Activity className="h-3.5 w-3.5 text-[#C026D3]" />
                    Cascade Propagation & Affected Components ({cascadeImpacts.length})
                  </span>
                  <span>SIMULATED</span>
                </div>
                <div className="max-h-72 space-y-1.5 overflow-y-auto pr-1">
                  {cascadeImpacts.map((impact) => (
                    <button
                      key={impact.node_id}
                      type="button"
                      onClick={() => setSelectedGraphNodeId(impact.node_id)}
                      className="w-full rounded-lg border border-[#1E2B52] bg-[#060B18] p-2.5 text-left transition hover:border-[#22E4FF]/60"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="rounded bg-[#111A36] px-1.5 py-0.5 font-mono text-[10px] text-[#22E4FF]">
                            H{impact.hop_distance}
                          </span>
                          <span className="font-display text-xs font-semibold text-[#EAF0FF]">
                            {impact.node_name}
                          </span>
                          <span className="font-mono text-[10px] text-[#AAB6D6]">
                            ({impact.node_type})
                          </span>
                        </div>
                        <div className="flex items-center gap-2">
                          <span
                            className={`rounded border px-1.5 py-0.5 font-mono text-[9px] ${consequenceStyle(
                              impact.consequence_type,
                            )}`}
                          >
                            {impact.consequence_type}
                          </span>
                          <span className="font-mono text-xs font-bold text-[#F0ABFC]">
                            {impact.propagated_impact_score}%
                          </span>
                        </div>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-[#AAB6D6]">
                        <span>Path: {impact.propagation_path.join(' → ')}</span>
                        {impact.attenuating_controls.length > 0 && (
                          <span className="text-[#34D399]">
                            Controls: {impact.attenuating_controls.join(', ')}
                          </span>
                        )}
                      </div>
                    </button>
                  ))}
                </div>
              </div>

              {/* Structural Exposure, Reachable Sensitive Destinations & Reasoning */}
              <div className="space-y-3 lg:col-span-5">
                <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 text-xs space-y-2">
                  <div className="font-mono text-[10px] text-[#22E4FF] uppercase">
                    Structural Exposure & Sensitive Destinations
                  </div>
                  <div className="font-mono text-[10px] text-[#AAB6D6]">
                    Affected nodes with downstream sensitive reach:
                  </div>
                  {affectedComponents.length === 0 ? (
                    <div className="font-mono text-[10px] text-[#34D399]">
                      No downstream components experienced nonzero counterfactual impact.
                    </div>
                  ) : (
                    <div className="space-y-1">
                      {affectedComponents.map((comp) => (
                        <div
                          key={comp.id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52]/70 bg-[#0A1022] px-2 py-1 font-mono text-[10px]"
                        >
                          <button
                            type="button"
                            onClick={() => setSelectedGraphNodeId(comp.id)}
                            className="text-[#22E4FF] hover:underline"
                          >
                            {comp.name} ({comp.criticality_indicator})
                          </button>
                          <span className="text-[#AAB6D6]">
                            Sinks:{' '}
                            {comp.reachable_sensitive_destinations.join(', ') || 'None'}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  {d.newly_exposed_sensitive_paths.length > 0 && (
                    <div className="border-t border-[#1E2B52]/70 pt-2">
                      <div className="font-mono text-[10px] text-[#FF8FA3] uppercase">
                        Newly Exposed Sensitive Paths ({d.newly_exposed_sensitive_paths.length})
                      </div>
                      <ul className="mt-1 space-y-1 font-mono text-[10px] text-[#FFD1D9]">
                        {d.newly_exposed_sensitive_paths.map((pathStr, idx) => (
                          <li key={idx}>• {pathStr}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>

                {/* Defense Layer Stress & Reasoning */}
                <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 text-xs space-y-2">
                  <div className="flex items-center gap-1.5 font-mono text-[10px] text-[#C026D3] uppercase">
                    <Layers className="h-3.5 w-3.5" />
                    Defense Layer Stress & Limitations (SIMULATED)
                  </div>
                  <div className="space-y-1">
                    {layerStresses.map((layer) => (
                      <div
                        key={layer.layer_id}
                        className="flex items-center justify-between font-mono text-[10px]"
                      >
                        <span className="text-[#EAF0FF]">{layer.layer_name}</span>
                        <span
                          className={
                            layer.stress_penalty > 0 ? 'text-[#FF8FA3]' : 'text-[#34D399]'
                          }
                        >
                          {layer.stress_penalty > 0 ? `-${layer.stress_penalty}%` : '0.0%'} (eff{' '}
                          {layer.stressed_effectiveness}%)
                        </span>
                      </div>
                    ))}
                  </div>
                  {activeSimulation.cascade_formula && (
                    <div className="border-t border-[#1E2B52]/70 pt-2 font-mono text-[9.5px] text-[#22E4FF]">
                      Formula: {activeSimulation.cascade_formula}
                    </div>
                  )}
                  {explanation && (
                    <div className="border-t border-[#1E2B52]/70 pt-2 space-y-1">
                      <div className="flex items-center gap-1.5 font-mono text-[10px] text-[#F0ABFC]">
                        <Shield className="h-3 w-3" />
                        {explanation.finding_id} · Evidence {explanation.evidence_strength.toFixed(2)} (
                        {explanation.evidence_strength_label})
                      </div>
                      <ul className="space-y-0.5 font-mono text-[10px] text-[#AAB6D6]">
                        {explanation.reasoning.slice(0, 4).map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {effectiveAnalysis && effectiveAnalysis.analysis_warnings.length > 0 && (
                    <div className="border-t border-[#1E2B52]/70 pt-2 space-y-1">
                      <div className="font-mono text-[10px] text-[#FBBF24] uppercase">
                        Structural Warnings & Limitations
                      </div>
                      <ul className="space-y-0.5 font-mono text-[10px] text-[#AAB6D6]">
                        {effectiveAnalysis.analysis_warnings.slice(0, 3).map((warn, i) => (
                          <li key={i}>• {warn}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        )}
      </CyberPanel>

      {/* Mitigation Verification & Scenario Comparison */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Ranked Counterfactual Mitigations + Real Quarantine Verification */}
        <div className="xl:col-span-6">
          <CyberPanel
            title="Mitigation Verification & Defense Posture"
            subtitle="Deploy real node quarantine via /nodes/{id}/quarantine & re-run to verify counterfactual blast reduction"
            badge={activeSimulation ? 'SIMULATED ESTIMATES' : 'STANDBY'}
            accent="cyan"
          >
            <div className="space-y-3 text-xs">
              {!activeSimulation ? (
                <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-4 font-mono text-xs text-[#AAB6D6]">
                  Execute a simulation to compute ranked counterfactual mitigations and test node isolation impact.
                </div>
              ) : (
                <>
                  <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-2.5 font-mono text-[10px] text-[#AAB6D6]">
                    Recommended actions below are <strong className="text-[#F0ABFC]">SIMULATED ESTIMATES (NOT DEPLOYED)</strong> unless you deploy quarantine via the workspace mutation endpoint.
                  </div>

                  {quarantinedIds.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="font-mono text-[10px] text-[#34D399] uppercase">
                        Active Deployed Mitigations (QUARANTINED · {quarantinedIds.length})
                      </div>
                      {quarantinedIds.map((qId) => {
                        const qNode = architecture?.nodes.find((n) => n.id === qId)
                        const busyHere =
                          mitigationBusyTarget === qId || mutatingNodeId === qId
                        return (
                          <div
                            key={qId}
                            className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#10B981]/50 bg-[#081F1A]/85 px-3 py-2"
                          >
                            <div className="min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[11px] font-semibold text-[#EAF0FF]">
                                  {qNode?.name ?? qId}
                                </span>
                                <StatusPill label="DEPLOYED (QUARANTINED)" tone="emerald" />
                              </div>
                              <div className="mt-0.5 font-mono text-[10px] text-[#A7F3D0]/80">
                                All inbound/outbound topology edges severed in workspace state.
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={
                                !canWriteWorkspace ||
                                isRunningWhatIf ||
                                mitigationBusyTarget !== null
                              }
                              title={
                                !canWriteWorkspace
                                  ? 'Read-only VIEWER role cannot modify workspace quarantine state'
                                  : undefined
                              }
                              onClick={() => {
                                void handleDeployQuarantineAndRerun(qId, true)
                              }}
                              className="inline-flex items-center gap-1 rounded border border-[#F59E0B]/60 bg-[#F59E0B]/15 px-2.5 py-1 font-mono text-[10px] font-semibold text-[#FDE68A] uppercase transition hover:bg-[#F59E0B]/25 disabled:cursor-not-allowed disabled:opacity-45"
                            >
                              <ShieldCheck className="h-3 w-3" />
                              {busyHere ? 'Re-Simulating...' : 'Release Quarantine & Re-Run'}
                            </button>
                          </div>
                        )
                      })}
                    </div>
                  )}

                  <div className="space-y-2">
                    {rankedMitigations.map((mit) => {
                      const targetAlreadyQuarantined = quarantinedIds.includes(
                        mit.target_component,
                      )
                      const busyHere =
                        mitigationBusyTarget === mit.target_component ||
                        mutatingNodeId === mit.target_component
                      return (
                        <div
                          key={`${mit.rank}-${mit.target_component}`}
                          className="rounded-lg border border-[#10B981]/35 bg-[#081F1A]/60 p-3 space-y-2"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <span className="font-mono text-[11px] font-semibold text-[#A7F3D0]">
                              #{mit.rank} · {mit.action}
                            </span>
                            <StatusPill
                              label={
                                targetAlreadyQuarantined
                                  ? 'DEPLOYED (QUARANTINED)'
                                  : 'SIMULATED ESTIMATE · NOT DEPLOYED'
                              }
                              tone={targetAlreadyQuarantined ? 'emerald' : 'violet'}
                            />
                          </div>
                          <div className="flex flex-wrap gap-3 font-mono text-[10px] text-[#34D399]">
                            <span>Est. +{mit.estimated_resilience_gain}% resilience</span>
                            <span>Est. -{mit.estimated_exposure_reduction}% exposure</span>
                            <span className="text-[#AAB6D6]">Target: {mit.target_component}</span>
                          </div>
                          <p className="text-[11px] text-[#A7F3D0]/85">{mit.rationale}</p>

                          <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[#10B981]/20 pt-2">
                            <button
                              type="button"
                              onClick={() => setSelectedGraphNodeId(mit.target_component)}
                              className="font-mono text-[10px] text-[#22E4FF] hover:underline"
                            >
                              Focus target in blast graph
                            </button>

                            <button
                              type="button"
                              disabled={
                                !canWriteWorkspace ||
                                isRunningWhatIf ||
                                mitigationBusyTarget !== null
                              }
                              title={
                                !canWriteWorkspace
                                  ? 'Read-only VIEWER role cannot mutate workspace quarantine state'
                                  : undefined
                              }
                              onClick={() => {
                                void handleDeployQuarantineAndRerun(
                                  mit.target_component,
                                  targetAlreadyQuarantined,
                                )
                              }}
                              className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10px] font-semibold uppercase transition disabled:cursor-not-allowed disabled:opacity-45 ${
                                targetAlreadyQuarantined
                                  ? 'border-[#F59E0B]/60 bg-[#F59E0B]/15 text-[#FDE68A] hover:bg-[#F59E0B]/25'
                                  : 'border-[#10B981]/60 bg-[#10B981]/15 text-[#34D399] hover:bg-[#10B981]/25'
                              }`}
                            >
                              {targetAlreadyQuarantined ? (
                                <ShieldCheck className="h-3 w-3" />
                              ) : (
                                <ShieldAlert className="h-3 w-3" />
                              )}
                              {busyHere
                                ? 'Applying & Re-Simulating...'
                                : targetAlreadyQuarantined
                                  ? 'Release Quarantine & Re-Run'
                                  : 'Deploy Quarantine & Re-Run'}
                            </button>
                          </div>
                        </div>
                      )
                    })}
                  </div>
                </>
              )}

              {/* Current Defense Guardrails Summary */}
              {defenseLayers.length > 0 && (
                <div className="border-t border-[#1E2B52] pt-3">
                  <div className="mb-1.5 font-mono text-[10px] text-[#AAB6D6] uppercase">
                    Active Workspace Defense Layers ({defenseLayers.length})
                  </div>
                  <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-2">
                    {defenseLayers.map((layer) => (
                      <div
                        key={layer.id}
                        className="rounded border border-[#1E2B52] bg-[#060B18] px-2.5 py-1.5 font-mono text-[10px]"
                      >
                        <div className="flex items-center justify-between text-[#EAF0FF]">
                          <span>
                            {layer.code} · {layer.name}
                          </span>
                          <span className="text-[#22E4FF]">{layer.effectiveness}%</span>
                        </div>
                        <div className="mt-0.5 truncate text-[#AAB6D6]/80">{layer.policy_note}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </CyberPanel>
        </div>

        {/* Client-Side Multi-Run Comparison History */}
        <div className="xl:col-span-6">
          <CyberPanel
            title="Simulation Run Comparison"
            subtitle="Compare baseline vs. mitigated runs or alternate targets across client session history"
            badge={`CLIENT SESSION (${history.length})`}
            accent="violet"
          >
            <div className="space-y-3 text-xs">
              {history.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-4 font-mono text-xs text-[#AAB6D6]">
                  Run one or more WhatIf simulations in this workspace to build a session comparison trail.
                </div>
              ) : (
                <>
                  {history.length >= 2 && compareRunA && compareRunB && runComparison ? (
                    <div className="space-y-2.5 rounded-lg border border-[#8B5CF6]/45 bg-[#120A20]/85 p-3">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="font-mono text-[10px] font-semibold text-[#DDD6FE] uppercase">
                          Side-by-Side Comparison (SIMULATED)
                        </span>
                        <StatusPill label="DIFF" tone="violet" />
                      </div>

                      <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 font-mono text-[10px]">
                        <label className="space-y-1">
                          <span className="text-[#AAB6D6]">Baseline / Reference Run (A)</span>
                          <select
                            aria-label="Comparison Run A"
                            value={compareRunA.simulation.simulation_id}
                            onChange={(e) =>
                              setCompareSelectionByWs((prev) => ({
                                ...prev,
                                [workspaceId]: {
                                  ...compareSelection,
                                  runAId: e.target.value,
                                },
                              }))
                            }
                            className="w-full rounded border border-[#1E2B52] bg-[#050914] px-2 py-1 text-[#EAF0FF]"
                          >
                            {history.map((entry) => (
                              <option
                                key={entry.simulation.simulation_id}
                                value={entry.simulation.simulation_id}
                              >
                                #{entry.runNumber} · {entry.simulation.scenario.code} →{' '}
                                {entry.resolvedTargetLabel}
                              </option>
                            ))}
                          </select>
                        </label>

                        <label className="space-y-1">
                          <span className="text-[#AAB6D6]">Comparison / Mitigated Run (B)</span>
                          <select
                            aria-label="Comparison Run B"
                            value={compareRunB.simulation.simulation_id}
                            onChange={(e) =>
                              setCompareSelectionByWs((prev) => ({
                                ...prev,
                                [workspaceId]: {
                                  ...compareSelection,
                                  runBId: e.target.value,
                                },
                              }))
                            }
                            className="w-full rounded border border-[#1E2B52] bg-[#050914] px-2 py-1 text-[#EAF0FF]"
                          >
                            {history.map((entry) => (
                              <option
                                key={entry.simulation.simulation_id}
                                value={entry.simulation.simulation_id}
                              >
                                #{entry.runNumber} · {entry.simulation.scenario.code} →{' '}
                                {entry.resolvedTargetLabel}
                              </option>
                            ))}
                          </select>
                        </label>
                      </div>

                      <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 font-mono text-[10px]">
                        <div className="rounded border border-[#1E2B52] bg-[#060B18] p-2">
                          <div className="text-[#AAB6D6]">Resilience Δ (B-A)</div>
                          <div
                            className={`mt-0.5 text-sm font-bold ${
                              runComparison.resilienceScoreDiff >= 0
                                ? 'text-[#34D399]'
                                : 'text-[#FF8FA3]'
                            }`}
                          >
                            {runComparison.resilienceScoreDiff >= 0 ? '+' : ''}
                            {runComparison.resilienceScoreDiff}%
                          </div>
                        </div>
                        <div className="rounded border border-[#1E2B52] bg-[#060B18] p-2">
                          <div className="text-[#AAB6D6]">Target Blast Δ</div>
                          <div
                            className={`mt-0.5 text-sm font-bold ${
                              runComparison.targetBlastDiff <= 0
                                ? 'text-[#34D399]'
                                : 'text-[#FF8FA3]'
                            }`}
                          >
                            {runComparison.targetBlastDiff >= 0 ? '+' : ''}
                            {runComparison.targetBlastDiff}
                          </div>
                        </div>
                        <div className="rounded border border-[#1E2B52] bg-[#060B18] p-2">
                          <div className="text-[#AAB6D6]">Privacy Δ Shift</div>
                          <div
                            className={`mt-0.5 text-sm font-bold ${
                              runComparison.privacyDeltaDiff <= 0
                                ? 'text-[#34D399]'
                                : 'text-[#FF8FA3]'
                            }`}
                          >
                            {runComparison.privacyDeltaDiff >= 0 ? '+' : ''}
                            {runComparison.privacyDeltaDiff}%
                          </div>
                        </div>
                        <div className="rounded border border-[#1E2B52] bg-[#060B18] p-2">
                          <div className="text-[#AAB6D6]">Cascading Nodes Δ</div>
                          <div
                            className={`mt-0.5 text-sm font-bold ${
                              runComparison.cascadingCountDiff <= 0
                                ? 'text-[#34D399]'
                                : 'text-[#FF8FA3]'
                            }`}
                          >
                            {runComparison.cascadingCountDiff >= 0 ? '+' : ''}
                            {runComparison.cascadingCountDiff}
                          </div>
                        </div>
                      </div>

                      <div className="space-y-1 font-mono text-[10px]">
                        {compareRunB.mitigationContext && (
                          <div className="text-[#34D399]">
                            Run B state: {compareRunB.mitigationContext}
                          </div>
                        )}
                        {runComparison.removedAffectedIds.length > 0 && (
                          <div className="text-[#A7F3D0]">
                            Mitigated / removed affected nodes:{' '}
                            {runComparison.removedAffectedIds.join(', ')}
                          </div>
                        )}
                        {runComparison.addedAffectedIds.length > 0 && (
                          <div className="text-[#FFB3C0]">
                            Newly affected in Run B: {runComparison.addedAffectedIds.join(', ')}
                          </div>
                        )}
                      </div>
                    </div>
                  ) : (
                    <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 font-mono text-[10px] text-[#AAB6D6]">
                      Run a second simulation (for example, deploy quarantine on a node or pick a different target) to unlock side-by-side comparison.
                    </div>
                  )}

                  {/* Session History Timeline */}
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-1.5 font-mono text-[10px] text-[#AAB6D6] uppercase">
                      <History className="h-3.5 w-3.5 text-[#8B5CF6]" />
                      Workspace Session Runs ({history.length})
                    </div>
                    <div className="max-h-60 space-y-1.5 overflow-y-auto pr-1">
                      {history.map((entry) => {
                        const isLiveActive =
                          activeSimulation?.simulation_id === entry.simulation.simulation_id
                        return (
                          <div
                            key={entry.simulation.simulation_id}
                            className={`rounded-lg border p-2.5 font-mono text-[10px] ${
                              isLiveActive
                                ? 'border-[#22E4FF]/60 bg-[#0B152C]'
                                : 'border-[#1E2B52] bg-[#060B18]'
                            }`}
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-semibold text-[#EAF0FF]">
                                Run #{entry.runNumber} · {entry.simulation.scenario.code} →{' '}
                                {entry.resolvedTargetLabel}
                              </span>
                              <StatusPill
                                label={isLiveActive ? 'ACTIVE · SIMULATED' : 'HISTORY · SIMULATED'}
                                tone={isLiveActive ? 'cyan' : 'neutral'}
                              />
                            </div>
                            <div className="mt-1 flex flex-wrap gap-3 text-[#AAB6D6]">
                              <span>
                                Resilience:{' '}
                                <strong className="text-[#EAF0FF]">
                                  {entry.simulation.delta.counterfactual_resilience_score}%
                                </strong>{' '}
                                ({entry.simulation.delta.resilience_delta >= 0 ? '+' : ''}
                                {entry.simulation.delta.resilience_delta}%)
                              </span>
                              <span>
                                Blast:{' '}
                                {entry.simulation.delta.counterfactual_target_blast_radius ?? 0}
                              </span>
                              <span>
                                Executed: {new Date(entry.simulation.executed_at).toLocaleTimeString()}
                              </span>
                            </div>
                            {entry.mitigationContext && (
                              <div className="mt-1 text-[#C4B5FD]">{entry.mitigationContext}</div>
                            )}
                          </div>
                        )
                      })}
                    </div>
                  </div>
                </>
              )}
            </div>
          </CyberPanel>
        </div>
      </div>
    </div>
  )
}
