import { Suspense, lazy, useMemo, useState } from 'react'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiIncidentStatusUpdateRequest,
  ApiRiskCellResponse,
  ApiSimulationScenarioSpec,
  ApiTelemetryEventRequest,
  ApiTimeRange,
  ApiWorkspaceOverviewResponse,
} from '../types/architectureApi'
import type { KpiMetric } from '../types/commandCenter'
import { mapBackendArchitectureToTopology } from '../utils/topologyMapper'
import { ArchitectureIntelligencePanel } from '../components/overview/ArchitectureIntelligencePanel'
import { DefenseLayersPanel } from '../components/overview/DefenseLayersPanel'
import { IncidentStreamPanel } from '../components/overview/IncidentStreamPanel'
import { KpiStrip } from '../components/overview/KpiStrip'
import { PrivacyAndSimulationPanels } from '../components/overview/PrivacyAndSimulationPanels'
import { ResilienceCore } from '../components/overview/ResilienceCore'
import { RiskMatrixPanel } from '../components/overview/RiskMatrixPanel'

const AgentTopologyPanel = lazy(() =>
  import('../components/overview/topology/AgentTopologyPanel').then((m) => ({
    default: m.AgentTopologyPanel,
  })),
)
const AttackPressureChart = lazy(() =>
  import('../components/overview/AttackPressureChart').then((m) => ({
    default: m.AttackPressureChart,
  })),
)

interface OverviewCommandCenterProps {
  workspaceId: string
  timeRange: ApiTimeRange
  canWriteWorkspace: boolean
  isDemo?: boolean
  searchQuery: string
  connectionStatus: BackendConnectionStatus
  architecture: ApiArchitectureSchema | null
  overview: ApiWorkspaceOverviewResponse | null
  savedAnalysis: ApiArchitectureAnalysisResponse | null
  scenarios: ApiSimulationScenarioSpec[]
  selectedScenarioId: string | null
  isLoadingWorkspace: boolean
  isAnalyzing: boolean
  analysisProgress: number
  analysisStepLabel: string
  lastAnalysisTimestamp: string | null
  mutatingNodeId: string | null
  updatingLayerId: string | null
  updatingIncidentId: string | null
  isScanningShadowLeak: boolean
  isRunningWhatIf: boolean
  isRecordingTelemetry: boolean
  errorMessage: string | null
  onRefreshWorkspace: () => Promise<void>
  onAnalyzeWorkspace: () => Promise<void>
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => Promise<void>
  onSaveDefensePolicy: (layerId: string, policyNote: string) => Promise<void>
  onUpdateIncidentStatus: (
    incidentId: string,
    status: ApiIncidentStatusUpdateRequest['status'],
  ) => Promise<void>
  onRunShadowLeakScan: () => Promise<void>
  onSelectScenario: (scenarioId: string) => void
  onRunSimulation: () => Promise<void>
  onClearSimulation: () => Promise<void>
  onRecordTelemetry: (payload: ApiTelemetryEventRequest) => Promise<void>
}

export function OverviewCommandCenter({
  workspaceId,
  timeRange,
  canWriteWorkspace,
  isDemo = false,
  searchQuery,
  connectionStatus,
  architecture,
  overview,
  savedAnalysis,
  scenarios,
  selectedScenarioId,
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
  errorMessage,
  onRefreshWorkspace,
  onAnalyzeWorkspace,
  onToggleQuarantine,
  onSaveDefensePolicy,
  onUpdateIncidentStatus,
  onRunShadowLeakScan,
  onSelectScenario,
  onRunSimulation,
  onClearSimulation,
  onRecordTelemetry,
}: OverviewCommandCenterProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [selectedRiskCellCoords, setSelectedRiskCellCoords] = useState<{
    impact: number
    likelihood: number
  } | null>(null)

  const effectiveAnalysis = overview?.effective_analysis ?? savedAnalysis
  const quarantinedIds = overview?.quarantined_node_ids ?? []

  const mappedTopology = useMemo(() => {
    if (!architecture) {
      return { trustZones: [], nodes: [], edges: [] }
    }
    return mapBackendArchitectureToTopology(architecture, effectiveAnalysis)
  }, [architecture, effectiveAnalysis])

  const selectedRiskCell = useMemo<ApiRiskCellResponse | null>(() => {
    const cells = overview?.risk_matrix.cells ?? []
    if (cells.length === 0) return null
    if (selectedRiskCellCoords) {
      const found = cells.find(
        (c) =>
          c.impact === selectedRiskCellCoords.impact &&
          c.likelihood === selectedRiskCellCoords.likelihood,
      )
      if (found) return found
    }
    return cells.find((c) => c.count > 0) ?? cells[0]
  }, [overview?.risk_matrix.cells, selectedRiskCellCoords])

  const kpis = useMemo<KpiMetric[]>(() => {
    if (!overview) {
      const fallbackText =
        connectionStatus === 'disconnected' ? 'Backend offline' : 'Loading...'
      const prov = connectionStatus === 'disconnected' ? 'NOT RUN' : 'NOT RUN'
      return [
        {
          id: 'active-agents',
          label: 'Architecture Nodes',
          value: '--',
          delta: fallbackText,
          deltaTone: 'neutral',
          accent: 'cyan',
          sublabel: workspaceId,
          provenance: prov,
        },
        {
          id: 'attacks-blocked',
          label: 'Attacks Blocked',
          value: '--',
          delta: fallbackText,
          deltaTone: 'neutral',
          accent: 'blue',
          sublabel: 'Observed telemetry',
          provenance: prov,
        },
        {
          id: 'critical-risks',
          label: 'Critical Components',
          value: '--',
          delta: fallbackText,
          deltaTone: 'neutral',
          accent: 'critical',
          sublabel: 'NetworkX engine',
          provenance: prov,
        },
        {
          id: 'privacy-exposure',
          label: 'Privacy Exposure',
          value: '--',
          delta: fallbackText,
          deltaTone: 'neutral',
          accent: 'purple',
          sublabel: 'ShadowLeak scan',
          provenance: prov,
        },
        {
          id: 'mttc',
          label: 'Mean Time to Contain',
          value: '--',
          delta: fallbackText,
          deltaTone: 'neutral',
          accent: 'cyan',
          sublabel: 'Observed containment',
          provenance: prov,
        },
        {
          id: 'simulations-running',
          label: 'WhatIf Simulation',
          value: '--',
          delta: fallbackText,
          deltaTone: 'neutral',
          accent: 'violet',
          sublabel: 'Counterfactual engine',
          provenance: prov,
        },
      ]
    }

    const telemetry = overview.attack_pressure.totals
    const analysis = overview.effective_analysis
    const shadowleak = overview.shadowleak
    const activeSim = overview.active_simulation

    return [
      {
        id: 'active-agents',
        label: 'Architecture Nodes',
        value: String(analysis.node_count),
        delta: `${analysis.edge_count} edges · ${quarantinedIds.length} isolated`,
        deltaTone: 'positive',
        accent: 'cyan',
        sublabel: overview.name,
        provenance: 'COMPUTED',
      },
      {
        id: 'attacks-blocked',
        label: 'Attacks Blocked',
        value: String(telemetry.total_blocked),
        delta:
          telemetry.total_events > 0
            ? `${telemetry.total_events} observed (${telemetry.block_rate_percent}%)`
            : 'No observed telemetry',
        deltaTone: telemetry.total_events > 0 ? 'positive' : 'neutral',
        accent: 'blue',
        sublabel: `Window: ${timeRange}`,
        provenance: 'OBSERVED',
      },
      {
        id: 'critical-risks',
        label: 'Critical Components',
        value: String(analysis.critical_components.length),
        delta: `${analysis.single_points_of_failure.length} SPOF · Blast ${analysis.architecture_summary.max_blast_radius_score}`,
        deltaTone: analysis.critical_components.length > 0 ? 'negative' : 'positive',
        accent: 'critical',
        sublabel: 'NetworkX criticality',
        provenance: 'COMPUTED',
      },
      {
        id: 'privacy-exposure',
        label: 'Privacy Exposure',
        value: `${shadowleak.overall_exposure_percent}%`,
        delta: `${shadowleak.flagged_count} flagged paths`,
        deltaTone: shadowleak.flagged_count > 0 ? 'negative' : 'positive',
        accent: 'purple',
        sublabel: 'ShadowLeak scan',
        provenance: shadowleak.provenance,
      },
      {
        id: 'mttc',
        label: 'Mean Time to Contain',
        value: telemetry.total_blocked > 0 ? `${telemetry.mean_containment_ms}ms` : '0ms',
        delta:
          telemetry.total_blocked > 0
            ? `Across ${telemetry.total_blocked} blocked`
            : 'No blocked events yet',
        deltaTone: telemetry.total_blocked > 0 ? 'positive' : 'neutral',
        accent: 'cyan',
        sublabel: `Observed (${timeRange})`,
        provenance: 'OBSERVED',
      },
      {
        id: 'simulations-running',
        label: 'WhatIf Simulation',
        value: activeSim ? 'ACTIVE' : 'IDLE',
        delta: activeSim
          ? `${activeSim.scenario.code} (${activeSim.delta.resilience_delta >= 0 ? '+' : ''}${activeSim.delta.resilience_delta}%)`
          : 'No active counterfactual',
        deltaTone: activeSim ? 'negative' : 'neutral',
        accent: 'violet',
        sublabel: activeSim ? 'Counterfactual delta applied' : 'Standby',
        provenance: activeSim ? 'SIMULATED' : 'NOT RUN',
      },
    ]
  }, [overview, connectionStatus, workspaceId, quarantinedIds.length, timeRange])

  return (
    <div className="space-y-4 pb-2">
      <KpiStrip metrics={kpis} />

      {/* Row 1: Resilience Core | Live Backend Agent Topology | 5x5 Risk Matrix */}
      <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-12">
        <div className="xl:col-span-3">
          <ResilienceCore
            resilience={overview?.resilience ?? null}
            isLoading={isLoadingWorkspace}
            simulationRunning={isRunningWhatIf}
          />
        </div>

        <div className="xl:col-span-6">
          <Suspense
            fallback={
              <div className="flex h-full min-h-[420px] items-center justify-center rounded-xl border border-[#1E2B52] bg-[#0B1226]/70 font-mono text-xs text-[#AAB6D6]">
                Loading topology engine...
              </div>
            }
          >
            <AgentTopologyPanel
              architectureName={overview?.name ?? architecture?.name ?? null}
              workspaceName={overview?.name ?? workspaceId}
              rawEdges={architecture?.edges ?? []}
              relatedIncidents={overview?.incidents.incidents ?? []}
              trustZones={mappedTopology.trustZones}
              nodesData={mappedTopology.nodes}
              edgesSpec={mappedTopology.edges}
              selectedNodeId={selectedNodeId}
              quarantinedIds={quarantinedIds}
              searchQuery={searchQuery}
              connectionStatus={connectionStatus}
              isLoading={isLoadingWorkspace}
              isAnalyzed={effectiveAnalysis !== null}
              canWriteWorkspace={canWriteWorkspace}
              mutatingNodeId={mutatingNodeId}
              errorMessage={errorMessage}
              onSelectNode={setSelectedNodeId}
              onToggleQuarantine={(nodeId, isolated) => {
                void onToggleQuarantine(nodeId, isolated)
              }}
              onRefresh={() => {
                void onRefreshWorkspace()
              }}
              onAnalyze={() => {
                void onAnalyzeWorkspace()
              }}
            />
          </Suspense>
        </div>

        <div className="xl:col-span-3">
          <RiskMatrixPanel
            riskMatrix={overview?.risk_matrix ?? null}
            selectedCell={selectedRiskCell}
            isLoading={isLoadingWorkspace}
            onSelectCell={(cell) =>
              setSelectedRiskCellCoords({
                impact: cell.impact,
                likelihood: cell.likelihood,
              })
            }
            onSelectNode={(nodeId) => setSelectedNodeId(nodeId)}
          />
        </div>
      </div>

      {/* Backend NetworkX Structural Intelligence Results */}
      <ArchitectureIntelligencePanel
        analysis={effectiveAnalysis}
        isAnalyzing={isAnalyzing}
        analysisProgress={analysisProgress}
        analysisStepLabel={analysisStepLabel}
        lastAnalysisTimestamp={lastAnalysisTimestamp}
        canWriteWorkspace={canWriteWorkspace}
        onRunAnalyze={() => {
          void onAnalyzeWorkspace()
        }}
        onSelectNode={(nodeId) => setSelectedNodeId(nodeId)}
      />

      {/* Row 2: Defense Layers | Attack Pressure Analytics | Incident Stream */}
      <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-12">
        <div className="xl:col-span-3">
          <DefenseLayersPanel
            defenseLayers={overview?.defense_layers ?? null}
            searchQuery={searchQuery}
            isLoading={isLoadingWorkspace}
            canWriteWorkspace={canWriteWorkspace}
            updatingLayerId={updatingLayerId}
            onSavePolicy={onSaveDefensePolicy}
          />
        </div>

        <div className="xl:col-span-6">
          <Suspense
            fallback={
              <div className="flex h-full min-h-[300px] items-center justify-center rounded-xl border border-[#1E2B52] bg-[#0B1226]/70 font-mono text-xs text-[#AAB6D6]">
                Loading telemetry chart...
              </div>
            }
          >
            <AttackPressureChart
              attackPressure={overview?.attack_pressure ?? null}
              timeRange={timeRange}
              isLoading={isLoadingWorkspace}
              isRecording={isRecordingTelemetry}
              canWriteWorkspace={canWriteWorkspace}
              onRecordTelemetry={onRecordTelemetry}
            />
          </Suspense>
        </div>

        <div className="xl:col-span-3">
          <IncidentStreamPanel
            incidentsResponse={overview?.incidents ?? null}
            searchQuery={searchQuery}
            isLoading={isLoadingWorkspace}
            canWriteWorkspace={canWriteWorkspace}
            updatingIncidentId={updatingIncidentId}
            onSelectComponentNode={(nodeId) => setSelectedNodeId(nodeId)}
            onUpdateIncidentStatus={onUpdateIncidentStatus}
          />
        </div>
      </div>

      {/* Row 3: ShadowLeak Privacy & WhatIf Simulation */}
      <PrivacyAndSimulationPanels
        shadowleak={overview?.shadowleak ?? null}
        nodes={architecture?.nodes ?? []}
        scenarios={scenarios}
        selectedScenarioId={selectedScenarioId}
        activeSimulation={overview?.active_simulation ?? null}
        isLoading={isLoadingWorkspace}
        isScanningShadowLeak={isScanningShadowLeak}
        isRunningWhatIf={isRunningWhatIf}
        canWriteWorkspace={canWriteWorkspace}
        isDemo={isDemo}
        onRunShadowLeakScan={onRunShadowLeakScan}
        onSelectScenario={onSelectScenario}
        onRunSimulation={onRunSimulation}
        onClearSimulation={onClearSimulation}
        onFocusNode={(nodeId) => setSelectedNodeId(nodeId)}
      />
    </div>
  )
}
