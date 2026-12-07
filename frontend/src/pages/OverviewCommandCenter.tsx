import { useMemo, useState } from 'react'
import {
  ATTACK_PRESSURE_BY_RANGE,
  BASE_DEFENSE_LAYERS,
  BASE_INCIDENTS,
  BASE_KPIS,
  BASE_PRIVACY_EXPOSURE,
  BASE_RESILIENCE,
  BASE_RISK_MATRIX,
  BASE_TOPOLOGY_EDGES,
  BASE_TOPOLOGY_NODES,
  SIMULATION_SCENARIOS,
} from '../data/demoCommandCenterData'
import type {
  DemoSimulationState,
  IncidentItem,
  RiskCell,
  TimeRangeOption,
} from '../types/commandCenter'
import { AttackPressureChart } from '../components/overview/AttackPressureChart'
import { DefenseLayersPanel } from '../components/overview/DefenseLayersPanel'
import { IncidentStreamPanel } from '../components/overview/IncidentStreamPanel'
import { KpiStrip } from '../components/overview/KpiStrip'
import { PrivacyAndSimulationPanels } from '../components/overview/PrivacyAndSimulationPanels'
import { ResilienceCore } from '../components/overview/ResilienceCore'
import { RiskMatrixPanel } from '../components/overview/RiskMatrixPanel'
import { AgentTopologyPanel } from '../components/overview/topology/AgentTopologyPanel'

interface OverviewCommandCenterProps {
  workspaceId: string
  timeRange: TimeRangeOption
  searchQuery: string
  simulation: DemoSimulationState
  onSelectScenario: (scenarioId: string) => void
  onRunSimulation: () => void
}

export function OverviewCommandCenter({
  workspaceId,
  timeRange,
  searchQuery,
  simulation,
  onSelectScenario,
  onRunSimulation,
}: OverviewCommandCenterProps) {
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null)
  const [quarantinedIds, setQuarantinedIds] = useState<string[]>([])
  const [selectedRiskCell, setSelectedRiskCell] = useState<RiskCell | null>(
    BASE_RISK_MATRIX.find((cell) => cell.impact === 5 && cell.likelihood === 4) ?? null,
  )

  const activeScenario = useMemo(
    () =>
      SIMULATION_SCENARIOS.find((s) => s.id === simulation.scenarioId) ??
      SIMULATION_SCENARIOS[0],
    [simulation.scenarioId],
  )

  const simulationApplied = simulation.runCount > 0 && !simulation.isRunning

  const toggleQuarantine = (nodeId: string) => {
    setQuarantinedIds((prev) =>
      prev.includes(nodeId) ? prev.filter((id) => id !== nodeId) : [...prev, nodeId],
    )
  }

  const kpis = useMemo(() => {
    const base = BASE_KPIS[workspaceId] ?? BASE_KPIS['ws-enterprise-mesh']
    return base.map((metric) => {
      if (metric.id === 'simulations-running') {
        return {
          ...metric,
          value: simulation.isRunning ? '3' : simulationApplied ? '3' : metric.value,
          delta: simulation.isRunning
            ? 'Injecting probe'
            : simulationApplied
              ? '1 WhatIf completed'
              : metric.delta,
        }
      }
      if (metric.id === 'privacy-exposure' && simulationApplied) {
        const numeric = parseFloat(metric.value)
        const updated = (numeric + activeScenario.privacyRiskDelta).toFixed(1)
        return {
          ...metric,
          value: `${updated}%`,
          delta: `+${activeScenario.privacyRiskDelta}% Sim delta`,
          deltaTone: 'negative' as const,
        }
      }
      if (metric.id === 'critical-risks') {
        const baseCount = parseInt(metric.value, 10)
        const adjusted = Math.max(
          0,
          baseCount - quarantinedIds.length + (simulationApplied ? 1 : 0),
        )
        return {
          ...metric,
          value: String(adjusted),
          delta:
            quarantinedIds.length > 0
              ? `${quarantinedIds.length} node isolated`
              : metric.delta,
        }
      }
      return metric
    })
  }, [workspaceId, simulation.isRunning, simulationApplied, activeScenario, quarantinedIds])

  const resilienceMetrics = useMemo(() => {
    const quarantineBonus = Math.min(4, quarantinedIds.length * 2)
    const simOffset = simulationApplied ? activeScenario.resilienceDelta : 0
    const containmentOffset = simulationApplied ? activeScenario.containmentDelta : 0
    const recoveryOffset = simulationApplied ? activeScenario.recoveryDelta : 0

    const overallScore = Math.max(
      40,
      Math.min(99, BASE_RESILIENCE.overallScore + simOffset + quarantineBonus),
    )
    const containmentSuccess = Math.max(
      50,
      Math.min(99, BASE_RESILIENCE.containmentSuccess + containmentOffset + quarantineBonus),
    )
    const recoverySuccess = Math.max(
      50,
      Math.min(99, BASE_RESILIENCE.recoverySuccess + recoveryOffset),
    )

    return {
      ...BASE_RESILIENCE,
      overallScore,
      containmentSuccess,
      recoverySuccess,
      postureLabel: simulation.isRunning
        ? ('CONTAINMENT ACTIVE' as const)
        : simulationApplied
          ? ('ELEVATED GUARD' as const)
          : BASE_RESILIENCE.postureLabel,
    }
  }, [simulation.isRunning, simulationApplied, activeScenario, quarantinedIds])

  const defenseLayers = useMemo(() => {
    return BASE_DEFENSE_LAYERS.map((layer) => {
      if (simulationApplied && layer.id === activeScenario.affectedLayerId) {
        return {
          ...layer,
          effectiveness: Math.max(60, layer.effectiveness - 8),
          blockedCount: layer.blockedCount + 42,
          status: 'STRESSED' as const,
        }
      }
      return layer
    })
  }, [simulationApplied, activeScenario])

  const topologyNodes = useMemo(() => {
    return BASE_TOPOLOGY_NODES.map((node) => {
      if (simulationApplied && node.data.id === activeScenario.targetNodeId) {
        return {
          ...node,
          data: {
            ...node.data,
            status: 'SUSPICIOUS' as const,
            riskScore: Math.min(96, node.data.riskScore + 18),
            detectedVectors: [
              `[WHATIF DEMO] ${activeScenario.name}`,
              ...node.data.detectedVectors,
            ],
          },
        }
      }
      return node
    })
  }, [simulationApplied, activeScenario])

  const incidents = useMemo<IncidentItem[]>(() => {
    if (!simulationApplied) return BASE_INCIDENTS
    const simIncident: IncidentItem = {
      id: `SIM-${4100 + simulation.runCount}`,
      severity: 'CRITICAL',
      title: `${activeScenario.name} (Local Demo)`,
      affectedComponent: activeScenario.targetNodeLabel,
      affectedNodeId: activeScenario.targetNodeId,
      status: 'SIMULATED',
      timestamp: 'Just now',
      vector: `${activeScenario.code} · Counterfactual`,
      isDemoSimulation: true,
    }
    return [simIncident, ...BASE_INCIDENTS]
  }, [simulationApplied, simulation.runCount, activeScenario])

  const privacyVectors = useMemo(() => {
    if (!simulationApplied) return BASE_PRIVACY_EXPOSURE
    return BASE_PRIVACY_EXPOSURE.map((vec, index) =>
      index === 0
        ? {
            ...vec,
            leakRiskPercent: Math.min(95, Math.round(vec.leakRiskPercent + activeScenario.privacyRiskDelta)),
            status: 'FLAGGED' as const,
          }
        : vec,
    )
  }, [simulationApplied, activeScenario])

  const attackPressureData = ATTACK_PRESSURE_BY_RANGE[timeRange]

  return (
    <div className="space-y-4 pb-2">
      <KpiStrip metrics={kpis} />

      {/* Row 1: Resilience Core | Interactive Agent Topology | 5x5 Risk Matrix */}
      <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-12">
        <div className="xl:col-span-3">
          <ResilienceCore
            metrics={resilienceMetrics}
            simulationRunning={simulation.isRunning}
          />
        </div>

        <div className="xl:col-span-6">
          <AgentTopologyPanel
            nodesData={topologyNodes}
            edgesSpec={BASE_TOPOLOGY_EDGES}
            selectedNodeId={selectedNodeId}
            quarantinedIds={quarantinedIds}
            searchQuery={searchQuery}
            onSelectNode={setSelectedNodeId}
            onToggleQuarantine={toggleQuarantine}
          />
        </div>

        <div className="xl:col-span-3">
          <RiskMatrixPanel
            cells={BASE_RISK_MATRIX}
            selectedCell={selectedRiskCell}
            onSelectCell={setSelectedRiskCell}
          />
        </div>
      </div>

      {/* Row 2: Defense Layers | Attack Pressure Analytics | Incident Stream */}
      <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-12">
        <div className="xl:col-span-3">
          <DefenseLayersPanel layers={defenseLayers} searchQuery={searchQuery} />
        </div>

        <div className="xl:col-span-6">
          <AttackPressureChart data={attackPressureData} timeRange={timeRange} />
        </div>

        <div className="xl:col-span-3">
          <IncidentStreamPanel
            incidents={incidents}
            searchQuery={searchQuery}
            onSelectComponentNode={(nodeId) => setSelectedNodeId(nodeId)}
          />
        </div>
      </div>

      {/* Row 3: ShadowLeak Privacy & WhatIf Simulation */}
      <PrivacyAndSimulationPanels
        privacyVectors={privacyVectors}
        scenarios={SIMULATION_SCENARIOS}
        simulation={simulation}
        onSelectScenario={onSelectScenario}
        onRunSimulation={onRunSimulation}
      />
    </div>
  )
}
