import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiCascadeComponentImpact,
  ApiSimulationScenarioSpec,
  ApiWhatIfSimulationResponse,
} from '../types/architectureApi'
import type { TopologyEdgeSpec } from '../types/commandCenter'
import { mapBackendArchitectureToTopology, type MappedTopologyGraph } from './topologyMapper'

export interface WhatIfHistoryEntry {
  runNumber: number
  simulation: ApiWhatIfSimulationResponse
  resolvedTargetLabel: string
  mitigationContext: string | null
}

export interface WhatIfRunComparison {
  resilienceScoreDiff: number
  maxBlastDiff: number
  targetBlastDiff: number
  privacyDeltaDiff: number
  cascadingCountDiff: number
  removedAffectedIds: string[]
  addedAffectedIds: string[]
  sharedAffectedIds: string[]
}

export function resolveSimulationTargetLabel(
  simulation: ApiWhatIfSimulationResponse,
  architecture: ApiArchitectureSchema | null,
): string {
  const matchingNode = architecture?.nodes.find(
    (n) => n.id === simulation.scenario.target_node_id,
  )
  return matchingNode?.name ?? simulation.scenario.target_node_label
}

export function describeScenarioMechanics(
  category: ApiSimulationScenarioSpec['category'],
): string {
  switch (category) {
    case 'egress_breach':
      return 'Models target node trust downgrade to untrusted and evaluates covert secret-classified egress channels to active external tools, plus multi-hop downstream cascade propagation.'
    case 'privilege_escalation':
      return 'Models target node privilege abuse with counterfactual direct PII-classified access to sensitive databases and external tools, evaluating trust-boundary exposure and downstream blast radius.'
    case 'memory_poisoning':
      return 'Models tainted context/embedding propagation from the target component across active agent and LLM nodes, checking sanitization controls and downstream impact.'
    case 'compromise':
      return 'Models full component compromise (untrusted state) with tainted propagation across downstream agent/LLM pathways and calculates stress on defense layers.'
  }
}

export function buildWhatIfBlastGraph(
  architecture: ApiArchitectureSchema | null,
  analysis: ApiArchitectureAnalysisResponse | null,
  activeSimulation: ApiWhatIfSimulationResponse | null,
  previewTargetNodeId: string | null,
  quarantinedIds: readonly string[],
): MappedTopologyGraph {
  if (!architecture) {
    return { trustZones: [], nodes: [], edges: [] }
  }

  const base = mapBackendArchitectureToTopology(architecture, analysis)

  if (!activeSimulation) {
    if (!previewTargetNodeId) {
      return base
    }
    return {
      trustZones: base.trustZones,
      nodes: base.nodes.map((node) => ({
        ...node,
        data: {
          ...node.data,
          simulationRole:
            node.data.id === previewTargetNodeId ? 'preview-target' : 'unaffected',
        },
      })),
      edges: base.edges,
    }
  }

  const impacts = activeSimulation.cascade_impacts ?? []
  const impactById = new Map<string, ApiCascadeComponentImpact>(
    impacts.map((item) => [item.node_id, item]),
  )
  const targetId = activeSimulation.scenario.target_node_id

  const traversedEdgePairs = new Set<string>()
  for (const impact of impacts) {
    const path = impact.propagation_path
    for (let i = 0; i < path.length - 1; i += 1) {
      const src = path[i]
      const dst = path[i + 1]
      if (src && dst) {
        traversedEdgePairs.add(`${src}->${dst}`)
      }
    }
  }

  const nodes = base.nodes.map((item) => {
    const id = item.data.id
    const impact = impactById.get(id)
    const isQuarantined = quarantinedIds.includes(id)

    if (impact?.consequence_type === 'CONTAINED_BY_CONTROL' || isQuarantined) {
      return {
        ...item,
        data: {
          ...item.data,
          simulationRole: 'contained' as const,
          simulationHop: impact?.hop_distance ?? (id === targetId ? 0 : null),
          simulationScore: impact?.propagated_impact_score ?? 0,
          simulationConsequence: impact?.consequence_type ?? 'CONTAINED_BY_CONTROL',
        },
      }
    }

    if (id === targetId) {
      return {
        ...item,
        data: {
          ...item.data,
          simulationRole: 'target' as const,
          simulationHop: 0,
          simulationScore: impact?.propagated_impact_score ?? 100,
          simulationConsequence: impact?.consequence_type ?? 'DIRECT_COMPROMISE',
        },
      }
    }

    if (impact && impact.propagated_impact_score > 0) {
      return {
        ...item,
        data: {
          ...item.data,
          simulationRole: 'cascade' as const,
          simulationHop: impact.hop_distance,
          simulationScore: impact.propagated_impact_score,
          simulationConsequence: impact.consequence_type,
        },
      }
    }

    return {
      ...item,
      data: {
        ...item.data,
        simulationRole: 'unaffected' as const,
        simulationHop: null,
        simulationScore: null,
        simulationConsequence: null,
      },
    }
  })

  const existingPairs = new Set<string>()
  const edges: TopologyEdgeSpec[] = base.edges.map((edge) => {
    const pairKey = `${edge.source}->${edge.target}`
    existingPairs.add(pairKey)
    const inCascade = traversedEdgePairs.has(pairKey)
    return {
      ...edge,
      pathType: inCascade ? 'suspicious' : edge.pathType,
      isSimulatedPropagation: inCascade,
      isDimmed: traversedEdgePairs.size > 0 && !inCascade,
    }
  })

  for (const pairKey of traversedEdgePairs) {
    if (existingPairs.has(pairKey)) continue
    const [source, target] = pairKey.split('->')
    if (!source || !target) continue
    edges.push({
      id: `sim-edge-${source}-${target}`,
      source,
      target,
      channelLabel: 'SIMULATED CASCADE PATH',
      relationship: 'counterfactual_propagation',
      dataClassification: 'secret',
      trustBoundaryCrossing: true,
      pathType: 'suspicious',
      isSimulatedPropagation: true,
      isSimulatedChannel: true,
    })
  }

  return {
    trustZones: base.trustZones,
    nodes,
    edges,
  }
}

export function getAffectedNodeIds(sim: ApiWhatIfSimulationResponse): string[] {
  const fromImpacts = (sim.cascade_impacts ?? [])
    .filter((item) => item.propagated_impact_score > 0)
    .map((item) => item.node_id)
  if (fromImpacts.length > 0) {
    return fromImpacts
  }
  return sim.explanation?.affected_components ?? []
}

export function compareWhatIfRuns(
  baselineRun: ApiWhatIfSimulationResponse,
  comparisonRun: ApiWhatIfSimulationResponse,
): WhatIfRunComparison {
  const baseAffected = new Set(getAffectedNodeIds(baselineRun))
  const compAffected = new Set(getAffectedNodeIds(comparisonRun))

  const removedAffectedIds = Array.from(baseAffected).filter((id) => !compAffected.has(id))
  const addedAffectedIds = Array.from(compAffected).filter((id) => !baseAffected.has(id))
  const sharedAffectedIds = Array.from(baseAffected).filter((id) => compAffected.has(id))

  const baseCascading =
    baselineRun.delta.cascading_affected_count ??
    (baselineRun.cascade_impacts?.filter((c) => c.hop_distance >= 1 && c.propagated_impact_score >= 25).length ??
      0)
  const compCascading =
    comparisonRun.delta.cascading_affected_count ??
    (comparisonRun.cascade_impacts?.filter((c) => c.hop_distance >= 1 && c.propagated_impact_score >= 25).length ??
      0)

  return {
    resilienceScoreDiff: Number(
      (
        comparisonRun.delta.counterfactual_resilience_score -
        baselineRun.delta.counterfactual_resilience_score
      ).toFixed(1),
    ),
    maxBlastDiff: Number(
      (
        comparisonRun.delta.counterfactual_max_blast_radius -
        baselineRun.delta.counterfactual_max_blast_radius
      ).toFixed(1),
    ),
    targetBlastDiff: Number(
      (
        (comparisonRun.delta.counterfactual_target_blast_radius ?? 0) -
        (baselineRun.delta.counterfactual_target_blast_radius ?? 0)
      ).toFixed(1),
    ),
    privacyDeltaDiff: Number(
      (
        comparisonRun.delta.privacy_exposure_delta -
        baselineRun.delta.privacy_exposure_delta
      ).toFixed(1),
    ),
    cascadingCountDiff: compCascading - baseCascading,
    removedAffectedIds,
    addedAffectedIds,
    sharedAffectedIds,
  }
}
