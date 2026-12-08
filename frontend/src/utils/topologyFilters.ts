import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiNodeType,
  ApiTrustBoundaryCrossing,
  ApiTrustLevel,
} from '../types/architectureApi'
import type { TopologyEdgeSpec } from '../types/commandCenter'
import type { MappedNodeLayout, MappedTopologyGraph } from './topologyMapper'

export interface TopologyFilterState {
  search: string
  nodeType: ApiNodeType | 'ALL'
  trustLevel: ApiTrustLevel | 'ALL'
  sensitiveOnly: boolean
  spofOnly: boolean
  isolatedOnly: boolean
  quarantinedOnly: boolean
}

export const DEFAULT_TOPOLOGY_FILTERS: TopologyFilterState = {
  search: '',
  nodeType: 'ALL',
  trustLevel: 'ALL',
  sensitiveOnly: false,
  spofOnly: false,
  isolatedOnly: false,
  quarantinedOnly: false,
}

export interface FilteredTopologyResult {
  nodes: MappedNodeLayout[]
  edges: TopologyEdgeSpec[]
  isolatedNodeIds: Set<string>
  summary: {
    totalNodes: number
    visibleNodes: number
    totalEdges: number
    visibleEdges: number
    boundaryCrossings: number
    sensitiveEdges: number
    spofCount: number
    isolatedCount: number
    quarantinedCount: number
  }
}

export function isSensitiveOrCrossingEdge(edge: TopologyEdgeSpec): boolean {
  return (
    edge.pathType === 'suspicious' ||
    edge.trustBoundaryCrossing ||
    edge.dataClassification === 'pii' ||
    edge.dataClassification === 'secret' ||
    edge.dataClassification === 'confidential'
  )
}

export function filterTopologyGraph(
  mapped: MappedTopologyGraph,
  architecture: ApiArchitectureSchema | null,
  analysis: ApiArchitectureAnalysisResponse | null,
  quarantinedIds: readonly string[],
  filters: TopologyFilterState,
): FilteredTopologyResult {
  const degreeMap = new Map<string, { inDeg: number; outDeg: number }>()
  for (const node of mapped.nodes) {
    degreeMap.set(node.data.id, { inDeg: 0, outDeg: 0 })
  }
  for (const edge of architecture?.edges ?? []) {
    if (quarantinedIds.includes(edge.source) || quarantinedIds.includes(edge.target)) {
      continue
    }
    const src = degreeMap.get(edge.source)
    if (src) src.outDeg += 1
    const dst = degreeMap.get(edge.target)
    if (dst) dst.inDeg += 1
  }

  const isolatedNodeIds = new Set<string>()
  for (const node of mapped.nodes) {
    const deg = degreeMap.get(node.data.id)
    const isQuarantined = quarantinedIds.includes(node.data.id)
    if (isQuarantined || (deg && deg.inDeg === 0 && deg.outDeg === 0)) {
      isolatedNodeIds.add(node.data.id)
    }
  }

  const query = filters.search.trim().toLowerCase()
  const filteredNodes = mapped.nodes.filter((item) => {
    const d = item.data
    const isQuarantined = quarantinedIds.includes(d.id)
    const isIsolated = isolatedNodeIds.has(d.id)

    if (query) {
      const hay = [
        d.id,
        d.label,
        d.rawType ?? d.kind,
        d.trustLevel,
        ...d.permissions,
      ]
        .join(' ')
        .toLowerCase()
      if (!hay.includes(query)) {
        return false
      }
    }
    if (filters.nodeType !== 'ALL' && d.rawType !== filters.nodeType) {
      return false
    }
    if (filters.trustLevel !== 'ALL' && d.trustLevel !== filters.trustLevel) {
      return false
    }
    if (filters.spofOnly && !d.isSinglePointOfFailure) {
      return false
    }
    if (filters.isolatedOnly && !isIsolated) {
      return false
    }
    if (filters.quarantinedOnly && !isQuarantined) {
      return false
    }
    return true
  })

  const visibleNodeIds = new Set(filteredNodes.map((n) => n.data.id))
  const filteredEdges = mapped.edges.filter((edge) => {
    if (!visibleNodeIds.has(edge.source) || !visibleNodeIds.has(edge.target)) {
      return false
    }
    if (filters.sensitiveOnly && !isSensitiveOrCrossingEdge(edge)) {
      return false
    }
    return true
  })

  const sensitiveEdges = mapped.edges.filter((e) => isSensitiveOrCrossingEdge(e)).length
  const spofCount =
    analysis?.single_points_of_failure.length ??
    mapped.nodes.filter((n) => n.data.isSinglePointOfFailure).length

  return {
    nodes: filteredNodes,
    edges: filteredEdges,
    isolatedNodeIds,
    summary: {
      totalNodes: mapped.nodes.length,
      visibleNodes: filteredNodes.length,
      totalEdges: mapped.edges.length,
      visibleEdges: filteredEdges.length,
      boundaryCrossings:
        analysis?.trust_boundary_crossings.length ??
        mapped.edges.filter((e) => e.trustBoundaryCrossing).length,
      sensitiveEdges,
      spofCount,
      isolatedCount: isolatedNodeIds.size,
      quarantinedCount: quarantinedIds.length,
    },
  }
}

export function describeCrossingRisk(crossing: ApiTrustBoundaryCrossing): {
  badge: string
  tone: 'critical' | 'violet' | 'cyan'
  explanation: string
} {
  const cls = crossing.data_classification.toUpperCase()
  if (crossing.crossing_direction === 'privilege_escalation') {
    return {
      badge: 'PRIVILEGE ESCALATION',
      tone: 'critical',
      explanation: `Lower-trust component (${crossing.source_trust_level}) invokes a higher-trust target (${crossing.target_trust_level}) carrying ${cls} data via '${crossing.relationship}'. Enforce strict input validation and capability scoping.`,
    }
  }
  if (crossing.crossing_direction === 'downward_delegation') {
    return {
      badge: 'DOWNWARD DELEGATION',
      tone: 'violet',
      explanation: `Higher-trust component (${crossing.source_trust_level}) delegates ${cls} data to a lower-trust component (${crossing.target_trust_level}) via '${crossing.relationship}', expanding sensitive-egress surface.`,
    }
  }
  return {
    badge: 'PEER ZONE CROSSING',
    tone: 'cyan',
    explanation: `Cross-boundary flow between peer trust levels (${crossing.source_trust_level} -> ${crossing.target_trust_level}) carrying ${cls} data via '${crossing.relationship}'.`,
  }
}
