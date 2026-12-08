import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureNode,
  ApiArchitectureSchema,
  ApiNodeType,
} from '../types/architectureApi'
import type {
  AgentNodeKind,
  TopologyEdgeSpec,
  TopologyNodeData,
  TrustBoundaryId,
} from '../types/commandCenter'

export interface MappedTrustZone {
  id: string
  data: { label: string; zoneCode: string; accent: 'cyan' | 'blue' | 'violet' }
  position: { x: number; y: number }
  style: { width: number; height: number }
}

export interface MappedNodeLayout {
  parentId: string
  position: { x: number; y: number }
  data: TopologyNodeData
}

export interface MappedTopologyGraph {
  trustZones: MappedTrustZone[]
  nodes: MappedNodeLayout[]
  edges: TopologyEdgeSpec[]
}

const NODE_KIND_MAP: Record<ApiNodeType, AgentNodeKind> = {
  orchestrator: 'orchestrator',
  agent: 'agent',
  llm: 'llm',
  api: 'gateway',
  database: 'database',
  vector_database: 'vector',
  external_tool: 'tools',
  memory: 'memory',
}

function classifyTrustBoundary(node: ApiArchitectureNode): {
  boundary: TrustBoundaryId
  zoneId: string
  zoneLabel: string
} {
  const zoneMeta =
    typeof node.metadata?.zone === 'string' ? node.metadata.zone.toLowerCase() : ''

  if (
    zoneMeta.includes('tz-01') ||
    zoneMeta.includes('control') ||
    zoneMeta.includes('ingress') ||
    node.type === 'api' ||
    node.type === 'orchestrator' ||
    node.type === 'llm'
  ) {
    return {
      boundary: 'control-plane',
      zoneId: 'zone-control-plane',
      zoneLabel: 'Control Plane & Ingress (TZ-01)',
    }
  }

  if (
    zoneMeta.includes('tz-02') ||
    zoneMeta.includes('agent') ||
    node.type === 'agent'
  ) {
    return {
      boundary: 'agent-mesh',
      zoneId: 'zone-agent-mesh',
      zoneLabel: 'Autonomous Agent Mesh (TZ-02)',
    }
  }

  return {
    boundary: 'data-egress',
    zoneId: 'zone-data-egress',
    zoneLabel: 'Data Stores & External Egress (TZ-03)',
  }
}

export function mapBackendArchitectureToTopology(
  architecture: ApiArchitectureSchema,
  analysis: ApiArchitectureAnalysisResponse | null,
): MappedTopologyGraph {
  const componentById = new Map(
    (analysis?.component_analysis ?? []).map((c) => [c.id, c]),
  )
  const blastById = new Map(
    (analysis?.blast_radius_results ?? []).map((b) => [b.component_id, b]),
  )
  const nodeMap = new Map(architecture.nodes.map((n) => [n.id, n]))

  const buckets: Record<TrustBoundaryId, ApiArchitectureNode[]> = {
    'control-plane': [],
    'agent-mesh': [],
    'data-egress': [],
  }

  for (const node of architecture.nodes) {
    const { boundary } = classifyTrustBoundary(node)
    buckets[boundary].push(node)
  }

  const maxRows = Math.max(
    buckets['control-plane'].length,
    buckets['agent-mesh'].length,
    buckets['data-egress'].length,
    2,
  )
  const zoneHeight = Math.max(400, 74 + maxRows * 116)

  const trustZones: MappedTrustZone[] = [
    {
      id: 'zone-control-plane',
      data: {
        label: 'CONTROL PLANE & INGRESS',
        zoneCode: 'TZ-01 · GATEWAY / PLANNER / LLM',
        accent: 'cyan',
      },
      position: { x: 16, y: 16 },
      style: { width: 260, height: zoneHeight },
    },
    {
      id: 'zone-agent-mesh',
      data: {
        label: 'AUTONOMOUS AGENT MESH',
        zoneCode: 'TZ-02 · SANDBOXED AGENTS',
        accent: 'blue',
      },
      position: { x: 334, y: 16 },
      style: { width: 300, height: zoneHeight },
    },
    {
      id: 'zone-data-egress',
      data: {
        label: 'DATA STORES & EGRESS ZONE',
        zoneCode: 'TZ-03 · STORES / EXTERNAL TOOLS',
        accent: 'violet',
      },
      position: { x: 692, y: 16 },
      style: { width: 266, height: zoneHeight },
    },
  ]

  const zoneCenterX: Record<TrustBoundaryId, number> = {
    'control-plane': 31,
    'agent-mesh': 51,
    'data-egress': 34,
  }

  const nodes: MappedNodeLayout[] = []

  ;(['control-plane', 'agent-mesh', 'data-egress'] as const).forEach((boundary) => {
    const list = buckets[boundary]
    const zoneId =
      boundary === 'control-plane'
        ? 'zone-control-plane'
        : boundary === 'agent-mesh'
          ? 'zone-agent-mesh'
          : 'zone-data-egress'

    const usableHeight = zoneHeight - 76
    const stepY = usableHeight / Math.max(1, list.length)

    list.forEach((node, idx) => {
      const comp = componentById.get(node.id)
      const blast = blastById.get(node.id)
      const { zoneLabel } = classifyTrustBoundary(node)

      const criticality = comp?.criticality_indicator ?? null
      const status: TopologyNodeData['status'] =
        criticality === 'critical'
          ? 'SUSPICIOUS'
          : criticality === 'high' || comp?.is_single_point_of_failure
            ? 'ELEVATED'
            : 'NOMINAL'

      const y = Math.round(56 + idx * stepY + Math.max(0, (stepY - 96) / 2))

      nodes.push({
        parentId: zoneId,
        position: { x: zoneCenterX[boundary], y },
        data: {
          id: node.id,
          label: node.name,
          codeName: `${node.type.toUpperCase()} · ${node.trust_level.toUpperCase()}`,
          kind: NODE_KIND_MAP[node.type] ?? 'agent',
          rawType: node.type,
          trustLevel: node.trust_level,
          trustBoundary: boundary,
          trustBoundaryLabel: zoneLabel,
          status,
          provenance: analysis ? 'COMPUTED' : 'NOT RUN',
          blastRadiusScore: blast ? blast.structural_blast_radius_score : null,
          downstreamCount: comp ? comp.downstream_component_count : null,
          criticalityIndicator: criticality,
          isSinglePointOfFailure: comp?.is_single_point_of_failure ?? false,
          directDependencies: comp?.direct_dependencies ?? [],
          upstreamDependencies: comp?.upstream_dependencies ?? [],
          downstreamDependencies: comp?.downstream_dependencies ?? [],
          reachableSensitiveDestinations:
            comp?.reachable_sensitive_destinations ?? [],
          permissions: node.permissions,
          metadata: node.metadata,
        },
      })
    })
  })

  const edges: TopologyEdgeSpec[] = architecture.edges.map((edge, idx) => {
    const targetNode = nodeMap.get(edge.target)
    const isSensitive =
      edge.data_classification === 'pii' ||
      edge.data_classification === 'secret' ||
      edge.data_classification === 'confidential'
    const reachesExternalOrUntrusted =
      targetNode?.type === 'external_tool' ||
      targetNode?.trust_level === 'untrusted' ||
      targetNode?.trust_level === 'low'

    const pathType: TopologyEdgeSpec['pathType'] =
      isSensitive && (edge.trust_boundary_crossing || reachesExternalOrUntrusted)
        ? 'suspicious'
        : 'normal'

    return {
      id: `edge-${edge.source}-${edge.target}-${idx}`,
      source: edge.source,
      target: edge.target,
      channelLabel: `${edge.relationship.replace(/_/g, ' ')} [${edge.data_classification.toUpperCase()}]`,
      relationship: edge.relationship,
      dataClassification: edge.data_classification,
      trustBoundaryCrossing: edge.trust_boundary_crossing,
      pathType,
    }
  })

  return { trustZones, nodes, edges }
}
