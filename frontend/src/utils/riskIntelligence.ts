import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiCriticalityIndicator,
  ApiDefenseLayerItem,
  ApiIncidentItemResponse,
  ApiNodeType,
  ApiRiskMatrixEntry,
  ApiRiskMatrixResponse,
  ApiSeverity,
  ApiTrustLevel,
} from '../types/architectureApi'

export interface MappedMatrixEntryDetail {
  entry: ApiRiskMatrixEntry
  impact: number
  likelihood: number
  score: number
}

export interface ComponentRiskRow {
  id: string
  name: string
  type: ApiNodeType
  trustLevel: ApiTrustLevel
  criticality: ApiCriticalityIndicator
  blastScore: number
  reachPercent: number
  isSpof: boolean
  isQuarantined: boolean
  crossesTrustBoundary: boolean
  inDegree: number
  outDegree: number
  downstreamCount: number
  directDependencies: string[]
  directDependents: string[]
  downstreamDependencies: string[]
  reachableSensitiveDestinations: string[]
  permissions: string[]
  metadata: Record<string, unknown>
  matrixScore: number | null
  matrixSeverity: ApiSeverity | null
  matrixImpact: number | null
  matrixLikelihood: number | null
  matrixEntries: MappedMatrixEntryDetail[]
  linkedIncidents: ApiIncidentItemResponse[]
  activeIncidentCount: number
  coveringLayers: ApiDefenseLayerItem[]
  impactDrivers: string[]
  likelihoodDrivers: string[]
  severityExplanation: string
}

export type RiskSortField =
  | 'matrixScore'
  | 'blastScore'
  | 'criticality'
  | 'activeIncidentCount'
  | 'downstreamCount'
  | 'name'

export interface ComponentRiskFilterState {
  search: string
  severity: ApiSeverity | 'ALL' | 'UNMAPPED'
  spofOnly: boolean
  activeIncidentsOnly: boolean
  quarantinedOnly: boolean
  matrixCell: { impact: number; likelihood: number } | null
}

export const DEFAULT_RISK_FILTERS: ComponentRiskFilterState = {
  search: '',
  severity: 'ALL',
  spofOnly: false,
  activeIncidentsOnly: false,
  quarantinedOnly: false,
  matrixCell: null,
}

export interface IncidentTriageFilterState {
  search: string
  severity: ApiSeverity | 'ALL'
  status: ApiIncidentItemResponse['status'] | 'ALL'
  sourceType: ApiIncidentItemResponse['source_type'] | 'ALL'
}

export const DEFAULT_INCIDENT_FILTERS: IncidentTriageFilterState = {
  search: '',
  severity: 'ALL',
  status: 'ALL',
  sourceType: 'ALL',
}

const SEVERITY_RANK: Record<ApiSeverity, number> = {
  CRITICAL: 4,
  HIGH: 3,
  MEDIUM: 2,
  LOW: 1,
}

const CRITICALITY_RANK: Record<ApiCriticalityIndicator, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
}

function buildRiskExplanations(params: {
  name: string
  trustLevel: ApiTrustLevel
  blastScore: number
  reachPercent: number
  isSpof: boolean
  isQuarantined: boolean
  crossesTrustBoundary: boolean
  sensitiveDestCount: number
  topMatrixEntry: MappedMatrixEntryDetail | null
}): {
  impactDrivers: string[]
  likelihoodDrivers: string[]
  severityExplanation: string
} {
  const {
    trustLevel,
    blastScore,
    reachPercent,
    isSpof,
    isQuarantined,
    crossesTrustBoundary,
    sensitiveDestCount,
    topMatrixEntry,
  } = params

  const impactDrivers: string[] = []
  const likelihoodDrivers: string[] = []

  if (isQuarantined) {
    impactDrivers.push('Component is currently QUARANTINED (edges severed in active workspace).')
    likelihoodDrivers.push('Isolated nodes are excluded from active structural risk-matrix mappings.')
  } else {
    impactDrivers.push(
      `Structural blast radius score is ${blastScore} (${reachPercent}% architecture reach).`,
    )
    if (sensitiveDestCount >= 2) {
      impactDrivers.push(
        `Reaches ${sensitiveDestCount} sensitive destinations (+1 Impact modifier when >= 2).`,
      )
    } else if (sensitiveDestCount === 1) {
      impactDrivers.push('Reaches 1 sensitive destination downstream.')
    }

    if (trustLevel === 'untrusted' || trustLevel === 'low' || trustLevel === 'medium') {
      likelihoodDrivers.push(
        `Trust level '${trustLevel}' increases likelihood tier (+1 structural exposure factor).`,
      )
    } else {
      likelihoodDrivers.push(
        `Higher trust tier ('${trustLevel}') requires elevated ingress or SPOF/crossing exposure.`,
      )
    }

    if (isSpof) {
      likelihoodDrivers.push(
        'Identified by NetworkX as a Single Point of Failure (SPOF), raising likelihood (+1).',
      )
    }
    if (crossesTrustBoundary) {
      likelihoodDrivers.push(
        'Participates in trust-boundary crossing paths, elevating traversal likelihood (+1).',
      )
    }
  }

  if (topMatrixEntry) {
    const { entry, impact, likelihood, score } = topMatrixEntry
    if (entry.id.startsWith('XING-')) {
      impactDrivers.push(`Boundary crossing driver: ${entry.title} (mapped at Impact I${impact}).`)
      likelihoodDrivers.push(
        `Crossing exposure status '${entry.status}' mapped at Likelihood L${likelihood}.`,
      )
    } else if (!entry.id.startsWith('STRUCT-')) {
      impactDrivers.push(
        `Linked active incident '${entry.id}' (${entry.severity}) mapped at Impact I${impact}.`,
      )
      likelihoodDrivers.push(
        `Incident status '${entry.status}' mapped at Likelihood L${likelihood}.`,
      )
    }
    return {
      impactDrivers,
      likelihoodDrivers,
      severityExplanation: `Peak mapped Risk Matrix coordinate I${impact} × L${likelihood} = ${score} (${entry.severity}: >=15 CRITICAL, >=10 HIGH, >=6 MEDIUM, <6 LOW) driven by '${entry.title}'.`,
    }
  }

  return {
    impactDrivers,
    likelihoodDrivers,
    severityExplanation: isQuarantined
      ? 'Excluded from Risk Matrix cells while component quarantine is active.'
      : 'No Risk Matrix coordinate mapped (structural blast < 20.0, non-SPOF, and no unmitigated incident or sensitive egress entry).',
  }
}

export function buildComponentRiskRows(
  architecture: ApiArchitectureSchema | null,
  analysis: ApiArchitectureAnalysisResponse | null,
  riskMatrix: ApiRiskMatrixResponse | null,
  incidents: ApiIncidentItemResponse[],
  defenseLayers: ApiDefenseLayerItem[],
  quarantinedIds: string[],
): ComponentRiskRow[] {
  if (!architecture) return []

  const compMap = new Map((analysis?.component_analysis ?? []).map((c) => [c.id, c]))
  const blastMap = new Map((analysis?.blast_radius_results ?? []).map((b) => [b.component_id, b]))
  const quarantinedSet = new Set(quarantinedIds)

  const matrixByComp = new Map<string, MappedMatrixEntryDetail[]>()
  for (const cell of riskMatrix?.cells ?? []) {
    for (const entry of cell.entries) {
      const list = matrixByComp.get(entry.component_id) ?? []
      list.push({
        entry,
        impact: cell.impact,
        likelihood: cell.likelihood,
        score: cell.score,
      })
      matrixByComp.set(entry.component_id, list)
    }
  }

  return architecture.nodes.map((node) => {
    const comp = compMap.get(node.id)
    const blast = blastMap.get(node.id)
    const isQuarantined = quarantinedSet.has(node.id)
    const blastScore = blast?.structural_blast_radius_score ?? 0
    const reachPercent = blast?.architecture_reach_percent ?? 0
    const isSpof = comp?.is_single_point_of_failure ?? false
    const crossesTrustBoundary = blast?.crosses_trust_boundary ?? false
    const criticality: ApiCriticalityIndicator = comp?.criticality_indicator ?? 'low'

    const entries = [...(matrixByComp.get(node.id) ?? [])].sort(
      (a, b) => b.score - a.score || SEVERITY_RANK[b.entry.severity] - SEVERITY_RANK[a.entry.severity],
    )
    const topEntry = entries[0] ?? null

    const linkedIncidents = incidents.filter((inc) => inc.affected_node_id === node.id)
    const activeIncidentCount = linkedIncidents.filter((inc) => inc.status !== 'MITIGATED').length
    const coveringLayers = defenseLayers.filter((layer) =>
      layer.evaluated_components.includes(node.id),
    )

    const { impactDrivers, likelihoodDrivers, severityExplanation } = buildRiskExplanations({
      name: node.name,
      trustLevel: node.trust_level,
      blastScore,
      reachPercent,
      isSpof,
      isQuarantined,
      crossesTrustBoundary,
      sensitiveDestCount: comp?.reachable_sensitive_destinations.length ?? 0,
      topMatrixEntry: topEntry,
    })

    return {
      id: node.id,
      name: node.name,
      type: node.type,
      trustLevel: node.trust_level,
      criticality,
      blastScore,
      reachPercent,
      isSpof,
      isQuarantined,
      crossesTrustBoundary,
      inDegree: comp?.in_degree ?? 0,
      outDegree: comp?.out_degree ?? 0,
      downstreamCount: comp?.downstream_component_count ?? 0,
      directDependencies: comp?.direct_dependencies ?? [],
      directDependents: comp?.direct_dependents ?? [],
      downstreamDependencies: comp?.downstream_dependencies ?? [],
      reachableSensitiveDestinations: comp?.reachable_sensitive_destinations ?? [],
      permissions: node.permissions,
      metadata: node.metadata,
      matrixScore: topEntry ? topEntry.score : null,
      matrixSeverity: topEntry ? topEntry.entry.severity : null,
      matrixImpact: topEntry ? topEntry.impact : null,
      matrixLikelihood: topEntry ? topEntry.likelihood : null,
      matrixEntries: entries,
      linkedIncidents,
      activeIncidentCount,
      coveringLayers,
      impactDrivers,
      likelihoodDrivers,
      severityExplanation,
    }
  })
}

export function filterAndSortComponentRisks(
  rows: ComponentRiskRow[],
  filters: ComponentRiskFilterState,
  sortField: RiskSortField,
  sortDirection: 'asc' | 'desc',
): ComponentRiskRow[] {
  const q = filters.search.trim().toLowerCase()

  const filtered = rows.filter((row) => {
    if (q) {
      const hay = [
        row.id,
        row.name,
        row.type,
        row.trustLevel,
        ...row.matrixEntries.map((m) => `${m.entry.title} ${m.entry.status}`),
      ]
        .join(' ')
        .toLowerCase()
      if (!hay.includes(q)) return false
    }

    if (filters.severity === 'UNMAPPED') {
      if (row.matrixSeverity !== null) return false
    } else if (filters.severity !== 'ALL') {
      if (row.matrixSeverity !== filters.severity) return false
    }

    if (filters.spofOnly && !row.isSpof) return false
    if (filters.activeIncidentsOnly && row.activeIncidentCount === 0) return false
    if (filters.quarantinedOnly && !row.isQuarantined) return false

    if (filters.matrixCell) {
      const matchesCell = row.matrixEntries.some(
        (m) =>
          m.impact === filters.matrixCell?.impact &&
          m.likelihood === filters.matrixCell?.likelihood,
      )
      if (!matchesCell) return false
    }

    return true
  })

  const mult = sortDirection === 'asc' ? 1 : -1
  return [...filtered].sort((a, b) => {
    if (sortField === 'name') {
      return a.name.localeCompare(b.name) * mult
    }
    if (sortField === 'matrixScore') {
      const diff = (a.matrixScore ?? -1) - (b.matrixScore ?? -1)
      return (diff !== 0 ? diff : a.blastScore - b.blastScore) * mult
    }
    if (sortField === 'blastScore') {
      return (a.blastScore - b.blastScore) * mult
    }
    if (sortField === 'criticality') {
      const diff = CRITICALITY_RANK[a.criticality] - CRITICALITY_RANK[b.criticality]
      return (diff !== 0 ? diff : a.blastScore - b.blastScore) * mult
    }
    if (sortField === 'activeIncidentCount') {
      const diff = a.activeIncidentCount - b.activeIncidentCount
      return (diff !== 0 ? diff : (a.matrixScore ?? -1) - (b.matrixScore ?? -1)) * mult
    }
    return (a.downstreamCount - b.downstreamCount) * mult
  })
}

export function filterIncidentsForTriage(
  incidents: ApiIncidentItemResponse[],
  filters: IncidentTriageFilterState,
): ApiIncidentItemResponse[] {
  const q = filters.search.trim().toLowerCase()
  return incidents.filter((inc) => {
    if (q) {
      const hay = [
        inc.id,
        inc.title,
        inc.affected_component,
        inc.affected_node_id,
        inc.vector,
        inc.severity,
        inc.status,
      ]
        .join(' ')
        .toLowerCase()
      if (!hay.includes(q)) return false
    }
    if (filters.severity !== 'ALL' && inc.severity !== filters.severity) return false
    if (filters.status !== 'ALL' && inc.status !== filters.status) return false
    if (filters.sourceType !== 'ALL' && inc.source_type !== filters.sourceType) return false
    return true
  })
}
