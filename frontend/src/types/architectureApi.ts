export type ApiNodeType =
  | 'orchestrator'
  | 'agent'
  | 'llm'
  | 'api'
  | 'database'
  | 'vector_database'
  | 'external_tool'
  | 'memory'

export type ApiTrustLevel = 'untrusted' | 'low' | 'medium' | 'high' | 'privileged'

export type ApiDataClassification =
  | 'public'
  | 'internal'
  | 'confidential'
  | 'pii'
  | 'secret'

export type ApiCriticalityIndicator = 'critical' | 'high' | 'medium' | 'low'

export type DataProvenance = 'COMPUTED' | 'SIMULATED' | 'DEMO DATA' | 'NOT RUN'

export interface ApiArchitectureNode {
  id: string
  name: string
  type: ApiNodeType
  trust_level: ApiTrustLevel
  permissions: string[]
  metadata: Record<string, unknown>
}

export interface ApiArchitectureEdge {
  source: string
  target: string
  relationship: string
  data_classification: ApiDataClassification
  trust_boundary_crossing: boolean
}

export interface ApiArchitectureSchema {
  architecture_id: string
  name: string
  version: string
  description: string
  nodes: ApiArchitectureNode[]
  edges: ApiArchitectureEdge[]
}

export interface ApiHealthResponse {
  status: 'ok'
  service: string
  version: string
  graph_engine: string
}

export interface ApiValidationResponse {
  valid: boolean
  architecture_id: string
  architecture_name: string
  node_count: number
  edge_count: number
  warnings: string[]
  message: string
}

export interface ApiComponentAnalysis {
  id: string
  name: string
  type: ApiNodeType
  trust_level: ApiTrustLevel
  in_degree: number
  out_degree: number
  direct_dependencies: string[]
  direct_dependents: string[]
  upstream_dependencies: string[]
  downstream_dependencies: string[]
  downstream_component_count: number
  reachable_sensitive_destinations: string[]
  is_single_point_of_failure: boolean
  criticality_indicator: ApiCriticalityIndicator
}

export interface ApiBlastRadiusResult {
  component_id: string
  component_name: string
  component_type: ApiNodeType
  downstream_component_count: number
  downstream_components: string[]
  architecture_reach_percent: number
  reachable_sensitive_destinations: string[]
  crosses_trust_boundary: boolean
  structural_blast_radius_score: number
}

export interface ApiTrustBoundaryCrossing {
  source: string
  source_name: string
  source_trust_level: ApiTrustLevel
  target: string
  target_name: string
  target_trust_level: ApiTrustLevel
  relationship: string
  data_classification: ApiDataClassification
  declared_crossing: boolean
  inferred_trust_delta: boolean
  crossing_direction:
    | 'privilege_escalation'
    | 'downward_delegation'
    | 'peer_zone_crossing'
}

export interface ApiSensitiveDataFlowPath {
  path: string[]
  path_names: string[]
  classifications: ApiDataClassification[]
  highest_classification: ApiDataClassification
  crosses_trust_boundary: boolean
  reaches_external_or_low_trust: boolean
}

export interface ApiReachabilitySummary {
  entry_nodes: string[]
  sink_nodes: string[]
  is_weakly_connected: boolean
  has_cycles: boolean
  connected_components_count: intOrNumber
  reachable_from_entries: Record<string, string[]>
}

type intOrNumber = number

export interface ApiArchitectureSummary {
  architecture_id: string
  name: string
  version: string
  description: string
  node_types_distribution: Record<string, number>
  classification_distribution: Record<string, number>
  trust_boundary_crossing_count: number
  sensitive_flow_path_count: number
  single_point_of_failure_count: number
  max_blast_radius_score: number
}

export interface ApiArchitectureAnalysisResponse {
  analysis_scope: string
  architecture_summary: ApiArchitectureSummary
  node_count: number
  edge_count: number
  component_analysis: ApiComponentAnalysis[]
  critical_components: string[]
  single_points_of_failure: string[]
  reachability_summary: ApiReachabilitySummary
  blast_radius_results: ApiBlastRadiusResult[]
  trust_boundary_crossings: ApiTrustBoundaryCrossing[]
  sensitive_data_flow_paths: ApiSensitiveDataFlowPath[]
  analysis_warnings: string[]
}
