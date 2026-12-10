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

export type DataProvenance =
  | 'OBSERVED'
  | 'COMPUTED'
  | 'SIMULATED'
  | 'NOT RUN'
  | 'DEMO DATA'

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

export type ApiTimeRange = '1H' | '24H' | '7D' | '30D'
export type ApiSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type ApiBackendProvenance =
  | 'COMPUTED'
  | 'SIMULATED'
  | 'OBSERVED'
  | 'NOT RUN'

export interface ApiExplainableFinding {
  finding_id: string
  category: string
  severity: ApiSeverity
  evidence_strength: number
  evidence_strength_label: 'HIGH' | 'MODERATE' | 'LIMITED'
  evidence_note: string
  evidence_formula: string
  data_at_risk: string[]
  origin: string
  affected_components: string[]
  propagation_or_flow_path: string[]
  trust_boundary_exit: string | null
  evidence_items: string[]
  reasoning: string[]
  recommended_mitigations: string[]
  provenance: ApiBackendProvenance
}

export interface ApiWorkspaceSummaryItem {
  id: string
  name: string
  environment: string
  node_count: number
  edge_count: number
  quarantined_count: number
  criticality_max: ApiCriticalityIndicator | null
}

export interface ApiWorkspacesListResponse {
  workspaces: ApiWorkspaceSummaryItem[]
}

export interface ApiWorkspaceArchitectureResponse {
  workspace_id: string
  name: string
  environment: string
  architecture: ApiArchitectureSchema
  quarantined_node_ids: string[]
  effective_analysis: ApiArchitectureAnalysisResponse
  latest_saved_analysis_id: string | null
  latest_saved_at: string | null
}

export interface ApiQuarantineRequest {
  isolated: boolean
  reason?: string
}

export interface ApiResilienceResponse {
  workspace_id: string
  time_range: ApiTimeRange
  overall_score: number
  containment_success: number
  recovery_success: number
  posture_label: 'RESILIENT' | 'ELEVATED GUARD' | 'CONTAINMENT ACTIVE'
  blast_radius_reduction: number
  quarantined_node_count: number
  active_spof_count: number
  provenance: ApiBackendProvenance
  computed_at: string
}

export interface ApiQuarantineResponse {
  workspace_id: string
  node_id: string
  isolated: boolean
  quarantined_node_ids: string[]
  effective_analysis: ApiArchitectureAnalysisResponse
  resilience: ApiResilienceResponse
}

export interface ApiDefenseLayerItem {
  id: string
  name: string
  code: string
  effectiveness: number
  inspected_count: number
  blocked_count: number
  status: 'HARDENED' | 'ENFORCING' | 'STRESSED'
  policy_note: string
  evaluated_components: string[]
  provenance: ApiBackendProvenance
}

export interface ApiDefenseLayersResponse {
  workspace_id: string
  layers: ApiDefenseLayerItem[]
  provenance: ApiBackendProvenance
  computed_at: string
}

export interface ApiDefenseLayerUpdateRequest {
  policy_note: string
}

export interface ApiAttackPressurePoint {
  time: string
  prompt_injection: number
  tool_hijack: number
  shadow_exfil: number
  memory_poisoning: number
}

export interface ApiAttackPressureTotals {
  total_events: number
  total_blocked: number
  block_rate_percent: number
  mean_containment_ms: number
}

export interface ApiAttackPressureResponse {
  workspace_id: string
  time_range: ApiTimeRange
  points: ApiAttackPressurePoint[]
  totals: ApiAttackPressureTotals
  provenance: ApiBackendProvenance
}

export type ApiTelemetryCategory =
  | 'prompt_injection'
  | 'tool_hijack'
  | 'shadow_exfil'
  | 'memory_poisoning'

export interface ApiTelemetryEventRequest {
  category: ApiTelemetryCategory
  blocked: boolean
  containment_ms?: number
  source_node_id?: string | null
  target_node_id?: string | null
  timestamp?: string | null
}

export interface ApiTelemetryEventCreatedResponse {
  event_id: number
  workspace_id: string
  category: string
  blocked: boolean
}

export type ApiIncidentStatus =
  | 'CONTAINED'
  | 'MITIGATED'
  | 'INVESTIGATING'
  | 'SIMULATED'

export interface ApiIncidentItemResponse {
  id: string
  workspace_id: string
  severity: ApiSeverity
  title: string
  affected_component: string
  affected_node_id: string
  status: ApiIncidentStatus
  vector: string
  source_type: 'structural' | 'shadowleak' | 'whatif' | 'telemetry'
  created_at: string
  resolved_at: string | null
}

export interface ApiIncidentsResponse {
  workspace_id: string
  incidents: ApiIncidentItemResponse[]
  provenance: ApiBackendProvenance
}

export interface ApiIncidentStatusUpdateRequest {
  status: 'CONTAINED' | 'MITIGATED' | 'INVESTIGATING'
}

export interface ApiRiskMatrixEntry {
  id: string
  title: string
  component: string
  component_id: string
  severity: ApiSeverity
  status: string
}

export interface ApiRiskCellResponse {
  likelihood: number
  impact: number
  count: number
  score: number
  entries: ApiRiskMatrixEntry[]
}

export interface ApiRiskMatrixResponse {
  workspace_id: string
  cells: ApiRiskCellResponse[]
  total_risks: number
  provenance: ApiBackendProvenance
  computed_at: string
}

export interface ApiShadowLeakVector {
  id: string
  channel: string
  source_agent: string
  path: string[]
  leak_risk_percent: number
  pii_classes: string[]
  highest_classification: ApiDataClassification
  reaches_external: boolean
  status: 'FLAGGED' | 'GUARDED' | 'MASKED'
  bridge_type?: 'directed_flow' | 'read_then_exfiltrate' | 'ingress_context'
  unprotected_hops?: string[]
  mitigation_summary?: string | null
  explanation?: ApiExplainableFinding | null
}

export interface ApiShadowLeakScanResponse {
  scan_id: string
  workspace_id: string
  overall_exposure_percent: number
  flagged_count: number
  vectors: ApiShadowLeakVector[]
  provenance: ApiBackendProvenance
  scanned_at: string
  persisted?: boolean
  findings?: ApiExplainableFinding[]
  suppressed_redundant_count?: number
  analysis_scope_note?: string
}

export interface ApiSimulationScenarioSpec {
  id: string
  code: string
  name: string
  category:
    | 'compromise'
    | 'privilege_escalation'
    | 'memory_poisoning'
    | 'egress_breach'
  target_node_id: string
  target_node_label: string
  summary: string
  expected_impact: string
  affected_layer_id: string
}

export interface ApiWhatIfScenariosResponse {
  workspace_id: string
  scenarios: ApiSimulationScenarioSpec[]
}

export interface ApiWhatIfRunRequest {
  scenario_id?: string | null
  target_node_id?: string | null
}

export interface ApiCascadeComponentImpact {
  node_id: string
  node_name: string
  node_type: string
  hop_distance: number
  propagated_impact_score: number
  consequence_type:
    | 'DIRECT_COMPROMISE'
    | 'SENSITIVE_DATA_EXPOSURE'
    | 'DOWNSTREAM_DEGRADATION'
    | 'CONTAINED_BY_CONTROL'
  attenuating_controls: string[]
  propagation_path: string[]
}

export interface ApiDefenseLayerStressDetail {
  layer_id: string
  layer_name: string
  stress_penalty: number
  stressed_effectiveness: number
  reason: string
}

export interface ApiMitigationRecommendation {
  rank: number
  action: string
  target_component: string
  estimated_resilience_gain: number
  estimated_exposure_reduction: number
  rationale: string
}

export interface ApiWhatIfDelta {
  baseline_max_blast_radius: number
  counterfactual_max_blast_radius: number
  blast_radius_delta: number
  baseline_resilience_score: number
  counterfactual_resilience_score: number
  resilience_delta: number
  containment_delta: number
  recovery_delta: number
  privacy_exposure_delta: number
  newly_critical_components: string[]
  newly_exposed_sensitive_paths: string[]
  affected_layer_id: string
  baseline_target_blast_radius?: number
  counterfactual_target_blast_radius?: number
  target_blast_radius_delta?: number
  baseline_mean_blast_radius?: number
  counterfactual_mean_blast_radius?: number
  mean_blast_radius_delta?: number
  cascading_affected_count?: number
  exposed_trust_boundaries_count?: number
}

export interface ApiWhatIfSimulationResponse {
  simulation_id: string
  workspace_id: string
  scenario: ApiSimulationScenarioSpec
  delta: ApiWhatIfDelta
  baseline_node_count: number
  counterfactual_critical_components: string[]
  counterfactual_spofs: string[]
  quarantined_nodes_applied: string[]
  provenance: 'SIMULATED'
  executed_at: string
  cascade_formula?: string
  cascade_impacts?: ApiCascadeComponentImpact[]
  defense_layer_stresses?: ApiDefenseLayerStressDetail[]
  ranked_mitigations?: ApiMitigationRecommendation[]
  explanation?: ApiExplainableFinding | null
}

export interface ApiWhatIfActiveResponse {
  workspace_id: string
  active: boolean
  simulation: ApiWhatIfSimulationResponse | null
}

export interface ApiWhatIfClearResponse {
  workspace_id: string
  cleared: boolean
  message: string
}

export interface ApiWorkspaceOverviewResponse {
  workspace_id: string
  name: string
  environment: string
  time_range: ApiTimeRange
  quarantined_node_ids: string[]
  effective_analysis: ApiArchitectureAnalysisResponse
  resilience: ApiResilienceResponse
  defense_layers: ApiDefenseLayersResponse
  attack_pressure: ApiAttackPressureResponse
  incidents: ApiIncidentsResponse
  risk_matrix: ApiRiskMatrixResponse
  shadowleak: ApiShadowLeakScanResponse
  active_simulation: ApiWhatIfSimulationResponse | null
}

export type ApiPersistentUserRole = 'ADMIN' | 'OWNER' | 'VIEWER'
export type ApiUserRole = ApiPersistentUserRole | 'DEMO'
export type ApiWorkspaceMembershipRole = 'OWNER' | 'VIEWER'

export interface ApiDemoStatusResponse {
  enabled: boolean
  workspace_ids: string[]
  token_ttl_minutes: number
}

export interface ApiAuthenticatedUser {
  id: string
  email: string
  display_name: string
  role: ApiUserRole
  is_active: boolean
  workspace_roles: Record<string, ApiWorkspaceMembershipRole>
  session_jti?: string
}

export interface ApiTokenResponse {
  access_token: string
  token_type: 'bearer'
  expires_in_seconds: number
  user: ApiAuthenticatedUser
}

export interface ApiLogoutResponse {
  logged_out: boolean
  message: string
}

export interface ApiReadinessResponse {
  status: 'ready' | 'unready'
  database: 'ok' | 'unavailable' | 'schema_incompatible'
  schema_version: number | null
  rate_limit_backend: string
  redis: 'ok' | 'unavailable' | 'not_configured'
  detail: string | null
}

export interface ApiUserSummary {
  id: string
  email: string
  display_name: string
  role: ApiUserRole
  is_active: boolean
  workspace_roles: Record<string, ApiWorkspaceMembershipRole>
  created_at: string
}

export interface ApiUsersListResponse {
  users: ApiUserSummary[]
}

export interface ApiCreateUserRequest {
  email: string
  display_name: string
  password: string
  role: ApiPersistentUserRole
}

export interface ApiAdminUpdateUserRequest {
  is_active?: boolean
  role?: ApiPersistentUserRole
}

export interface ApiAdminResetPasswordRequest {
  new_password: string
}

export interface ApiChangePasswordRequest {
  current_password: string
  new_password: string
}

export interface ApiPasswordUpdateResponse {
  updated: boolean
  sessions_revoked: number
  message: string
}

export interface ApiWorkspaceMembershipAssignRequest {
  role: ApiWorkspaceMembershipRole
}

export interface ApiWorkspaceMembershipResponse {
  workspace_id: string
  user_id: string
  role: ApiWorkspaceMembershipRole
  assigned_by: string
  created_at: string
}

export type ApiMetricsEndpointStatus = 'active' | 'restricted' | 'disabled' | 'unavailable'
