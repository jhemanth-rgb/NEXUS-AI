import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiDefenseLayerItem,
  ApiIncidentItemResponse,
  ApiRiskMatrixResponse,
} from '../src/types/architectureApi'
import {
  buildComponentRiskRows,
  DEFAULT_INCIDENT_FILTERS,
  DEFAULT_RISK_FILTERS,
  filterAndSortComponentRisks,
  filterIncidentsForTriage,
} from '../src/utils/riskIntelligence'

const ARCH: ApiArchitectureSchema = {
  architecture_id: 'ws-risk-test',
  name: 'Risk Test Architecture',
  version: '1.0.0',
  description: 'Fixture for risk intelligence helper tests.',
  nodes: [
    {
      id: 'orch',
      name: 'Core Orchestrator',
      type: 'orchestrator',
      trust_level: 'privileged',
      permissions: ['agent:delegate'],
      metadata: {},
    },
    {
      id: 'ext-hook',
      name: 'Webhook Dispatcher',
      type: 'external_tool',
      trust_level: 'untrusted',
      permissions: ['egress:http'],
      metadata: {},
    },
    {
      id: 'log-store',
      name: 'Audit Sink',
      type: 'database',
      trust_level: 'high',
      permissions: ['log:append'],
      metadata: {},
    },
  ],
  edges: [
    {
      source: 'orch',
      target: 'ext-hook',
      relationship: 'invokes_webhook',
      data_classification: 'pii',
      trust_boundary_crossing: true,
    },
  ],
}

const ANALYSIS: ApiArchitectureAnalysisResponse = {
  analysis_scope: 'unit-test',
  architecture_summary: {
    architecture_id: ARCH.architecture_id,
    name: ARCH.name,
    version: ARCH.version,
    description: ARCH.description,
    node_types_distribution: { orchestrator: 1, external_tool: 1, database: 1 },
    classification_distribution: { pii: 1 },
    trust_boundary_crossing_count: 1,
    sensitive_flow_path_count: 1,
    single_point_of_failure_count: 1,
    max_blast_radius_score: 80,
  },
  node_count: 3,
  edge_count: 1,
  component_analysis: [
    {
      id: 'orch',
      name: 'Core Orchestrator',
      type: 'orchestrator',
      trust_level: 'privileged',
      in_degree: 0,
      out_degree: 1,
      direct_dependencies: ['ext-hook'],
      direct_dependents: [],
      upstream_dependencies: [],
      downstream_dependencies: ['ext-hook'],
      downstream_component_count: 1,
      reachable_sensitive_destinations: ['ext-hook', 'log-store'],
      is_single_point_of_failure: true,
      criticality_indicator: 'critical',
    },
    {
      id: 'ext-hook',
      name: 'Webhook Dispatcher',
      type: 'external_tool',
      trust_level: 'untrusted',
      in_degree: 1,
      out_degree: 0,
      direct_dependencies: [],
      direct_dependents: ['orch'],
      upstream_dependencies: ['orch'],
      downstream_dependencies: [],
      downstream_component_count: 0,
      reachable_sensitive_destinations: [],
      is_single_point_of_failure: false,
      criticality_indicator: 'medium',
    },
    {
      id: 'log-store',
      name: 'Audit Sink',
      type: 'database',
      trust_level: 'high',
      in_degree: 0,
      out_degree: 0,
      direct_dependencies: [],
      direct_dependents: [],
      upstream_dependencies: [],
      downstream_dependencies: [],
      downstream_component_count: 0,
      reachable_sensitive_destinations: [],
      is_single_point_of_failure: false,
      criticality_indicator: 'low',
    },
  ],
  critical_components: ['orch'],
  single_points_of_failure: ['orch'],
  reachability_summary: {
    entry_nodes: ['orch'],
    sink_nodes: ['ext-hook'],
    is_weakly_connected: false,
    has_cycles: false,
    connected_components_count: 2,
    reachable_from_entries: { orch: ['ext-hook'] },
  },
  blast_radius_results: [
    {
      component_id: 'orch',
      component_name: 'Core Orchestrator',
      component_type: 'orchestrator',
      downstream_component_count: 1,
      downstream_components: ['ext-hook'],
      architecture_reach_percent: 33.3,
      reachable_sensitive_destinations: ['ext-hook', 'log-store'],
      crosses_trust_boundary: true,
      structural_blast_radius_score: 80,
    },
    {
      component_id: 'ext-hook',
      component_name: 'Webhook Dispatcher',
      component_type: 'external_tool',
      downstream_component_count: 0,
      downstream_components: [],
      architecture_reach_percent: 0,
      reachable_sensitive_destinations: [],
      crosses_trust_boundary: false,
      structural_blast_radius_score: 12,
    },
    {
      component_id: 'log-store',
      name_unused: undefined,
    } as never,
  ],
  trust_boundary_crossings: [],
  sensitive_data_flow_paths: [],
  analysis_warnings: [],
}

// Fix the third blast radius entry cleanly with typed shape
ANALYSIS.blast_radius_results[2] = {
  component_id: 'log-store',
  component_name: 'Audit Sink',
  component_type: 'database',
  downstream_component_count: 0,
  downstream_components: [],
  architecture_reach_percent: 0,
  reachable_sensitive_destinations: [],
  crosses_trust_boundary: false,
  structural_blast_radius_score: 8,
}

const MATRIX: ApiRiskMatrixResponse = {
  workspace_id: 'ws-risk-test',
  total_risks: 2,
  provenance: 'COMPUTED',
  computed_at: '2026-12-08T12:00:00Z',
  cells: [
    {
      impact: 5,
      likelihood: 4,
      count: 1,
      score: 20,
      entries: [
        {
          id: 'XING-1',
          title: 'Sensitive PII Egress -> Webhook Dispatcher',
          component: 'Webhook Dispatcher',
          component_id: 'ext-hook',
          severity: 'CRITICAL',
          status: 'Egress Crossing',
        },
      ],
    },
    {
      impact: 5,
      likelihood: 3,
      count: 1,
      score: 15,
      entries: [
        {
          id: 'STRUCT-orch',
          title: 'Core Orchestrator SPOF & Blast Reach (33.3%)',
          component: 'Core Orchestrator',
          component_id: 'orch',
          severity: 'CRITICAL',
          status: 'SPOF Active',
        },
      ],
    },
  ],
}

const INCIDENTS: ApiIncidentItemResponse[] = [
  {
    id: 'INC-101',
    workspace_id: 'ws-risk-test',
    severity: 'HIGH',
    title: 'Prompt injection telemetry detected',
    affected_component: 'Core Orchestrator',
    affected_node_id: 'orch',
    status: 'INVESTIGATING',
    vector: 'prompt_injection',
    source_type: 'telemetry',
    created_at: '2026-12-08T12:00:00Z',
    resolved_at: null,
  },
  {
    id: 'INC-102',
    workspace_id: 'ws-risk-test',
    severity: 'LOW',
    title: 'Mitigated egress rule alert',
    affected_component: 'Webhook Dispatcher',
    affected_node_id: 'ext-hook',
    status: 'MITIGATED',
    vector: 'shadow_exfil',
    source_type: 'shadowleak',
    created_at: '2026-12-08T12:01:00Z',
    resolved_at: '2026-12-08T12:05:00Z',
  },
]

const LAYERS: ApiDefenseLayerItem[] = [
  {
    id: 'dl-egress',
    name: 'Output & Egress Inspection',
    code: 'DL-04',
    effectiveness: 88,
    inspected_count: 2,
    blocked_count: 5,
    status: 'ENFORCING',
    policy_note: 'Strict PII redaction active.',
    evaluated_components: ['ext-hook'],
    provenance: 'COMPUTED',
  },
]

test('buildComponentRiskRows maps matrix coordinates, incidents, layers, and explanations', () => {
  const rows = buildComponentRiskRows(
    ARCH,
    ANALYSIS,
    MATRIX,
    INCIDENTS,
    LAYERS,
    ['log-store'],
  )
  assert.equal(rows.length, 3)

  const orch = rows.find((r) => r.id === 'orch')!
  assert.equal(orch.matrixScore, 15)
  assert.equal(orch.matrixSeverity, 'CRITICAL')
  assert.equal(orch.activeIncidentCount, 1)
  assert.match(orch.severityExplanation, /I5 × L3 = 15/)
  assert.ok(orch.likelihoodDrivers.some((d) => d.includes('SPOF')))

  const ext = rows.find((r) => r.id === 'ext-hook')!
  assert.equal(ext.matrixScore, 20)
  assert.equal(ext.activeIncidentCount, 0) // INC-102 is MITIGATED
  assert.equal(ext.coveringLayers.length, 1)

  const log = rows.find((r) => r.id === 'log-store')!
  assert.equal(log.isQuarantined, true)
  assert.equal(log.matrixScore, null)
  assert.match(log.severityExplanation, /Excluded from Risk Matrix/)
})

test('filterAndSortComponentRisks filters by matrix cell, SPOF, severity, and sorts accurately', () => {
  const rows = buildComponentRiskRows(
    ARCH,
    ANALYSIS,
    MATRIX,
    INCIDENTS,
    LAYERS,
    ['log-store'],
  )

  const sortedByMatrix = filterAndSortComponentRisks(
    rows,
    DEFAULT_RISK_FILTERS,
    'matrixScore',
    'desc',
  )
  assert.deepEqual(
    sortedByMatrix.map((r) => r.id),
    ['ext-hook', 'orch', 'log-store'],
  )

  const byCell = filterAndSortComponentRisks(
    rows,
    { ...DEFAULT_RISK_FILTERS, matrixCell: { impact: 5, likelihood: 3 } },
    'blastScore',
    'desc',
  )
  assert.deepEqual(
    byCell.map((r) => r.id),
    ['orch'],
  )

  const unmappedOnly = filterAndSortComponentRisks(
    rows,
    { ...DEFAULT_RISK_FILTERS, severity: 'UNMAPPED', quarantinedOnly: true },
    'name',
    'asc',
  )
  assert.deepEqual(
    unmappedOnly.map((r) => r.id),
    ['log-store'],
  )
})

test('filterIncidentsForTriage filters by provenance source, status, and search query', () => {
  const telemetryOnly = filterIncidentsForTriage(INCIDENTS, {
    ...DEFAULT_INCIDENT_FILTERS,
    sourceType: 'telemetry',
    status: 'INVESTIGATING',
  })
  assert.deepEqual(
    telemetryOnly.map((i) => i.id),
    ['INC-101'],
  )

  const byVector = filterIncidentsForTriage(INCIDENTS, {
    ...DEFAULT_INCIDENT_FILTERS,
    search: 'shadow_exfil',
  })
  assert.deepEqual(
    byVector.map((i) => i.id),
    ['INC-102'],
  )
})
