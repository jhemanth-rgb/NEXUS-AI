import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiTrustBoundaryCrossing,
} from '../src/types/architectureApi'
import {
  DEFAULT_TOPOLOGY_FILTERS,
  describeCrossingRisk,
  filterTopologyGraph,
  isSensitiveOrCrossingEdge,
} from '../src/utils/topologyFilters'
import { mapBackendArchitectureToTopology } from '../src/utils/topologyMapper'

const SAMPLE_ARCH: ApiArchitectureSchema = {
  architecture_id: 'arch-test-01',
  name: 'Unit Test Multi-Agent Topology',
  version: '1.0.0',
  description: 'Fixture for unit testing topology mapping and filtering.',
  nodes: [
    {
      id: 'node-orch',
      name: 'Edge Orchestrator',
      type: 'orchestrator',
      trust_level: 'low',
      permissions: ['route:intent', 'invoke:planner'],
      metadata: { tier: 'gateway' },
    },
    {
      id: 'node-planner',
      name: 'Planner Agent',
      type: 'agent',
      trust_level: 'medium',
      permissions: ['read:context', 'call:vault'],
      metadata: { role: 'planner' },
    },
    {
      id: 'node-vault',
      name: 'Secrets Vault',
      type: 'database',
      trust_level: 'privileged',
      permissions: ['secret:read'],
      metadata: { encrypted: true },
    },
    {
      id: 'node-orphan',
      name: 'Orphan Tool',
      type: 'external_tool',
      trust_level: 'untrusted',
      permissions: ['webhook:send'],
      metadata: {},
    },
  ],
  edges: [
    {
      source: 'node-orch',
      target: 'node-planner',
      relationship: 'delegates_task',
      data_classification: 'internal',
      trust_boundary_crossing: false,
    },
    {
      source: 'node-planner',
      target: 'node-vault',
      relationship: 'fetches_credentials',
      data_classification: 'secret',
      trust_boundary_crossing: true,
    },
  ],
}

const SAMPLE_ANALYSIS: ApiArchitectureAnalysisResponse = {
  analysis_scope: 'unit-test',
  architecture_summary: {
    architecture_id: SAMPLE_ARCH.architecture_id,
    name: SAMPLE_ARCH.name,
    version: SAMPLE_ARCH.version,
    description: SAMPLE_ARCH.description,
    node_types_distribution: { orchestrator: 1, agent: 1, database: 1, external_tool: 1 },
    classification_distribution: { internal: 1, secret: 1 },
    trust_boundary_crossing_count: 1,
    sensitive_flow_path_count: 1,
    single_point_of_failure_count: 1,
    max_blast_radius_score: 75,
  },
  node_count: 4,
  edge_count: 2,
  component_analysis: [
    {
      id: 'node-orch',
      name: 'Edge Orchestrator',
      type: 'orchestrator',
      trust_level: 'low',
      in_degree: 0,
      out_degree: 1,
      direct_dependencies: ['node-planner'],
      direct_dependents: [],
      upstream_dependencies: [],
      downstream_dependencies: ['node-planner', 'node-vault'],
      downstream_component_count: 2,
      reachable_sensitive_destinations: ['node-vault'],
      is_single_point_of_failure: false,
      criticality_indicator: 'medium',
    },
    {
      id: 'node-planner',
      name: 'Planner Agent',
      type: 'agent',
      trust_level: 'medium',
      in_degree: 1,
      out_degree: 1,
      direct_dependencies: ['node-vault'],
      direct_dependents: ['node-orch'],
      upstream_dependencies: ['node-orch'],
      downstream_dependencies: ['node-vault'],
      downstream_component_count: 1,
      reachable_sensitive_destinations: ['node-vault'],
      is_single_point_of_failure: true,
      criticality_indicator: 'critical',
    },
    {
      id: 'node-vault',
      name: 'Secrets Vault',
      type: 'database',
      trust_level: 'privileged',
      in_degree: 1,
      out_degree: 0,
      direct_dependencies: [],
      direct_dependents: ['node-planner'],
      upstream_dependencies: ['node-orch', 'node-planner'],
      downstream_dependencies: [],
      downstream_component_count: 0,
      reachable_sensitive_destinations: [],
      is_single_point_of_failure: false,
      criticality_indicator: 'high',
    },
    {
      id: 'node-orphan',
      name: 'Orphan Tool',
      type: 'external_tool',
      trust_level: 'untrusted',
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
  critical_components: ['node-planner'],
  single_points_of_failure: ['node-planner'],
  reachability_summary: {
    entry_nodes: ['node-orch'],
    sink_nodes: ['node-vault'],
    is_weakly_connected: false,
    has_cycles: false,
    connected_components_count: 2,
    reachable_from_entries: { 'node-orch': ['node-planner', 'node-vault'] },
  },
  blast_radius_results: [],
  trust_boundary_crossings: [
    {
      source: 'node-planner',
      source_name: 'Planner Agent',
      source_trust_level: 'medium',
      target: 'node-vault',
      target_name: 'Secrets Vault',
      target_trust_level: 'privileged',
      relationship: 'fetches_credentials',
      data_classification: 'secret',
      declared_crossing: true,
      inferred_trust_delta: true,
      crossing_direction: 'privilege_escalation',
    },
  ],
  sensitive_data_flow_paths: [],
  analysis_warnings: [],
}

test('mapBackendArchitectureToTopology preserves rawType and trust levels', () => {
  const mapped = mapBackendArchitectureToTopology(SAMPLE_ARCH, SAMPLE_ANALYSIS)
  assert.equal(mapped.trustZones.length, 3)
  assert.equal(mapped.nodes.length, 4)
  assert.equal(mapped.edges.length, 2)

  const vault = mapped.nodes.find((n) => n.data.id === 'node-vault')
  if (!vault) {
    assert.fail('Expected node-vault to be mapped')
  }
  assert.equal(vault.data.rawType, 'database')
  assert.equal(vault.data.trustLevel, 'privileged')
  assert.equal(vault.parentId, 'zone-data-egress')
})

test('filterTopologyGraph filters by search, component type, trust level, SPOF, isolated, and quarantined', () => {
  const mapped = mapBackendArchitectureToTopology(SAMPLE_ARCH, SAMPLE_ANALYSIS)

  const baseline = filterTopologyGraph(
    mapped,
    SAMPLE_ARCH,
    SAMPLE_ANALYSIS,
    [],
    DEFAULT_TOPOLOGY_FILTERS,
  )
  assert.equal(baseline.summary.visibleNodes, 4)
  assert.equal(baseline.summary.visibleEdges, 2)
  assert.equal(baseline.summary.boundaryCrossings, 1)
  assert.equal(baseline.summary.sensitiveEdges, 1)
  assert.equal(baseline.summary.spofCount, 1)
  assert.equal(baseline.summary.isolatedCount, 1)
  assert.ok(baseline.isolatedNodeIds.has('node-orphan'))

  const byPermission = filterTopologyGraph(mapped, SAMPLE_ARCH, SAMPLE_ANALYSIS, [], {
    ...DEFAULT_TOPOLOGY_FILTERS,
    search: 'webhook:send',
  })
  assert.deepEqual(
    byPermission.nodes.map((n) => n.data.id),
    ['node-orphan'],
  )

  const byTypeAndTrust = filterTopologyGraph(mapped, SAMPLE_ARCH, SAMPLE_ANALYSIS, [], {
    ...DEFAULT_TOPOLOGY_FILTERS,
    nodeType: 'database',
    trustLevel: 'privileged',
  })
  assert.deepEqual(
    byTypeAndTrust.nodes.map((n) => n.data.id),
    ['node-vault'],
  )

  const spofOnly = filterTopologyGraph(mapped, SAMPLE_ARCH, SAMPLE_ANALYSIS, [], {
    ...DEFAULT_TOPOLOGY_FILTERS,
    spofOnly: true,
  })
  assert.deepEqual(
    spofOnly.nodes.map((n) => n.data.id),
    ['node-planner'],
  )

  const sensitiveOnly = filterTopologyGraph(mapped, SAMPLE_ARCH, SAMPLE_ANALYSIS, [], {
    ...DEFAULT_TOPOLOGY_FILTERS,
    sensitiveOnly: true,
  })
  assert.equal(sensitiveOnly.edges.length, 1)
  assert.equal(sensitiveOnly.edges[0]?.source, 'node-planner')
  assert.equal(sensitiveOnly.edges[0]?.target, 'node-vault')
  assert.equal(isSensitiveOrCrossingEdge(sensitiveOnly.edges[0]!), true)

  const withQuarantine = filterTopologyGraph(mapped, SAMPLE_ARCH, SAMPLE_ANALYSIS, ['node-planner'], {
    ...DEFAULT_TOPOLOGY_FILTERS,
    quarantinedOnly: true,
  })
  assert.deepEqual(
    withQuarantine.nodes.map((n) => n.data.id),
    ['node-planner'],
  )
  assert.equal(withQuarantine.summary.quarantinedCount, 1)
  // Quarantining node-planner isolates all three connected nodes + orphan = 4
  assert.equal(withQuarantine.isolatedNodeIds.size, 4)
})

test('describeCrossingRisk classifies escalation, delegation, and peer transitions', () => {
  const esc: ApiTrustBoundaryCrossing = SAMPLE_ANALYSIS.trust_boundary_crossings[0]!
  assert.equal(describeCrossingRisk(esc).badge, 'PRIVILEGE ESCALATION')
  assert.equal(describeCrossingRisk(esc).tone, 'critical')

  const deleg: ApiTrustBoundaryCrossing = {
    ...esc,
    crossing_direction: 'downward_delegation',
    data_classification: 'pii',
  }
  assert.equal(describeCrossingRisk(deleg).badge, 'DOWNWARD DELEGATION')
  assert.equal(describeCrossingRisk(deleg).tone, 'violet')
  assert.match(describeCrossingRisk(deleg).explanation, /PII/)

  const peer: ApiTrustBoundaryCrossing = {
    ...esc,
    crossing_direction: 'peer_zone_crossing',
    data_classification: 'internal',
  }
  assert.equal(describeCrossingRisk(peer).badge, 'PEER ZONE CROSSING')
  assert.equal(describeCrossingRisk(peer).tone, 'cyan')
})
