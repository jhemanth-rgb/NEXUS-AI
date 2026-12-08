import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiWhatIfSimulationResponse,
} from '../src/types/architectureApi'
import {
  buildWhatIfBlastGraph,
  compareWhatIfRuns,
  describeScenarioMechanics,
  resolveSimulationTargetLabel,
} from '../src/utils/whatIfSimulation'

const ARCH: ApiArchitectureSchema = {
  architecture_id: 'ws-whatif-test',
  name: 'WhatIf Test Topology',
  version: '1.0.0',
  description: 'Fixture for WhatIf blast graph and run comparison tests.',
  nodes: [
    {
      id: 'node-orch',
      name: 'Orchestrator Core',
      type: 'orchestrator',
      trust_level: 'privileged',
      permissions: ['agent:delegate'],
      metadata: {},
    },
    {
      id: 'node-agent',
      name: 'Support Agent',
      type: 'agent',
      trust_level: 'medium',
      permissions: ['db:read'],
      metadata: {},
    },
    {
      id: 'node-ext',
      name: 'Webhook Sink',
      type: 'external_tool',
      trust_level: 'untrusted',
      permissions: ['webhook:post'],
      metadata: {},
    },
    {
      id: 'node-mem',
      name: 'Isolated Memory',
      type: 'memory',
      trust_level: 'high',
      permissions: ['mem:read'],
      metadata: {},
    },
  ],
  edges: [
    {
      source: 'node-orch',
      target: 'node-agent',
      relationship: 'delegates',
      data_classification: 'internal',
      trust_boundary_crossing: false,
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
    node_types_distribution: { orchestrator: 1, agent: 1, external_tool: 1, memory: 1 },
    classification_distribution: { internal: 1 },
    trust_boundary_crossing_count: 0,
    sensitive_flow_path_count: 0,
    single_point_of_failure_count: 1,
    max_blast_radius_score: 65,
  },
  node_count: 4,
  edge_count: 1,
  component_analysis: [],
  critical_components: ['node-orch'],
  single_points_of_failure: ['node-orch'],
  reachability_summary: {
    entry_nodes: ['node-orch'],
    sink_nodes: ['node-agent'],
    is_weakly_connected: false,
    has_cycles: false,
    connected_components_count: 3,
    reachable_from_entries: {},
  },
  blast_radius_results: [],
  trust_boundary_crossings: [],
  sensitive_data_flow_paths: [],
  analysis_warnings: [],
}

const BASELINE_SIM: ApiWhatIfSimulationResponse = {
  simulation_id: 'sim-base-1',
  workspace_id: 'ws-whatif-test',
  scenario: {
    id: 'sc-egress',
    code: 'SC-01',
    name: 'Egress Channel Compromise',
    category: 'egress_breach',
    target_node_id: 'node-agent',
    target_node_label: 'Orchestrator Core',
    summary: 'Simulated covert egress breach.',
    expected_impact: 'Verifies DL-04 egress controls.',
    affected_layer_id: 'egress-dlp',
  },
  delta: {
    baseline_max_blast_radius: 65,
    counterfactual_max_blast_radius: 82,
    blast_radius_delta: 17,
    baseline_resilience_score: 72,
    counterfactual_resilience_score: 54,
    resilience_delta: -18,
    containment_delta: -12,
    recovery_delta: -8,
    privacy_exposure_delta: 24,
    newly_critical_components: ['node-agent'],
    newly_exposed_sensitive_paths: ['node-agent -> node-ext'],
    affected_layer_id: 'egress-dlp',
    baseline_target_blast_radius: 40,
    counterfactual_target_blast_radius: 75,
    target_blast_radius_delta: 35,
    cascading_affected_count: 2,
    exposed_trust_boundaries_count: 2,
  },
  baseline_node_count: 4,
  counterfactual_critical_components: ['node-orch', 'node-agent'],
  counterfactual_spofs: ['node-orch'],
  quarantined_nodes_applied: [],
  provenance: 'SIMULATED',
  executed_at: '2026-12-08T12:00:00Z',
  cascade_impacts: [
    {
      node_id: 'node-agent',
      node_name: 'Support Agent',
      node_type: 'agent',
      hop_distance: 0,
      propagated_impact_score: 100,
      consequence_type: 'DIRECT_COMPROMISE',
      attenuating_controls: [],
      propagation_path: ['node-agent'],
    },
    {
      node_id: 'node-ext',
      node_name: 'Webhook Sink',
      node_type: 'external_tool',
      hop_distance: 1,
      propagated_impact_score: 85,
      consequence_type: 'SENSITIVE_DATA_EXPOSURE',
      attenuating_controls: [],
      propagation_path: ['node-agent', 'node-ext'],
    },
  ],
}

const MITIGATED_SIM: ApiWhatIfSimulationResponse = {
  ...BASELINE_SIM,
  simulation_id: 'sim-mit-2',
  delta: {
    ...BASELINE_SIM.delta,
    counterfactual_max_blast_radius: 65,
    counterfactual_resilience_score: 79,
    resilience_delta: 7,
    privacy_exposure_delta: 0,
    counterfactual_target_blast_radius: 0,
    target_blast_radius_delta: -40,
    cascading_affected_count: 0,
  },
  quarantined_nodes_applied: ['node-agent'],
  cascade_impacts: [
    {
      node_id: 'node-agent',
      node_name: 'Support Agent',
      node_type: 'agent',
      hop_distance: 0,
      propagated_impact_score: 0,
      consequence_type: 'CONTAINED_BY_CONTROL',
      attenuating_controls: ['quarantined: edges severed'],
      propagation_path: ['node-agent'],
    },
  ],
}

test('resolveSimulationTargetLabel resolves overridden target_node_id from architecture', () => {
  assert.equal(resolveSimulationTargetLabel(BASELINE_SIM, ARCH), 'Support Agent')
  assert.equal(resolveSimulationTargetLabel(BASELINE_SIM, null), 'Orchestrator Core')
})

test('buildWhatIfBlastGraph marks preview target, cascade roles, contained nodes, and synthetic edges', () => {
  const standby = buildWhatIfBlastGraph(ARCH, ANALYSIS, null, 'node-agent', [])
  assert.equal(
    standby.nodes.find((n) => n.data.id === 'node-agent')?.data.simulationRole,
    'preview-target',
  )
  assert.equal(
    standby.nodes.find((n) => n.data.id === 'node-mem')?.data.simulationRole,
    'unaffected',
  )

  const simulated = buildWhatIfBlastGraph(ARCH, ANALYSIS, BASELINE_SIM, 'node-agent', [])
  assert.equal(
    simulated.nodes.find((n) => n.data.id === 'node-agent')?.data.simulationRole,
    'target',
  )
  assert.equal(
    simulated.nodes.find((n) => n.data.id === 'node-ext')?.data.simulationRole,
    'cascade',
  )
  assert.equal(
    simulated.nodes.find((n) => n.data.id === 'node-mem')?.data.simulationRole,
    'unaffected',
  )

  // Baseline edge orch -> agent is dimmed when propagation only hits agent -> ext
  const baseEdge = simulated.edges.find((e) => e.source === 'node-orch' && e.target === 'node-agent')
  assert.equal(baseEdge?.isDimmed, true)

  // Counterfactual propagation path agent -> ext is synthesized cleanly
  const syntheticEdge = simulated.edges.find(
    (e) => e.source === 'node-agent' && e.target === 'node-ext',
  )
  assert.ok(syntheticEdge)
  assert.equal(syntheticEdge.isSimulatedChannel, true)
  assert.equal(syntheticEdge.isSimulatedPropagation, true)

  const mitigated = buildWhatIfBlastGraph(ARCH, ANALYSIS, MITIGATED_SIM, 'node-agent', ['node-agent'])
  assert.equal(
    mitigated.nodes.find((n) => n.data.id === 'node-agent')?.data.simulationRole,
    'contained',
  )
})

test('compareWhatIfRuns computes baseline vs mitigated deltas and affected node sets', () => {
  const diff = compareWhatIfRuns(BASELINE_SIM, MITIGATED_SIM)
  assert.equal(diff.resilienceScoreDiff, 25)
  assert.equal(diff.maxBlastDiff, -17)
  assert.equal(diff.targetBlastDiff, -75)
  assert.equal(diff.privacyDeltaDiff, -24)
  assert.equal(diff.cascadingCountDiff, -2)
  assert.deepEqual(diff.removedAffectedIds, ['node-agent', 'node-ext'])
  assert.deepEqual(diff.addedAffectedIds, [])
  assert.deepEqual(diff.sharedAffectedIds, [])
})

test('describeScenarioMechanics returns non-empty category descriptions', () => {
  for (const cat of [
    'egress_breach',
    'privilege_escalation',
    'memory_poisoning',
    'compromise',
  ] as const) {
    assert.ok(describeScenarioMechanics(cat).length > 20)
  }
})
