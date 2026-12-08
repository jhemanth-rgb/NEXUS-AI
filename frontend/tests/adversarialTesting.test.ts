import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiShadowLeakScanResponse,
  ApiSimulationScenarioSpec,
} from '../src/types/architectureApi'
import {
  applyScratchHardeningPresets,
  buildAdversarialProbeMatrix,
  compareArchitectureAnalyses,
  DEFAULT_HARDENING_OPTIONS,
  evaluateGuardrailAudit,
} from '../src/utils/adversarialTesting'

const BASE_ARCH: ApiArchitectureSchema = {
  architecture_id: 'ws-adv-test',
  name: 'Adversarial Test Architecture',
  version: '1.0.0',
  description: 'Fixture for guardrail audit, probe matrix, and scratch hardening.',
  nodes: [
    {
      id: 'api-in',
      name: 'Edge API',
      type: 'api',
      trust_level: 'low',
      permissions: ['route:post'],
      metadata: {},
    },
    {
      id: 'agent-worker',
      name: 'Research Agent',
      type: 'agent',
      trust_level: 'medium',
      permissions: ['tool:call'],
      metadata: {},
    },
    {
      id: 'vec-mem',
      name: 'Shared Vector Index',
      type: 'vector_database',
      trust_level: 'high',
      permissions: ['read:all'],
      metadata: { external_ingestion: true },
    },
    {
      id: 'ext-slack',
      name: 'External Webhook',
      type: 'external_tool',
      trust_level: 'untrusted',
      permissions: ['http:post'],
      metadata: { egress: true },
    },
  ],
  edges: [
    {
      source: 'api-in',
      target: 'agent-worker',
      relationship: 'forwards_prompt',
      data_classification: 'internal',
      trust_boundary_crossing: false,
    },
    {
      source: 'vec-mem',
      target: 'agent-worker',
      relationship: 'returns_embeddings',
      data_classification: 'pii',
      trust_boundary_crossing: false,
    },
    {
      source: 'agent-worker',
      target: 'ext-slack',
      relationship: 'invokes_webhook',
      data_classification: 'secret',
      trust_boundary_crossing: false,
    },
  ],
}

const BASE_ANALYSIS: ApiArchitectureAnalysisResponse = {
  analysis_scope: 'unit-test',
  architecture_summary: {
    architecture_id: BASE_ARCH.architecture_id,
    name: BASE_ARCH.name,
    version: BASE_ARCH.version,
    description: BASE_ARCH.description,
    node_types_distribution: { api: 1, agent: 1, vector_database: 1, external_tool: 1 },
    classification_distribution: { internal: 1, pii: 1, secret: 1 },
    trust_boundary_crossing_count: 3,
    sensitive_flow_path_count: 2,
    single_point_of_failure_count: 1,
    max_blast_radius_score: 78,
  },
  node_count: 4,
  edge_count: 3,
  component_analysis: [],
  critical_components: ['agent-worker'],
  single_points_of_failure: ['agent-worker'],
  reachability_summary: {
    entry_nodes: ['api-in'],
    sink_nodes: ['ext-slack'],
    is_weakly_connected: false,
    has_cycles: false,
    connected_components_count: 1,
    reachable_from_entries: { 'api-in': ['agent-worker', 'ext-slack'] },
  },
  blast_radius_results: [
    {
      component_id: 'api-in',
      component_name: 'Edge API',
      component_type: 'api',
      downstream_component_count: 2,
      downstream_components: ['agent-worker', 'ext-slack'],
      architecture_reach_percent: 50,
      reachable_sensitive_destinations: ['ext-slack'],
      crosses_trust_boundary: true,
      structural_blast_radius_score: 64,
    },
    {
      component_id: 'agent-worker',
      component_name: 'Research Agent',
      component_type: 'agent',
      downstream_component_count: 1,
      downstream_components: ['ext-slack'],
      architecture_reach_percent: 25,
      reachable_sensitive_destinations: ['ext-slack'],
      crosses_trust_boundary: true,
      structural_blast_radius_score: 78,
    },
  ],
  trust_boundary_crossings: [
    {
      source: 'agent-worker',
      source_name: 'Research Agent',
      source_trust_level: 'medium',
      target: 'ext-slack',
      target_name: 'External Webhook',
      target_trust_level: 'untrusted',
      relationship: 'invokes_webhook',
      data_classification: 'secret',
      declared_crossing: false,
      inferred_trust_delta: true,
      crossing_direction: 'downward_delegation',
    },
  ],
  sensitive_data_flow_paths: [
    {
      path: ['vec-mem', 'agent-worker', 'ext-slack'],
      path_names: ['Shared Vector Index', 'Research Agent', 'External Webhook'],
      classifications: ['pii', 'secret'],
      highest_classification: 'secret',
      crosses_trust_boundary: true,
      reaches_external_or_low_trust: true,
    },
  ],
  analysis_warnings: [],
}

const SHADOWLEAK: ApiShadowLeakScanResponse = {
  scan_id: 'sl-1',
  workspace_id: 'ws-adv-test',
  overall_exposure_percent: 62.5,
  flagged_count: 1,
  provenance: 'COMPUTED',
  scanned_at: '2026-12-08T12:00:00Z',
  vectors: [
    {
      id: 'vec-1',
      channel: 'Vector Read-Then-Exfil',
      source_agent: 'agent-worker',
      path: ['vec-mem', 'agent-worker', 'ext-slack'],
      leak_risk_percent: 68,
      pii_classes: ['SECRET_TOKEN'],
      highest_classification: 'secret',
      reaches_external: true,
      status: 'FLAGGED',
      bridge_type: 'read_then_exfiltrate',
      unprotected_hops: ['External Webhook (no output DLP)'],
    },
  ],
}

const SCENARIOS: ApiSimulationScenarioSpec[] = [
  {
    id: 'sc-egress',
    code: 'WHATIF-SL-01',
    name: 'ShadowLeak Egress',
    category: 'egress_breach',
    target_node_id: 'agent-worker',
    target_node_label: 'Research Agent',
    summary: 'Covert egress test',
    expected_impact: 'Verifies DL-04',
    affected_layer_id: 'output-inspection',
  },
  {
    id: 'sc-priv',
    code: 'WHATIF-TP-02',
    name: 'Tool Escalation',
    category: 'privilege_escalation',
    target_node_id: 'agent-worker',
    target_node_label: 'Research Agent',
    summary: 'Privilege escalation test',
    expected_impact: 'Verifies DL-02',
    affected_layer_id: 'tool-permissions',
  },
  {
    id: 'sc-mem',
    code: 'WHATIF-MP-03',
    name: 'Memory Poisoning',
    category: 'memory_poisoning',
    target_node_id: 'vec-mem',
    target_node_label: 'Shared Vector Index',
    summary: 'Tainted embeddings test',
    expected_impact: 'Verifies DL-03',
    affected_layer_id: 'memory-isolation',
  },
]

test('evaluateGuardrailAudit detects missing tokens across all defense domains and undeclared boundaries', () => {
  const gaps = evaluateGuardrailAudit(BASE_ARCH, BASE_ANALYSIS, [])
  assert.ok(gaps.some((g) => g.gapId === 'GAP-INP-api-in'))
  assert.ok(gaps.some((g) => g.gapId === 'GAP-AGT-agent-worker'))
  assert.ok(gaps.some((g) => g.gapId === 'GAP-MEM-vec-mem' && g.severity === 'CRITICAL'))
  assert.ok(gaps.some((g) => g.gapId === 'GAP-EGR-ext-slack' && g.severity === 'CRITICAL'))
  assert.ok(gaps.some((g) => g.gapId === 'GAP-BND-agent-worker-ext-slack'))
})

test('buildAdversarialProbeMatrix returns all 4 category probes with evidence and scenario bindings', () => {
  const probes = buildAdversarialProbeMatrix(BASE_ARCH, BASE_ANALYSIS, SHADOWLEAK, SCENARIOS, [])
  assert.equal(probes.length, 4)
  assert.deepEqual(
    probes.map((p) => p.category),
    ['prompt_injection', 'tool_hijack', 'shadow_exfil', 'memory_poisoning'],
  )
  const exfil = probes.find((p) => p.category === 'shadow_exfil')!
  assert.equal(exfil.mappedScenarioCode, 'WHATIF-SL-01')
  assert.equal(exfil.structuralSeverity, 'CRITICAL')
  assert.ok(exfil.affectedPaths.some((p) => p.includes('Vector Read-Then-Exfil')))
})

test('applyScratchHardeningPresets clones safely without mutating baseline and resolves guardrail gaps', () => {
  const beforeJson = JSON.stringify(BASE_ARCH)
  const hardened = applyScratchHardeningPresets(BASE_ARCH, {
    ...DEFAULT_HARDENING_OPTIONS,
    severNodeId: 'ext-slack',
  })

  // Baseline fixture untouched
  assert.equal(JSON.stringify(BASE_ARCH), beforeJson)
  assert.ok(hardened.architecture_id.endsWith('-scratch-hardened'))
  // Edges touching ext-slack removed in scratch copy
  assert.equal(hardened.edges.length, 2)
  assert.equal(hardened.edges.every((e) => e.trust_boundary_crossing === true), true)

  const hardenedAnalysis: ApiArchitectureAnalysisResponse = {
    ...BASE_ANALYSIS,
    architecture_summary: {
      ...BASE_ANALYSIS.architecture_summary,
      max_blast_radius_score: 48,
      single_point_of_failure_count: 0,
    },
    critical_components: [],
    single_points_of_failure: [],
    blast_radius_results: [
      {
        ...BASE_ANALYSIS.blast_radius_results[0]!,
        structural_blast_radius_score: 48,
      },
      {
        ...BASE_ANALYSIS.blast_radius_results[1]!,
        structural_blast_radius_score: 30,
      },
    ],
    trust_boundary_crossings: [
      {
        ...BASE_ANALYSIS.trust_boundary_crossings[0]!,
        declared_crossing: true,
      },
    ],
    sensitive_data_flow_paths: [],
  }

  const diff = compareArchitectureAnalyses(
    BASE_ARCH,
    BASE_ANALYSIS,
    hardened,
    hardenedAnalysis,
    [],
  )
  assert.equal(diff.maxBlastDelta, -30)
  assert.equal(diff.undeclaredCrossingBaseline, 1)
  assert.equal(diff.undeclaredCrossingHardened, 0)
  assert.equal(diff.hardenedGapCount, 0)
  assert.equal(diff.gapsResolvedCount, 5)
})
