import assert from 'node:assert/strict'
import test from 'node:test'
import type {
  ApiArchitectureSchema,
  ApiSimulationScenarioSpec,
  ApiWorkspaceOverviewResponse,
} from '../src/types/architectureApi'
import type { ApiResearchBenchmarksResponse } from '../src/types/researchApi'
import {
  assembleSecurityDossierPayload,
  buildReportId,
  buildSecurityDossierMarkdown,
} from '../src/utils/reportsDossier'

const BASE_ARCHITECTURE: ApiArchitectureSchema = {
  architecture_id: 'arch-reports-qa',
  name: 'Reports QA Mesh',
  version: '2.1.0',
  description: 'Multi-agent topology for verifying provenance-separated security dossiers.',
  nodes: [
    {
      id: 'api-gw',
      name: 'Public Ingress',
      type: 'api',
      trust_level: 'untrusted',
      permissions: ['ingest'],
      metadata: { external_ingestion: true },
    },
    {
      id: 'agent-worker',
      name: 'Ops Agent',
      type: 'agent',
      trust_level: 'high',
      permissions: ['read:secrets', 'write:egress'],
      metadata: { sandboxed: false },
    },
    {
      id: 'mem-store',
      name: 'Shared Vector Store',
      type: 'vector_database',
      trust_level: 'privileged',
      permissions: ['read', 'write'],
      metadata: { encrypted_at_rest: false },
    },
    {
      id: 'slack-sink',
      name: 'External Webhook',
      type: 'external_tool',
      trust_level: 'untrusted',
      permissions: ['webhook:post'],
      metadata: {},
    },
  ],
  edges: [
    {
      source: 'api-gw',
      target: 'agent-worker',
      relationship: 'forwards',
      data_classification: 'internal',
      trust_boundary_crossing: true,
    },
    {
      source: 'agent-worker',
      target: 'mem-store',
      relationship: 'queries',
      data_classification: 'secret',
      trust_boundary_crossing: false,
    },
    {
      source: 'agent-worker',
      target: 'slack-sink',
      relationship: 'emits',
      data_classification: 'pii',
      trust_boundary_crossing: false,
    },
  ],
}

const SCENARIOS: ApiSimulationScenarioSpec[] = [
  {
    id: 'sc-exfil',
    code: 'WHATIF-SL-01',
    name: 'Agent Egress Breach',
    category: 'egress_breach',
    target_node_id: 'agent-worker',
    target_node_label: 'Ops Agent',
    summary: 'Simulates unguarded webhook exfiltration from agent-worker.',
    expected_impact: 'High secret exposure along slack-sink.',
    affected_layer_id: 'dl-04',
  },
]

function buildOverview(withSimulation: boolean): ApiWorkspaceOverviewResponse {
  return {
    workspace_id: 'ws-qa-reports',
    name: 'Reports QA Workspace',
    environment: 'SANDBOX · US-EAST',
    time_range: '24H',
    quarantined_node_ids: ['slack-sink'],
    effective_analysis: {
      analysis_scope: 'effective',
      architecture_summary: {
        architecture_id: 'arch-reports-qa',
        name: 'Reports QA Mesh',
        version: '2.1.0',
        description: 'Test',
        node_types_distribution: { api: 1, agent: 1, vector_database: 1, external_tool: 1 },
        classification_distribution: { internal: 1, secret: 1, pii: 1 },
        trust_boundary_crossing_count: 2,
        sensitive_flow_path_count: 1,
        single_point_of_failure_count: 1,
        max_blast_radius_score: 75,
      },
      node_count: 4,
      edge_count: 3,
      component_analysis: [],
      critical_components: ['agent-worker'],
      single_points_of_failure: ['agent-worker'],
      reachability_summary: {
        entry_nodes: ['api-gw'],
        sink_nodes: ['mem-store', 'slack-sink'],
        is_weakly_connected: true,
        has_cycles: false,
        connected_components_count: 1,
        reachable_from_entries: { 'api-gw': ['agent-worker', 'mem-store'] },
      },
      blast_radius_results: [],
      trust_boundary_crossings: [
        {
          source: 'agent-worker',
          source_name: 'Ops Agent',
          source_trust_level: 'high',
          target: 'slack-sink',
          target_name: 'External Webhook',
          target_trust_level: 'untrusted',
          relationship: 'emits',
          data_classification: 'pii',
          declared_crossing: false,
          inferred_trust_delta: true,
          crossing_direction: 'downward_delegation',
        },
      ],
      sensitive_data_flow_paths: [
        {
          path: ['agent-worker', 'slack-sink'],
          path_names: ['Ops Agent', 'External Webhook'],
          classifications: ['pii'],
          highest_classification: 'pii',
          crosses_trust_boundary: true,
          reaches_external_or_low_trust: true,
        },
      ],
      analysis_warnings: [],
    },
    resilience: {
      workspace_id: 'ws-qa-reports',
      time_range: '24H',
      overall_score: 68.5,
      containment_success: 72.0,
      recovery_success: 64.0,
      posture_label: 'ELEVATED GUARD',
      blast_radius_reduction: 14.0,
      quarantined_node_count: 1,
      active_spof_count: 1,
      provenance: 'COMPUTED',
      computed_at: '2026-12-08T14:00:00Z',
    },
    defense_layers: {
      workspace_id: 'ws-qa-reports',
      layers: [
        {
          id: 'dl-01',
          name: 'Input Filtering',
          code: 'DL-01',
          effectiveness: 78,
          inspected_count: 12,
          blocked_count: 10,
          status: 'ENFORCING',
          policy_note: 'Inspecting external ingress chunks.',
          evaluated_components: ['api-gw'],
          provenance: 'COMPUTED',
        },
      ],
      provenance: 'COMPUTED',
      computed_at: '2026-12-08T14:00:00Z',
    },
    attack_pressure: {
      workspace_id: 'ws-qa-reports',
      time_range: '24H',
      points: [
        {
          time: '14:00',
          prompt_injection: 3,
          tool_hijack: 1,
          shadow_exfil: 0,
          memory_poisoning: 0,
        },
      ],
      totals: {
        total_events: 4,
        total_blocked: 3,
        block_rate_percent: 75,
        mean_containment_ms: 42,
      },
      provenance: 'OBSERVED',
    },
    incidents: {
      workspace_id: 'ws-qa-reports',
      incidents: [
        {
          id: 'inc-obs-1',
          workspace_id: 'ws-qa-reports',
          severity: 'HIGH',
          title: 'Observed Ingress Prompt Probe',
          affected_component: 'Public Ingress',
          affected_node_id: 'api-gw',
          status: 'CONTAINED',
          vector: 'prompt_injection',
          source_type: 'telemetry',
          created_at: '2026-12-08T13:55:00Z',
          resolved_at: '2026-12-08T13:56:00Z',
        },
        {
          id: 'inc-str-1',
          workspace_id: 'ws-qa-reports',
          severity: 'CRITICAL',
          title: 'ShadowLeak Agent Bridge Exposure',
          affected_component: 'Ops Agent',
          affected_node_id: 'agent-worker',
          status: 'INVESTIGATING',
          vector: 'shadowleak_bridge',
          source_type: 'shadowleak',
          created_at: '2026-12-08T14:00:00Z',
          resolved_at: null,
        },
        ...(withSimulation
          ? [
              {
                id: 'inc-sim-1',
                workspace_id: 'ws-qa-reports',
                severity: 'CRITICAL' as const,
                title: 'Simulated Agent Egress Cascade',
                affected_component: 'Ops Agent',
                affected_node_id: 'agent-worker',
                status: 'SIMULATED' as const,
                vector: 'WHATIF-SL-01',
                source_type: 'whatif' as const,
                created_at: '2026-12-08T14:02:00Z',
                resolved_at: null,
              },
            ]
          : []),
      ],
      provenance: 'COMPUTED',
    },
    risk_matrix: {
      workspace_id: 'ws-qa-reports',
      cells: [
        {
          likelihood: 4,
          impact: 5,
          count: 1,
          score: 20,
          entries: [
            {
              id: 'risk-1',
              title: 'Unbounded Secret Access on Ops Agent',
              component: 'Ops Agent',
              component_id: 'agent-worker',
              severity: 'CRITICAL',
              status: 'INVESTIGATING',
            },
          ],
        },
      ],
      total_risks: 1,
      provenance: 'COMPUTED',
      computed_at: '2026-12-08T14:00:00Z',
    },
    shadowleak: {
      scan_id: 'sl-scan-1',
      workspace_id: 'ws-qa-reports',
      overall_exposure_percent: 62.5,
      flagged_count: 1,
      suppressed_redundant_count: 1,
      vectors: [
        {
          id: 'vec-1',
          channel: 'Ops Agent -> External Webhook',
          source_agent: 'agent-worker',
          path: ['agent-worker', 'slack-sink'],
          leak_risk_percent: 62.5,
          pii_classes: ['pii'],
          highest_classification: 'pii',
          reaches_external: true,
          status: 'FLAGGED',
          bridge_type: 'read_then_exfiltrate',
          explanation: {
            finding_id: 'f-1',
            category: 'shadow_exfil',
            severity: 'HIGH',
            evidence_strength: 0.78,
            evidence_strength_label: 'HIGH',
            evidence_note: 'Declared structural crossing without egress DLP token.',
            evidence_formula: '0.45*bridge + 0.33*boundary',
            data_at_risk: ['pii'],
            origin: 'agent-worker',
            affected_components: ['agent-worker', 'slack-sink'],
            propagation_or_flow_path: ['agent-worker', 'slack-sink'],
            trust_boundary_exit: 'untrusted',
            evidence_items: ['No egress_dlp token'],
            reasoning: ['Agent accesses sensitive store before external tool'],
            recommended_mitigations: ['Add egress_dlp and quarantine unverified sink'],
            provenance: 'COMPUTED',
          },
        },
      ],
      provenance: 'COMPUTED',
      scanned_at: '2026-12-08T14:00:05Z',
    },
    active_simulation: withSimulation
      ? {
          simulation_id: 'sim-run-1',
          workspace_id: 'ws-qa-reports',
          scenario: SCENARIOS[0],
          delta: {
            baseline_max_blast_radius: 75,
            counterfactual_max_blast_radius: 92,
            blast_radius_delta: 17,
            baseline_resilience_score: 68.5,
            counterfactual_resilience_score: 51.0,
            resilience_delta: -17.5,
            containment_delta: -12,
            recovery_delta: -10,
            privacy_exposure_delta: 21.5,
            newly_critical_components: ['slack-sink'],
            newly_exposed_sensitive_paths: ['agent-worker->slack-sink'],
            affected_layer_id: 'dl-04',
            target_blast_radius_delta: 15,
            cascading_affected_count: 2,
          },
          baseline_node_count: 4,
          counterfactual_critical_components: ['agent-worker', 'slack-sink'],
          counterfactual_spofs: ['agent-worker'],
          quarantined_nodes_applied: ['slack-sink'],
          provenance: 'SIMULATED',
          executed_at: '2026-12-08T14:02:00Z',
          ranked_mitigations: [
            {
              rank: 1,
              action: 'Enforce egress allowlist on Ops Agent',
              target_component: 'agent-worker',
              estimated_resilience_gain: 12.5,
              estimated_exposure_reduction: 18.0,
              rationale: 'Blocks untrusted webhook channel.',
            },
          ],
        }
      : null,
  }
}

test('assembleSecurityDossierPayload isolates OBSERVED, COMPUTED, SIMULATED and includes Adversarial + Quarantine', () => {
  const overview = buildOverview(true)
  const benchmarkMock = {
    provenance: 'BENCHMARK' as const,
    artifact_path: '/app/benchmark/results.json',
    schema_version: 'stage9c.v1',
    executed_at_utc: '2026-12-08T11:07:59Z',
    results_sha256: '31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0',
    expected_sha256: '31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0',
    checksum_verified: true,
    experiment_registry: [{ id: 'E1' }, { id: 'E2' }, { id: 'E3' }, { id: 'E4' }, { id: 'E5' }],
  } as unknown as ApiResearchBenchmarksResponse

  const dossier = assembleSecurityDossierPayload({
    architecture: BASE_ARCHITECTURE,
    overview,
    scenarios: SCENARIOS,
    generatedAt: '2026-12-08T14:30:00.000Z',
    researchBenchmarks: benchmarkMock,
  })

  assert.equal(
    dossier.report_metadata.report_id,
    buildReportId('ws-qa-reports', '2026-12-08T14:30:00.000Z'),
  )
  assert.equal(dossier.observed_telemetry.observed_incidents.length, 1)
  assert.equal(dossier.observed_telemetry.observed_incidents[0].id, 'inc-obs-1')
  assert.equal(dossier.risk_assessment.active_structural_incidents.length, 1)
  assert.equal(dossier.risk_assessment.active_structural_incidents[0].id, 'inc-str-1')
  assert.equal(dossier.simulated_incidents.length, 1)
  assert.equal(dossier.simulated_incidents[0].id, 'inc-sim-1')

  assert.equal(dossier.workspace_security_posture.quarantined_components.length, 1)
  assert.equal(dossier.workspace_security_posture.quarantined_components[0].name, 'External Webhook')

  assert.equal(dossier.adversarial_testing.provenance, 'COMPUTED')
  assert.equal(dossier.adversarial_testing.probe_matrix.length, 4)
  assert.ok(dossier.adversarial_testing.total_guardrail_gaps >= 3)
  assert.equal(dossier.research_benchmark_context?.checksum_verified, true)
  assert.equal(dossier.research_benchmark_context?.experiment_count, 5)
})

test('buildSecurityDossierMarkdown respects provenance filter and handles NOT RUN simulations honestly', () => {
  const dossier = assembleSecurityDossierPayload({
    architecture: BASE_ARCHITECTURE,
    overview: buildOverview(false),
    scenarios: SCENARIOS,
    generatedAt: '2026-12-08T14:30:00.000Z',
    researchBenchmarks: null,
  })

  const fullMd = buildSecurityDossierMarkdown(dossier, 'ALL')
  assert.ok(fullMd.includes('# NEXUS AI Research & Security Dossier'))
  assert.ok(fullMd.includes('Observed Ingress Prompt Probe'))
  assert.ok(fullMd.includes('## 5. Adversarial Guardrail Audit & Probe Matrix'))
  assert.ok(fullMd.includes('`NOT RUN`'))
  assert.ok(!fullMd.includes('SHA-256 `31e08953'))

  const observedOnlyMd = buildSecurityDossierMarkdown(dossier, 'OBSERVED')
  assert.ok(observedOnlyMd.includes('Observed Ingress Prompt Probe'))
  assert.ok(!observedOnlyMd.includes('## 4. ShadowLeak Structural Exposure Findings'))
  assert.ok(!observedOnlyMd.includes('## 6. WhatIf Counterfactual Simulation'))

  const simulatedOnlyMd = buildSecurityDossierMarkdown(dossier, 'SIMULATED')
  assert.ok(simulatedOnlyMd.includes('## 6. WhatIf Counterfactual Simulation (`SIMULATED`)'))
  assert.ok(!simulatedOnlyMd.includes('## 4. ShadowLeak Structural Exposure Findings'))
})
