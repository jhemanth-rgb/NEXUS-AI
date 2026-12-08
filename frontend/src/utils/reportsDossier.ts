import type {
  ApiArchitectureSchema,
  ApiIncidentItemResponse,
  ApiRiskCellResponse,
  ApiSeverity,
  ApiSimulationScenarioSpec,
  ApiTimeRange,
  ApiWorkspaceOverviewResponse,
} from '../types/architectureApi'
import type { ApiResearchBenchmarksResponse } from '../types/researchApi'
import {
  buildAdversarialProbeMatrix,
  evaluateGuardrailAudit,
  type AdversarialProbeSpec,
  type GuardrailGapItem,
} from './adversarialTesting'

export type ReportProvenanceFilter = 'ALL' | 'COMPUTED' | 'OBSERVED' | 'SIMULATED'

export interface QuarantinedComponentDetail {
  id: string
  name: string
  type: string
  trustLevel: string
}

export interface SeverityBreakdown {
  CRITICAL: number
  HIGH: number
  MEDIUM: number
  LOW: number
}

export interface AssembledSecurityDossier {
  report_metadata: {
    title: string
    report_id: string
    workspace_id: string
    workspace_name: string
    environment: string
    architecture_id: string
    architecture_name: string
    architecture_version: string
    time_range: ApiTimeRange
    generated_at: string
    source_timestamps: {
      resilience_computed_at: string
      defense_layers_computed_at: string
      risk_matrix_computed_at: string
      shadowleak_scanned_at: string
      whatif_executed_at: string | null
      benchmark_executed_at_utc: string | null
    }
    provenance_summary: {
      observed_telemetry_events: number
      observed_incidents: number
      computed_shadowleak_vectors: number
      computed_flagged_vectors: number
      computed_risk_total: number
      computed_structural_incidents: number
      computed_guardrail_gaps: number
      computed_adversarial_probes: number
      simulated_whatif_status: 'SIMULATED' | 'NOT RUN'
      simulated_incidents: number
      benchmark_provenance: 'BENCHMARK' | 'UNAVAILABLE'
      benchmark_sha256_verified: boolean | null
    }
  }
  workspace_security_posture: {
    provenance: 'COMPUTED'
    node_count: number
    edge_count: number
    quarantined_node_ids: string[]
    quarantined_components: QuarantinedComponentDetail[]
    critical_components: string[]
    single_points_of_failure: string[]
    trust_boundary_crossing_count: number
    sensitive_flow_path_count: number
    max_blast_radius_score: number
  }
  resilience_analysis: ApiWorkspaceOverviewResponse['resilience']
  defense_layer_effectiveness: ApiWorkspaceOverviewResponse['defense_layers']
  observed_telemetry: {
    provenance: 'OBSERVED'
    time_range: ApiTimeRange
    totals: ApiWorkspaceOverviewResponse['attack_pressure']['totals']
    points: ApiWorkspaceOverviewResponse['attack_pressure']['points']
    observed_incidents: ApiIncidentItemResponse[]
  }
  risk_assessment: {
    provenance: ApiWorkspaceOverviewResponse['risk_matrix']['provenance']
    computed_at: string
    total_risks: number
    severity_breakdown: SeverityBreakdown
    active_matrix_cells: ApiRiskCellResponse[]
    high_and_critical_cells: ApiRiskCellResponse[]
    active_structural_incidents: ApiIncidentItemResponse[]
  }
  shadowleak_analysis: ApiWorkspaceOverviewResponse['shadowleak']
  adversarial_testing: {
    provenance: 'COMPUTED'
    total_guardrail_gaps: number
    gap_severity_breakdown: SeverityBreakdown
    guardrail_gaps: GuardrailGapItem[]
    probe_matrix: AdversarialProbeSpec[]
    note: string
  }
  whatif_simulation_results:
    | NonNullable<ApiWorkspaceOverviewResponse['active_simulation']>
    | {
        provenance: 'NOT RUN'
        simulated_incidents: ApiIncidentItemResponse[]
        available_scenarios: Array<{
          id: string
          code: string
          name: string
          category: string
          target_node_id: string
          target_node_label: string
        }>
        note: string
      }
  simulated_incidents: ApiIncidentItemResponse[]
  research_benchmark_context: {
    provenance: 'BENCHMARK'
    schema_version: string
    executed_at_utc: string
    results_sha256: string
    expected_sha256: string
    checksum_verified: boolean
    artifact_path: string | null
    experiment_count: number
  } | null
  methodology_and_limitations: {
    methodology: string[]
    limitations: string[]
  }
}

function countBySeverity(items: Array<{ severity: ApiSeverity }>): SeverityBreakdown {
  const counts: SeverityBreakdown = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  for (const item of items) {
    counts[item.severity] = (counts[item.severity] ?? 0) + 1
  }
  return counts
}

export function buildReportId(workspaceId: string, generatedAt: string): string {
  const compactTs = generatedAt.replace(/[-:T.]/g, '').slice(0, 14) || '00000000000000'
  return `NEXUS-RPT-${workspaceId.toUpperCase()}-${compactTs}`
}

export function assembleSecurityDossierPayload(params: {
  architecture: ApiArchitectureSchema
  overview: ApiWorkspaceOverviewResponse
  scenarios: ApiSimulationScenarioSpec[]
  generatedAt: string
  researchBenchmarks?: ApiResearchBenchmarksResponse | null
}): AssembledSecurityDossier {
  const { architecture, overview, scenarios, generatedAt, researchBenchmarks = null } = params

  const nodeMap = new Map(architecture.nodes.map((node) => [node.id, node]))
  const quarantinedComponents: QuarantinedComponentDetail[] = overview.quarantined_node_ids.map((id) => {
    const node = nodeMap.get(id)
    return {
      id,
      name: node?.name ?? id,
      type: node?.type ?? 'unknown',
      trustLevel: node?.trust_level ?? 'unknown',
    }
  })

  const observedIncidents = overview.incidents.incidents.filter(
    (inc) => inc.source_type === 'telemetry',
  )
  const structuralIncidents = overview.incidents.incidents.filter(
    (inc) => inc.source_type === 'structural' || inc.source_type === 'shadowleak',
  )
  const simulatedIncidents = overview.incidents.incidents.filter(
    (inc) => inc.source_type === 'whatif',
  )

  const activeMatrixCells = overview.risk_matrix.cells
    .filter((cell) => cell.count > 0)
    .sort((a, b) => b.score - a.score)
  const highAndCriticalCells = activeMatrixCells.filter((cell) => cell.score >= 10)

  const riskEntries = activeMatrixCells.flatMap((cell) => cell.entries)
  const riskSeverityBreakdown = countBySeverity(riskEntries)

  const guardrailGaps = evaluateGuardrailAudit(
    architecture,
    overview.effective_analysis,
    overview.quarantined_node_ids,
  )
  const gapSeverityBreakdown = countBySeverity(guardrailGaps)
  const probeMatrix = buildAdversarialProbeMatrix(
    architecture,
    overview.effective_analysis,
    overview.shadowleak,
    scenarios,
    overview.quarantined_node_ids,
  )

  return {
    report_metadata: {
      title: 'NEXUS AI Research & Security Dossier',
      report_id: buildReportId(overview.workspace_id, generatedAt),
      workspace_id: overview.workspace_id,
      workspace_name: overview.name,
      environment: overview.environment,
      architecture_id: architecture.architecture_id,
      architecture_name: architecture.name,
      architecture_version: architecture.version,
      time_range: overview.time_range,
      generated_at: generatedAt,
      source_timestamps: {
        resilience_computed_at: overview.resilience.computed_at,
        defense_layers_computed_at: overview.defense_layers.computed_at,
        risk_matrix_computed_at: overview.risk_matrix.computed_at,
        shadowleak_scanned_at: overview.shadowleak.scanned_at,
        whatif_executed_at: overview.active_simulation?.executed_at ?? null,
        benchmark_executed_at_utc: researchBenchmarks?.executed_at_utc ?? null,
      },
      provenance_summary: {
        observed_telemetry_events: overview.attack_pressure.totals.total_events,
        observed_incidents: observedIncidents.length,
        computed_shadowleak_vectors:
          overview.shadowleak.findings?.length ?? overview.shadowleak.vectors.length,
        computed_flagged_vectors: overview.shadowleak.flagged_count,
        computed_risk_total: overview.risk_matrix.total_risks,
        computed_structural_incidents: structuralIncidents.length,
        computed_guardrail_gaps: guardrailGaps.length,
        computed_adversarial_probes: probeMatrix.length,
        simulated_whatif_status: overview.active_simulation ? 'SIMULATED' : 'NOT RUN',
        simulated_incidents: simulatedIncidents.length,
        benchmark_provenance: researchBenchmarks ? 'BENCHMARK' : 'UNAVAILABLE',
        benchmark_sha256_verified: researchBenchmarks?.checksum_verified ?? null,
      },
    },
    workspace_security_posture: {
      provenance: 'COMPUTED',
      node_count: overview.effective_analysis.node_count,
      edge_count: overview.effective_analysis.edge_count,
      quarantined_node_ids: overview.quarantined_node_ids,
      quarantined_components: quarantinedComponents,
      critical_components: overview.effective_analysis.critical_components,
      single_points_of_failure: overview.effective_analysis.single_points_of_failure,
      trust_boundary_crossing_count:
        overview.effective_analysis.architecture_summary.trust_boundary_crossing_count,
      sensitive_flow_path_count:
        overview.effective_analysis.architecture_summary.sensitive_flow_path_count,
      max_blast_radius_score:
        overview.effective_analysis.architecture_summary.max_blast_radius_score,
    },
    resilience_analysis: overview.resilience,
    defense_layer_effectiveness: overview.defense_layers,
    observed_telemetry: {
      provenance: 'OBSERVED',
      time_range: overview.time_range,
      totals: overview.attack_pressure.totals,
      points: overview.attack_pressure.points,
      observed_incidents: observedIncidents,
    },
    risk_assessment: {
      provenance: overview.risk_matrix.provenance,
      computed_at: overview.risk_matrix.computed_at,
      total_risks: overview.risk_matrix.total_risks,
      severity_breakdown: riskSeverityBreakdown,
      active_matrix_cells: activeMatrixCells,
      high_and_critical_cells: highAndCriticalCells,
      active_structural_incidents: structuralIncidents,
    },
    shadowleak_analysis: overview.shadowleak,
    adversarial_testing: {
      provenance: 'COMPUTED',
      total_guardrail_gaps: guardrailGaps.length,
      gap_severity_breakdown: gapSeverityBreakdown,
      guardrail_gaps: guardrailGaps,
      probe_matrix: probeMatrix,
      note: 'Derived deterministically from declared component permissions, trust boundary crossings, and ShadowLeak paths. Represents structural guardrail gaps rather than live LLM exploit traces.',
    },
    whatif_simulation_results: overview.active_simulation
      ? overview.active_simulation
      : {
          provenance: 'NOT RUN',
          simulated_incidents: simulatedIncidents,
          available_scenarios: scenarios.map((s) => ({
            id: s.id,
            code: s.code,
            name: s.name,
            category: s.category,
            target_node_id: s.target_node_id,
            target_node_label: s.target_node_label,
          })),
          note: 'No active counterfactual WhatIf simulation executed on this workspace.',
        },
    simulated_incidents: simulatedIncidents,
    research_benchmark_context: researchBenchmarks
      ? {
          provenance: 'BENCHMARK',
          schema_version: researchBenchmarks.schema_version,
          executed_at_utc: researchBenchmarks.executed_at_utc,
          results_sha256: researchBenchmarks.results_sha256,
          expected_sha256: researchBenchmarks.expected_sha256,
          checksum_verified: researchBenchmarks.checksum_verified,
          artifact_path: researchBenchmarks.artifact_path ?? null,
          experiment_count: researchBenchmarks.experiment_registry.length,
        }
      : null,
    methodology_and_limitations: {
      methodology: [
        'Structural graph metrics computed deterministically using NetworkX directed graphs, articulation points, directed cut-vertices, and descendant reachability.',
        'ShadowLeak combines directed sensitive simple paths with Read-Then-Exfiltrate agent bridge tracing and localized hop/sink control scoring.',
        'Adversarial guardrail audit inspects declared node permissions, sandboxing/isolation metadata, egress DLP controls, and trust-boundary crossing declarations.',
        'WhatIf executes isolated graph counterfactuals using hop-attenuated non-additive max-path cascade propagation and ranks remediations by measured delta improvement.',
        'Telemetry metrics (Attack Pressure, Attacks Blocked, Mean Time to Contain, telemetry incidents) strictly reflect SQLite-recorded OBSERVED events.',
      ],
      limitations: [
        'ShadowLeak evaluates declared topology, classifications, permissions, and metadata; findings represent structural exposure risk and do not prove live runtime data exfiltration.',
        'Adversarial probes inspect architectural controls and counterfactual couplings; NEXUS-AI does not dispatch live LLM prompts or execute external exploit payloads.',
        'Evidence strength (0.00-1.00) reflects specification completeness and structural boundary evidence weights, not statistical confidence or exploit likelihood.',
        'Counterfactual WhatIf impacts (SIMULATED) model structural propagation and guardrail degradation rather than real production incident telemetry.',
      ],
    },
  }
}

export function buildSecurityDossierMarkdown(
  dossier: AssembledSecurityDossier,
  filter: ReportProvenanceFilter = 'ALL',
): string {
  const meta = dossier.report_metadata
  const includeComputed = filter === 'ALL' || filter === 'COMPUTED'
  const includeObserved = filter === 'ALL' || filter === 'OBSERVED'
  const includeSimulated = filter === 'ALL' || filter === 'SIMULATED'

  const lines: string[] = [
    `# ${meta.title}`,
    '',
    `- **Report ID:** \`${meta.report_id}\``,
    `- **Workspace:** ${meta.workspace_name} (\`${meta.workspace_id}\`)`,
    `- **Environment:** ${meta.environment}`,
    `- **Architecture:** ${meta.architecture_name} (\`${meta.architecture_id}@${meta.architecture_version}\`)`,
    `- **Telemetry Window:** \`${meta.time_range}\``,
    `- **Generated At (UTC):** \`${meta.generated_at}\``,
    `- **Provenance Filter:** \`${filter}\``,
    '',
    '## Provenance & Timestamp Ledger',
    '',
    '| Domain | Provenance | Source Timestamp / Status | Count / Summary |',
    '| --- | --- | --- | --- |',
    `| Workspace Posture & Resilience | \`COMPUTED\` | \`${meta.source_timestamps.resilience_computed_at}\` | ${dossier.resilience_analysis.overall_score}% (${dossier.resilience_analysis.posture_label}) |`,
    `| Defense Layers | \`COMPUTED\` | \`${meta.source_timestamps.defense_layers_computed_at}\` | ${dossier.defense_layer_effectiveness.layers.length} layers evaluated |`,
    `| Observed Attack Telemetry | \`OBSERVED\` | Window \`${meta.time_range}\` | ${meta.provenance_summary.observed_telemetry_events} events, ${meta.provenance_summary.observed_incidents} telemetry incidents |`,
    `| Risk Intelligence Matrix | \`${dossier.risk_assessment.provenance}\` | \`${meta.source_timestamps.risk_matrix_computed_at}\` | ${meta.provenance_summary.computed_risk_total} mapped risks (${meta.provenance_summary.computed_structural_incidents} structural findings) |`,
    `| ShadowLeak Structural Scan | \`${dossier.shadowleak_analysis.provenance}\` | \`${meta.source_timestamps.shadowleak_scanned_at}\` | ${dossier.shadowleak_analysis.overall_exposure_percent}% exposure (${meta.provenance_summary.computed_flagged_vectors} flagged) |`,
    `| Adversarial Guardrail Audit | \`COMPUTED\` | Structural topology audit | ${meta.provenance_summary.computed_guardrail_gaps} guardrail gaps across ${meta.provenance_summary.computed_adversarial_probes} probe categories |`,
    `| WhatIf Counterfactuals | \`${meta.provenance_summary.simulated_whatif_status}\` | \`${meta.source_timestamps.whatif_executed_at ?? 'NOT RUN'}\` | ${meta.provenance_summary.simulated_incidents} simulated incidents |`,
  ]

  if (dossier.research_benchmark_context) {
    lines.push(
      `| Stage 9C/9D Benchmarks | \`BENCHMARK\` | \`${dossier.research_benchmark_context.executed_at_utc}\` | SHA-256 \`${dossier.research_benchmark_context.results_sha256.slice(0, 16)}...\` (Verified: ${dossier.research_benchmark_context.checksum_verified ? 'YES' : 'NO'}) |`,
    )
  }
  lines.push('')

  if (includeComputed) {
    const p = dossier.workspace_security_posture
    lines.push(
      '## 1. Workspace Security Posture & Resilience (`COMPUTED`)',
      '',
      `- **Overall Resilience:** ${dossier.resilience_analysis.overall_score}% (\`${dossier.resilience_analysis.posture_label}\`)`,
      `- **Containment / Recovery:** ${dossier.resilience_analysis.containment_success}% / ${dossier.resilience_analysis.recovery_success}% (-${dossier.resilience_analysis.blast_radius_reduction}% blast surface)`,
      `- **Topology Scope:** ${p.node_count} nodes, ${p.edge_count} edges, ${p.trust_boundary_crossing_count} trust-boundary crossings, ${p.sensitive_flow_path_count} sensitive paths (max blast radius ${p.max_blast_radius_score}%)`,
      `- **Critical Components:** ${p.critical_components.join(', ') || 'None'}`,
      `- **Single Points of Failure:** ${p.single_points_of_failure.join(', ') || 'None'}`,
      `- **Quarantined Components (${p.quarantined_components.length}):** ${
        p.quarantined_components.length > 0
          ? p.quarantined_components
              .map((q) => `${q.name} (\`${q.id}\`, ${q.type}, trust=${q.trustLevel})`)
              .join('; ')
          : 'None'
      }`,
      '',
      '## 2. Defense Layer Effectiveness (`COMPUTED`)',
      '',
      '| Code | Defense Layer | Effectiveness | Status | Inspected / Blocked | Policy Note |',
      '| --- | --- | --- | --- | --- | --- |',
    )
    for (const layer of dossier.defense_layer_effectiveness.layers) {
      lines.push(
        `| ${layer.code} | ${layer.name} | ${layer.effectiveness}% | ${layer.status} | ${layer.inspected_count} / ${layer.blocked_count} | ${layer.policy_note.replace(/\|/g, '/')} |`,
      )
    }
    lines.push('')
  }

  if (includeObserved) {
    const obs = dossier.observed_telemetry
    lines.push(
      '## Observed Telemetry & Runtime Incidents (`OBSERVED`)',
      '',
      `- **Window (${obs.time_range}):** ${obs.totals.total_events} observed events · ${obs.totals.total_blocked} blocked (${obs.totals.block_rate_percent}%) · Mean containment ${obs.totals.mean_containment_ms} ms`,
      `- **Observed Telemetry Incidents (${obs.observed_incidents.length}):**`,
    )
    if (obs.observed_incidents.length === 0) {
      lines.push('  - None recorded in SQLite telemetry for the active workspace.')
    } else {
      for (const inc of obs.observed_incidents) {
        lines.push(
          `  - \`${inc.id}\` [${inc.severity} / ${inc.status}] ${inc.title} — component: ${inc.affected_component} (\`${inc.vector}\`)`,
        )
      }
    }
    lines.push('')
  }

  if (includeComputed) {
    const r = dossier.risk_assessment
    lines.push(
      '## 3. Risk Intelligence Assessment (`COMPUTED`)',
      '',
      `- **Mapped Risks:** ${r.total_risks} total (Critical: ${r.severity_breakdown.CRITICAL}, High: ${r.severity_breakdown.HIGH}, Medium: ${r.severity_breakdown.MEDIUM}, Low: ${r.severity_breakdown.LOW})`,
      '',
    )
    if (r.active_matrix_cells.length > 0) {
      lines.push('| Likelihood x Impact | Score | Count | Sample Entries |', '| --- | --- | --- | --- |')
      for (const cell of r.active_matrix_cells) {
        lines.push(
          `| ${cell.likelihood} x ${cell.impact} | ${cell.score} | ${cell.count} | ${cell.entries.slice(0, 2).map((e) => e.title.replace(/\|/g, '/')).join('; ')} |`,
        )
      }
      lines.push('')
    }
    if (r.active_structural_incidents.length > 0) {
      lines.push(`- **Active Structural / ShadowLeak Findings (${r.active_structural_incidents.length}):**`)
      for (const inc of r.active_structural_incidents.slice(0, 10)) {
        lines.push(
          `  - \`${inc.id}\` [${inc.source_type.toUpperCase()} · ${inc.severity} · ${inc.status}] ${inc.title} (${inc.affected_component})`,
        )
      }
      lines.push('')
    }

    const sl = dossier.shadowleak_analysis
    lines.push(
      '## 4. ShadowLeak Structural Exposure Findings (`COMPUTED`)',
      '',
      `- **Scan ID:** \`${sl.scan_id}\` · **Overall Exposure:** ${sl.overall_exposure_percent}% · **Flagged:** ${sl.flagged_count} · **Suppressed Redundant Relays:** ${sl.suppressed_redundant_count ?? 0}`,
      `- **Provenance Note:** Structural metadata risk only (` + '`COMPUTED`' + `); NOT confirmed runtime data exfiltration.`,
      '',
    )
    for (const vec of sl.vectors) {
      const exp = vec.explanation
      lines.push(
        `### ${vec.channel} (\`${vec.status}\` · Risk ${vec.leak_risk_percent}%)`,
        `- **Bridge Type:** \`${vec.bridge_type ?? 'directed_flow'}\` · **Path:** \`${vec.path.join(' -> ') || vec.source_agent}\``,
      )
      if (exp) {
        lines.push(
          `- **Evidence:** ${exp.evidence_strength.toFixed(2)} (${exp.evidence_strength_label}) · \`${exp.evidence_formula}\``,
          `- **Recommended Mitigation:** ${exp.recommended_mitigations[0] ?? 'Enforce guardrail controls'}`,
        )
      }
      lines.push('')
    }

    const adv = dossier.adversarial_testing
    lines.push(
      '## 5. Adversarial Guardrail Audit & Probe Matrix (`COMPUTED`)',
      '',
      `- **Guardrail Gaps Detected:** ${adv.total_guardrail_gaps} (Critical: ${adv.gap_severity_breakdown.CRITICAL}, High: ${adv.gap_severity_breakdown.HIGH}, Medium: ${adv.gap_severity_breakdown.MEDIUM}, Low: ${adv.gap_severity_breakdown.LOW})`,
      `- **Analytical Scope:** ${adv.note}`,
      '',
      '| Probe | Category | Structural Severity | Findings | Mapped Counterfactual |',
      '| --- | --- | --- | --- | --- |',
    )
    for (const probe of adv.probe_matrix) {
      lines.push(
        `| ${probe.code}: ${probe.title} | \`${probe.category}\` | ${probe.structuralSeverity} | ${probe.structuralFindingsCount} | \`${probe.mappedScenarioCode ?? 'N/A'}\` |`,
      )
    }
    lines.push('')
    if (adv.guardrail_gaps.length > 0) {
      lines.push('### Top Missing Guardrail Tokens & Boundary Gaps', '')
      for (const gap of adv.guardrail_gaps.slice(0, 8)) {
        lines.push(
          `- **[${gap.severity}] ${gap.componentName}** (\`${gap.domain}\`): Missing ${gap.missingControls.join(', ')} — ${gap.recommendation}`,
        )
      }
      lines.push('')
    }
  }

  if (includeSimulated) {
    lines.push('## 6. WhatIf Counterfactual Simulation (`SIMULATED`)', '')
    const sim = dossier.whatif_simulation_results
    if (sim.provenance === 'SIMULATED') {
      lines.push(
        `- **Simulation ID:** \`${sim.simulation_id}\` · **Executed At:** \`${sim.executed_at}\``,
        `- **Scenario:** ${sim.scenario.code} — ${sim.scenario.name} (\`${sim.scenario.category}\`) targeting **${sim.scenario.target_node_label}** (\`${sim.scenario.target_node_id}\`)`,
        `- **Resilience Shift:** ${sim.delta.baseline_resilience_score}% -> ${sim.delta.counterfactual_resilience_score}% (${sim.delta.resilience_delta}%)`,
        `- **Max / Target Blast Delta:** ${sim.delta.blast_radius_delta} / ${sim.delta.target_blast_radius_delta ?? 0} · **Privacy Exposure Delta:** +${sim.delta.privacy_exposure_delta}%`,
        `- **Quarantined Contained Nodes:** ${sim.quarantined_nodes_applied.join(', ') || 'None'}`,
      )
      if (sim.ranked_mitigations && sim.ranked_mitigations.length > 0) {
        lines.push('- **Ranked Counterfactual Mitigations:**')
        for (const m of sim.ranked_mitigations) {
          lines.push(
            `  - #${m.rank} ${m.action} (+${m.estimated_resilience_gain}% resilience, -${m.estimated_exposure_reduction}% exposure)`,
          )
        }
      }
      lines.push('')
    } else {
      lines.push(
        `- **Status:** \`NOT RUN\` — ${sim.note}`,
        `- **Available Scenarios (${sim.available_scenarios.length}):** ${sim.available_scenarios.map((s) => `\`${s.code}\` (${s.name})`).join(', ') || 'None'}`,
        '',
      )
    }
  }

  lines.push('## 7. Methodology & Limitations', '')
  for (const item of dossier.methodology_and_limitations.methodology) {
    lines.push(`- **Methodology:** ${item}`)
  }
  for (const item of dossier.methodology_and_limitations.limitations) {
    lines.push(`- **Limitation:** ${item}`)
  }
  lines.push('')

  return lines.join('\n')
}
