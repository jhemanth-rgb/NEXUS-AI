import {
  AlertTriangle,
  Download,
  FileBarChart2,
  Printer,
  RefreshCw,
  Shield,
  ShieldAlert,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import type {
  ApiArchitectureSchema,
  ApiSimulationScenarioSpec,
  ApiTimeRange,
  ApiWorkspaceOverviewResponse,
} from '../types/architectureApi'

interface ReportsPageProps {
  workspaceId: string
  timeRange: ApiTimeRange
  connectionStatus: BackendConnectionStatus
  architecture: ApiArchitectureSchema | null
  overview: ApiWorkspaceOverviewResponse | null
  scenarios: ApiSimulationScenarioSpec[]
  isLoading: boolean
  onRefreshWorkspace: () => Promise<void>
}

export function ReportsPage({
  workspaceId,
  timeRange,
  connectionStatus,
  architecture,
  overview,
  scenarios,
  isLoading,
  onRefreshWorkspace,
}: ReportsPageProps) {
  const [generatedAt, setGeneratedAt] = useState<string>(() => new Date().toISOString())
  const [exportNote, setExportNote] = useState<string | null>(null)

  const reportPayload = useMemo(() => {
    if (!overview) return null
    return {
      report_metadata: {
        title: 'NEXUS AI Architecture Security, Exposure & Counterfactual Dossier',
        workspace_id: overview.workspace_id,
        workspace_name: overview.name,
        environment: overview.environment,
        time_range: timeRange,
        generated_at: generatedAt,
        provenance_summary: {
          observed_telemetry_events: overview.attack_pressure.totals.total_events,
          computed_shadowleak_findings: overview.shadowleak.findings?.length ?? overview.shadowleak.vectors.length,
          computed_risk_total: overview.risk_matrix.total_risks,
          simulated_whatif_status: overview.active_simulation ? 'SIMULATED' : 'NOT RUN',
        },
      },
      workspace_security_posture: {
        node_count: overview.effective_analysis.node_count,
        edge_count: overview.effective_analysis.edge_count,
        quarantined_node_ids: overview.quarantined_node_ids,
        critical_components: overview.effective_analysis.critical_components,
        single_points_of_failure: overview.effective_analysis.single_points_of_failure,
        max_blast_radius_score: overview.effective_analysis.architecture_summary.max_blast_radius_score,
        provenance: 'COMPUTED',
      },
      resilience_analysis: overview.resilience,
      defense_layer_effectiveness: overview.defense_layers,
      observed_telemetry: {
        ...overview.attack_pressure,
        provenance: 'OBSERVED',
      },
      risk_assessment: {
        total_risks: overview.risk_matrix.total_risks,
        provenance: overview.risk_matrix.provenance,
        computed_at: overview.risk_matrix.computed_at,
        high_and_critical_cells: overview.risk_matrix.cells.filter(
          (cell) => cell.count > 0 && cell.score >= 10,
        ),
        active_structural_incidents: overview.incidents.incidents.filter(
          (inc) => inc.source_type !== 'whatif',
        ),
      },
      shadowleak_analysis: overview.shadowleak,
      whatif_simulation_results: overview.active_simulation
        ? overview.active_simulation
        : {
            provenance: 'NOT RUN',
            available_scenarios: scenarios.map((s) => ({
              id: s.id,
              code: s.code,
              name: s.name,
              category: s.category,
            })),
            note: 'No active counterfactual WhatIf simulation executed on this workspace.',
          },
      methodology_and_limitations: {
        methodology: [
          'Structural graph metrics computed deterministically using NetworkX directed graphs, articulation points, directed cut-vertices, and descendant reachability.',
          'ShadowLeak combines directed sensitive simple paths with Read-Then-Exfiltrate agent bridge tracing and localized hop/sink control scoring.',
          'WhatIf executes isolated graph counterfactuals using hop-attenuated non-additive max-path cascade propagation and ranks remediations by measured delta improvement.',
          'Telemetry metrics (Attack Pressure, Attacks Blocked, Mean Time to Contain) strictly reflect SQLite-recorded OBSERVED events.',
        ],
        limitations: [
          'ShadowLeak evaluates declared topology, classifications, permissions, and metadata; findings represent structural exposure risk and do not prove live runtime data exfiltration.',
          'Evidence strength (0.00-1.00) reflects specification completeness and structural boundary evidence weights, not statistical confidence or exploit likelihood.',
          'Counterfactual WhatIf impacts (SIMULATED) model structural propagation and guardrail degradation rather than real production incident telemetry.',
        ],
      },
    }
  }, [overview, timeRange, generatedAt, scenarios])

  const handleDownloadJson = () => {
    if (!reportPayload) return
    const nextTs = new Date().toISOString()
    setGeneratedAt(nextTs)
    const serialized = JSON.stringify(
      {
        ...reportPayload,
        report_metadata: {
          ...reportPayload.report_metadata,
          generated_at: nextTs,
        },
      },
      null,
      2,
    )
    const blob = new Blob([serialized], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `nexus-security-report-${workspaceId}.json`
    document.body.appendChild(link)
    link.click()
    link.remove()
    URL.revokeObjectURL(url)
    setExportNote(`Exported JSON dossier for ${overview?.name ?? workspaceId}.`)
  }

  const handleExportPdf = () => {
    setGeneratedAt(new Date().toISOString())
    setExportNote('Opened browser print dialog (choose "Save as PDF" to export formatted dossier).')
    window.print()
  }

  const structuralIncidents = useMemo(
    () =>
      (overview?.incidents.incidents ?? []).filter((inc) => inc.source_type !== 'whatif'),
    [overview?.incidents.incidents],
  )

  const topRiskCells = useMemo(
    () =>
      (overview?.risk_matrix.cells ?? [])
        .filter((cell) => cell.count > 0 && cell.score >= 10)
        .sort((a, b) => b.score - a.score),
    [overview?.risk_matrix.cells],
  )

  if (isLoading && !overview) {
    return (
      <div className="space-y-4">
        <div className="h-28 rounded-xl bg-[#111A36]/60 animate-pulse" />
        <div className="h-64 rounded-xl bg-[#111A36]/40 animate-pulse" />
      </div>
    )
  }

  if (!overview || !architecture) {
    return (
      <CyberPanel
        title="Security & Research Reporting"
        subtitle={`Workspace ${workspaceId}`}
        badge={connectionStatus === 'disconnected' ? 'OFFLINE' : 'NOT RUN'}
        accent="critical"
      >
        <div className="flex flex-col items-center justify-center gap-3 py-12 text-center">
          <AlertTriangle className="h-8 w-8 text-[#FF4D6A]" />
          <div className="font-display text-sm font-bold text-[#EAF0FF] uppercase">
            Report Generation Unavailable
          </div>
          <p className="max-w-md text-xs text-[#AAB6D6]">
            Connect to the FastAPI backend to assemble verified workspace security, ShadowLeak, and counterfactual simulation reports.
          </p>
          <button
            type="button"
            onClick={() => void onRefreshWorkspace()}
            className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry Connection
          </button>
        </div>
      </CyberPanel>
    )
  }

  return (
    <div className="nexus-report-print space-y-4 pb-6">
      {/* Report Header & Export Controls */}
      <CyberPanel
        title="Research & Security Dossier"
        subtitle={`${overview.name} (${overview.workspace_id}) · ${overview.environment} · Window ${timeRange}`}
        badge="COMPUTED"
        accent="cyan"
        headerAction={
          <div className="no-print flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleDownloadJson}
              className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/12 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/22"
            >
              <Download className="h-3.5 w-3.5" />
              Export JSON
            </button>
            <button
              type="button"
              onClick={handleExportPdf}
              className="inline-flex items-center gap-1.5 rounded border border-[#8B5CF6]/65 bg-[#8B5CF6]/20 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#E9D5FF] uppercase transition hover:bg-[#8B5CF6]/35"
            >
              <Printer className="h-3.5 w-3.5" />
              Export PDF
            </button>
          </div>
        }
      >
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex flex-wrap items-center gap-2 font-mono text-[10px] text-[#AAB6D6]">
            <span>
              Generated: <strong className="text-[#EAF0FF]">{generatedAt}</strong>
            </span>
            <span>·</span>
            <StatusPill label="COMPUTED POSTURE" tone="emerald" />
            <StatusPill
              label={`OBSERVED EVENTS: ${overview.attack_pressure.totals.total_events}`}
              tone="cyan"
            />
            <StatusPill
              label={overview.active_simulation ? 'WHATIF SIMULATED' : 'WHATIF NOT RUN'}
              tone={overview.active_simulation ? 'violet' : 'neutral'}
            />
          </div>
          {exportNote && (
            <span className="no-print font-mono text-[10px] text-[#34D399]">{exportNote}</span>
          )}
        </div>
      </CyberPanel>

      {/* Section 1: Workspace Security Posture & Resilience */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <CyberPanel
          title="1. Workspace Security Posture & Resilience"
          subtitle="Structural graph topology and survivability indices"
          badge={overview.resilience.provenance}
          accent="cyan"
        >
          <div className="grid grid-cols-2 gap-2.5 font-mono text-xs sm:grid-cols-3">
            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
              <div className="text-[9px] text-[#AAB6D6]">OVERALL RESILIENCE</div>
              <div className="mt-1 text-lg font-bold text-[#22E4FF]">
                {overview.resilience.overall_score}%
              </div>
              <div className="text-[9px] text-[#AAB6D6]">{overview.resilience.posture_label}</div>
            </div>
            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
              <div className="text-[9px] text-[#AAB6D6]">CONTAINMENT / RECOVERY</div>
              <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                {overview.resilience.containment_success}% / {overview.resilience.recovery_success}%
              </div>
              <div className="text-[9px] text-[#34D399]">
                -{overview.resilience.blast_radius_reduction}% blast surface
              </div>
            </div>
            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
              <div className="text-[9px] text-[#AAB6D6]">TOPOLOGY &amp; SPOFS</div>
              <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                {overview.effective_analysis.node_count} nodes · {overview.effective_analysis.edge_count} edges
              </div>
              <div className="text-[9px] text-[#FF8FA3]">
                {overview.effective_analysis.single_points_of_failure.length} SPOFs ·{' '}
                {overview.quarantined_node_ids.length} quarantined
              </div>
            </div>
          </div>

          <div className="mt-3 rounded border border-[#1E2B52]/75 bg-[#060B18]/90 p-2.5 font-mono text-[10px] text-[#AAB6D6]">
            <div>
              <strong className="text-[#EAF0FF]">Critical Components:</strong>{' '}
              {overview.effective_analysis.critical_components.join(', ') || 'None'}
            </div>
            <div className="mt-1">
              <strong className="text-[#EAF0FF]">Single Points of Failure:</strong>{' '}
              {overview.effective_analysis.single_points_of_failure.join(', ') || 'None'}
            </div>
          </div>
        </CyberPanel>

        {/* Section 2: Defense Layers & Observed Telemetry */}
        <CyberPanel
          title="2. Defense Effectiveness & Observed Telemetry"
          subtitle="Guardrail posture paired strictly with SQLite observed attack telemetry"
          badge={overview.defense_layers.provenance}
          accent="blue"
        >
          <div className="space-y-1.5">
            {overview.defense_layers.layers.map((layer) => (
              <div
                key={layer.id}
                className="flex items-center justify-between gap-2 rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 px-2.5 py-1.5 text-[11px]"
              >
                <div className="min-w-0">
                  <div className="font-semibold text-[#EAF0FF]">
                    {layer.name}{' '}
                    <span className="font-mono text-[9px] text-[#22E4FF]">({layer.code})</span>
                  </div>
                  <div className="truncate text-[10px] text-[#AAB6D6]">{layer.policy_note}</div>
                </div>
                <div className="shrink-0 text-right font-mono">
                  <div className="font-bold text-[#EAF0FF]">{layer.effectiveness}%</div>
                  <div className="text-[9px] text-[#AAB6D6]">{layer.status}</div>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 rounded border border-[#22E4FF]/35 bg-[#081523]/80 px-2.5 py-2 font-mono text-[10px]">
            <StatusPill label="OBSERVED TELEMETRY" tone="cyan" />
            <span className="text-[#EAF0FF]">
              Events ({timeRange}): <strong>{overview.attack_pressure.totals.total_events}</strong> · Blocked:{' '}
              <strong>{overview.attack_pressure.totals.total_blocked}</strong> · MTTC:{' '}
              <strong>{overview.attack_pressure.totals.mean_containment_ms}ms</strong>
            </span>
          </div>
        </CyberPanel>
      </div>

      {/* Section 3: ShadowLeak Findings & Evidence */}
      <CyberPanel
        title="3. ShadowLeak Structural Exposure Findings"
        subtitle={`Overall structural exposure ${overview.shadowleak.overall_exposure_percent}% · ${overview.shadowleak.flagged_count} flagged · NOT observed exfiltration`}
        badge={overview.shadowleak.provenance}
        accent="violet"
      >
        <div className="space-y-2.5">
          {overview.shadowleak.vectors.map((vec) => {
            const exp = vec.explanation
            return (
              <div
                key={vec.id}
                className="nexus-print-card rounded-md border border-[#1E2B52] bg-[#0A1022]/85 p-3 text-xs"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill label={vec.status} tone={vec.status === 'FLAGGED' ? 'critical' : 'violet'} />
                    {exp && <StatusPill label={exp.severity} severity={exp.severity} />}
                    <span className="font-semibold text-[#EAF0FF]">{vec.channel}</span>
                    <span className="font-mono text-[10px] text-[#22E4FF]">
                      [{vec.bridge_type ?? 'directed_flow'}]
                    </span>
                  </div>
                  <span className="font-mono text-[11px] text-[#F0ABFC]">
                    Risk {vec.leak_risk_percent}%
                    {exp ? ` · Evidence ${exp.evidence_strength.toFixed(2)} (${exp.evidence_strength_label})` : ''}
                  </span>
                </div>

                <div className="mt-1.5 font-mono text-[10px] text-[#AAB6D6]">
                  Path: <span className="text-[#EAF0FF]">{vec.source_agent}</span>
                  {exp?.trust_boundary_exit ? (
                    <>
                      {' '}
                      · Exit: <span className="text-[#FFD1D9]">{exp.trust_boundary_exit}</span>
                    </>
                  ) : null}
                </div>

                {exp && (
                  <div className="mt-2 space-y-1 text-[10.5px] text-[#AAB6D6]">
                    <div className="font-mono text-[9px] text-[#22E4FF]">
                      Formula: {exp.evidence_formula}
                    </div>
                    <ul className="list-disc space-y-0.5 pl-4 text-[#EAF0FF]/90">
                      {exp.reasoning.slice(0, 3).map((r, idx) => (
                        <li key={idx}>{r}</li>
                      ))}
                    </ul>
                    <div className="text-[#34D399]">
                      Mitigation: {exp.recommended_mitigations[0]}
                    </div>
                  </div>
                )}
              </div>
            )
          })}
        </div>
      </CyberPanel>

      {/* Section 4: Risk Assessment & WhatIf Simulation Results */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <CyberPanel
          title="4. Risk Matrix & Computed Structural Findings"
          subtitle={`${overview.risk_matrix.total_risks} mapped risks · ${structuralIncidents.length} structural/ShadowLeak items (simulated events excluded)`}
          badge={overview.risk_matrix.provenance}
          accent="critical"
        >
          <div className="space-y-2 text-xs">
            <div className="font-mono text-[10px] text-[#AAB6D6]">
              HIGH &amp; CRITICAL MATRIX CELLS (SCORE ≥ 10)
            </div>
            {topRiskCells.length === 0 ? (
              <p className="text-xs text-[#AAB6D6]">No high/critical cells mapped.</p>
            ) : (
              <div className="space-y-1.5">
                {topRiskCells.slice(0, 4).map((cell) => (
                  <div
                    key={`${cell.impact}-${cell.likelihood}`}
                    className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2"
                  >
                    <div className="flex items-center justify-between font-mono text-[10px]">
                      <span className="text-[#EAF0FF]">
                        Impact {cell.impact} × Likelihood {cell.likelihood} (Score {cell.score})
                      </span>
                      <span className="text-[#FF8FA3]">{cell.count} entries</span>
                    </div>
                    <div className="mt-1 text-[10.5px] text-[#AAB6D6]">
                      {cell.entries.slice(0, 2).map((e) => e.title).join(' · ')}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </CyberPanel>

        <CyberPanel
          title="5. WhatIf Counterfactual Simulation Report"
          subtitle={
            overview.active_simulation
              ? `${overview.active_simulation.scenario.code}: ${overview.active_simulation.scenario.name}`
              : 'No active counterfactual simulation executed'
          }
          badge={overview.active_simulation ? 'SIMULATED' : 'NOT RUN'}
          accent={overview.active_simulation ? 'critical' : 'violet'}
        >
          {!overview.active_simulation ? (
            <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded border border-dashed border-[#1E2B52] p-5 text-center text-xs text-[#AAB6D6]">
              <Shield className="h-5 w-5 text-[#8B5CF6]" />
              <span>
                WhatIf status is STANDBY (`NOT RUN`). Execute a counterfactual scenario from Overview or WhatIf Lab to include simulated cascade deltas in this dossier.
              </span>
            </div>
          ) : (
            <div className="space-y-2 text-xs">
              <div className="grid grid-cols-3 gap-2 font-mono text-[10px]">
                <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                  <div className="text-[9px] text-[#AAB6D6]">RESILIENCE</div>
                  <div className="font-bold text-[#F0ABFC]">
                    {overview.active_simulation.delta.baseline_resilience_score}% →{' '}
                    {overview.active_simulation.delta.counterfactual_resilience_score}%
                  </div>
                </div>
                <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                  <div className="text-[9px] text-[#AAB6D6]">TARGET BLAST Δ</div>
                  <div className="font-bold text-[#FF8FA3]">
                    {(overview.active_simulation.delta.target_blast_radius_delta ?? 0) >= 0 ? '+' : ''}
                    {overview.active_simulation.delta.target_blast_radius_delta ?? 0}
                  </div>
                </div>
                <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                  <div className="text-[9px] text-[#AAB6D6]">PRIVACY Δ</div>
                  <div className="font-bold text-[#F0ABFC]">
                    +{overview.active_simulation.delta.privacy_exposure_delta}%
                  </div>
                </div>
              </div>
              {overview.active_simulation.ranked_mitigations && (
                <div className="space-y-1">
                  <div className="font-mono text-[9px] text-[#34D399]">
                    RANKED COUNTERFACTUAL MITIGATIONS
                  </div>
                  {overview.active_simulation.ranked_mitigations.map((m) => (
                    <div
                      key={`${m.rank}-${m.target_component}`}
                      className="rounded border border-[#10B981]/30 bg-[#081F1A]/65 px-2 py-1 text-[10px] text-[#A7F3D0]"
                    >
                      #{m.rank} {m.action} (+{m.estimated_resilience_gain}% resilience, -
                      {m.estimated_exposure_reduction}% exposure)
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </CyberPanel>
      </div>

      {/* Section 5: Methodology & Limitations */}
      <CyberPanel
        title="6. Methodology, Provenance Guarantees & Limitations"
        subtitle="Audit boundary between OBSERVED telemetry, COMPUTED structure, and SIMULATED counterfactuals"
        badge="COMPUTED"
        accent="blue"
      >
        <div className="grid grid-cols-1 gap-3 text-[11px] text-[#AAB6D6] md:grid-cols-2">
          <div className="space-y-1.5">
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-[#22E4FF]">
              <FileBarChart2 className="h-3.5 w-3.5" />
              ANALYTICAL METHODOLOGY
            </div>
            <ul className="list-disc space-y-1 pl-4">
              <li>
                <strong>NetworkX Topology Intelligence:</strong> Computes articulation points, directed cut-vertices, descendants blast radius, and trust-tier crossings directly from validated workspace schemas.
              </li>
              <li>
                <strong>ShadowLeak Tracing:</strong> Evaluates directed multi-hop flows plus Read-Then-Exfiltrate bridges with hop-localized guardrail credits and redundant relay suppression.
              </li>
              <li>
                <strong>WhatIf Cascade Engine:</strong> Executes deterministic hop-attenuated max-path propagation without state accumulation across repeated runs.
              </li>
            </ul>
          </div>
          <div className="space-y-1.5">
            <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-[#FF8FA3]">
              <ShieldAlert className="h-3.5 w-3.5" />
              PROVENANCE &amp; LIMITATIONS
            </div>
            <ul className="list-disc space-y-1 pl-4">
              <li>
                <strong>No Runtime Exfiltration Claims:</strong> ShadowLeak reports <em>structural exposure risk</em> from architecture metadata, not confirmed production leaks.
              </li>
              <li>
                <strong>Evidence Strength vs. Confidence:</strong> Scores (0.00–1.00) represent specification completeness and declared control evidence, never empirical exploit probability.
              </li>
              <li>
                <strong>Zero Simulated-as-Observed Leakage:</strong> Counterfactual simulations (<code>SIMULATED</code>) and structural scans (<code>COMPUTED</code>) are strictly separated from SQLite telemetry (<code>OBSERVED</code>).
              </li>
            </ul>
          </div>
        </div>
      </CyberPanel>
    </div>
  )
}
