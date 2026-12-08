import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  Copy,
  Download,
  FileBarChart2,
  FileText,
  FlaskConical,
  Printer,
  RefreshCw,
  Shield,
  ShieldAlert,
  Swords,
} from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import { fetchResearchBenchmarks } from '../services/nexusApi'
import type {
  ApiArchitectureSchema,
  ApiSimulationScenarioSpec,
  ApiTimeRange,
  ApiWorkspaceOverviewResponse,
} from '../types/architectureApi'
import type { ApiResearchBenchmarksResponse } from '../types/researchApi'
import {
  assembleSecurityDossierPayload,
  buildSecurityDossierMarkdown,
  type ReportProvenanceFilter,
} from '../utils/reportsDossier'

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

function triggerFileDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  document.body.appendChild(link)
  link.click()
  link.remove()
  URL.revokeObjectURL(url)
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
  const [copiedMd, setCopiedMd] = useState(false)
  const [isRefreshing, setIsRefreshing] = useState(false)
  const [provenanceFilter, setProvenanceFilter] = useState<ReportProvenanceFilter>('ALL')
  const [researchBenchmarks, setResearchBenchmarks] =
    useState<ApiResearchBenchmarksResponse | null>(null)

  useEffect(() => {
    const controller = new AbortController()
    fetchResearchBenchmarks(controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setResearchBenchmarks(res)
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) {
          setResearchBenchmarks(null)
        }
      })
    return () => controller.abort()
  }, [])

  const dossier = useMemo(() => {
    if (!overview || !architecture) return null
    return assembleSecurityDossierPayload({
      architecture,
      overview,
      scenarios,
      generatedAt,
      researchBenchmarks,
    })
  }, [overview, architecture, scenarios, generatedAt, researchBenchmarks])

  const showComputed = provenanceFilter === 'ALL' || provenanceFilter === 'COMPUTED'
  const showObserved = provenanceFilter === 'ALL' || provenanceFilter === 'OBSERVED'
  const showSimulated = provenanceFilter === 'ALL' || provenanceFilter === 'SIMULATED'

  const handleRefresh = async () => {
    setIsRefreshing(true)
    try {
      await onRefreshWorkspace()
      const freshTs = new Date().toISOString()
      setGeneratedAt(freshTs)
      setExportNote('Synchronized workspace intelligence and refreshed dossier timestamp.')
    } finally {
      setIsRefreshing(false)
    }
  }

  const handleDownloadJson = () => {
    if (!overview || !architecture) return
    const nextTs = new Date().toISOString()
    setGeneratedAt(nextTs)
    const freshDossier = assembleSecurityDossierPayload({
      architecture,
      overview,
      scenarios,
      generatedAt: nextTs,
      researchBenchmarks,
    })
    triggerFileDownload(
      `nexus-security-report-${workspaceId}.json`,
      JSON.stringify(freshDossier, null, 2),
      'application/json',
    )
    setExportNote(`Exported structured JSON dossier for ${overview.name} (${workspaceId}).`)
  }

  const handleDownloadMarkdown = () => {
    if (!overview || !architecture) return
    const nextTs = new Date().toISOString()
    setGeneratedAt(nextTs)
    const freshDossier = assembleSecurityDossierPayload({
      architecture,
      overview,
      scenarios,
      generatedAt: nextTs,
      researchBenchmarks,
    })
    const md = buildSecurityDossierMarkdown(freshDossier, provenanceFilter)
    triggerFileDownload(
      `nexus-security-report-${workspaceId}.md`,
      md,
      'text/markdown;charset=utf-8',
    )
    setExportNote(
      `Exported Markdown dossier (${provenanceFilter} view) for ${overview.name}.`,
    )
  }

  const handleCopyMarkdown = async () => {
    if (!dossier) return
    try {
      await navigator.clipboard.writeText(
        buildSecurityDossierMarkdown(dossier, provenanceFilter),
      )
      setCopiedMd(true)
      setExportNote(`Copied Markdown dossier (${provenanceFilter}) to clipboard.`)
      window.setTimeout(() => setCopiedMd(false), 2000)
    } catch {
      setExportNote('Clipboard copy blocked; use Export Markdown (.md) instead.')
    }
  }

  const handleExportPdf = () => {
    const nextTs = new Date().toISOString()
    setGeneratedAt(nextTs)
    const prevTitle = document.title
    const targetTitle = dossier?.report_metadata.report_id ?? `NEXUS-RPT-${workspaceId}`
    document.title = targetTitle
    setExportNote(
      `Opened browser print dialog (${targetTitle}) — select "Save as PDF" to export.`,
    )
    const restoreTitle = () => {
      document.title = prevTitle
      window.removeEventListener('afterprint', restoreTitle)
    }
    window.addEventListener('afterprint', restoreTitle)
    window.print()
    window.setTimeout(restoreTitle, 1500)
  }

  if (isLoading && !overview) {
    return (
      <div className="space-y-4">
        <div className="h-28 rounded-xl bg-[#111A36]/60 animate-pulse" />
        <div className="h-64 rounded-xl bg-[#111A36]/40 animate-pulse" />
      </div>
    )
  }

  if (!overview || !architecture || !dossier) {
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
            Connect to the FastAPI backend to assemble verified workspace security, ShadowLeak, Risk Intelligence, Adversarial Testing, and WhatIf counterfactual reports.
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

  const meta = dossier.report_metadata
  const provSummary = meta.provenance_summary
  const computedTotalCount =
    provSummary.computed_shadowleak_vectors +
    provSummary.computed_risk_total +
    provSummary.computed_guardrail_gaps
  const observedTotalCount =
    provSummary.observed_telemetry_events + provSummary.observed_incidents
  const simulatedTotalCount =
    (overview.active_simulation ? 1 : 0) + provSummary.simulated_incidents

  const quickJumpSections = [
    { id: 'sec-posture', label: '1. Posture', visible: showComputed },
    { id: 'sec-defenses', label: '2. Defenses', visible: showComputed },
    { id: 'sec-observed', label: '3. Observed Telemetry', visible: showObserved },
    { id: 'sec-risk', label: '4. Risk Matrix', visible: showComputed },
    { id: 'sec-shadowleak', label: '5. ShadowLeak', visible: showComputed },
    { id: 'sec-adversarial', label: '6. Adversarial Audit', visible: showComputed },
    { id: 'sec-whatif', label: '7. WhatIf', visible: showSimulated },
    { id: 'sec-methodology', label: '8. Methodology', visible: true },
  ].filter((item) => item.visible)

  return (
    <div className="nexus-report-print space-y-4 pb-6">
      {/* Executive Dossier Header & Exports */}
      <CyberPanel
        title="Research & Security Dossier"
        subtitle={`${meta.workspace_name} (${meta.workspace_id}) · ${meta.environment} · Arch ${meta.architecture_id}@${meta.architecture_version} · Window ${meta.time_range}`}
        badge={provenanceFilter === 'ALL' ? 'MULTI-PROVENANCE' : provenanceFilter}
        accent="cyan"
        headerAction={
          <div className="no-print flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => void handleRefresh()}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 rounded border border-[#1E2B52] bg-[#0B132B]/90 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#AAB6D6] uppercase transition hover:border-[#22E4FF]/50 hover:text-[#EAF0FF] disabled:opacity-60"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${isRefreshing ? 'animate-spin' : ''}`} />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => void handleCopyMarkdown()}
              className="inline-flex items-center gap-1.5 rounded border border-[#34D399]/50 bg-[#10B981]/12 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#6EE7B7] uppercase transition hover:bg-[#10B981]/22"
            >
              {copiedMd ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedMd ? 'Copied MD' : 'Copy MD'}
            </button>
            <button
              type="button"
              onClick={handleDownloadMarkdown}
              className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/12 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/22"
            >
              <FileText className="h-3.5 w-3.5" />
              Export MD
            </button>
            <button
              type="button"
              onClick={handleDownloadJson}
              className="inline-flex items-center gap-1.5 rounded border border-[#3B82F6]/60 bg-[#3B82F6]/12 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#93C5FD] uppercase transition hover:bg-[#3B82F6]/22"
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
        <div className="space-y-3">
          {/* Identity & Timestamp Grid */}
          <div className="grid grid-cols-1 gap-2 rounded-lg border border-[#1E2B52]/80 bg-[#070D1D]/90 p-2.5 font-mono text-[10px] text-[#AAB6D6] sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <span className="text-[9px] uppercase text-[#7C8DB5]">REPORT ID</span>
              <div className="truncate font-semibold text-[#EAF0FF]">{meta.report_id}</div>
            </div>
            <div>
              <span className="text-[9px] uppercase text-[#7C8DB5]">GENERATED AT (UTC)</span>
              <div className="truncate font-semibold text-[#22E4FF]">{meta.generated_at}</div>
            </div>
            <div>
              <span className="text-[9px] uppercase text-[#7C8DB5]">LAST ANALYSIS / SCAN</span>
              <div className="truncate text-[#EAF0FF]">{meta.source_timestamps.shadowleak_scanned_at}</div>
            </div>
            <div>
              <span className="text-[9px] uppercase text-[#7C8DB5]">BENCHMARK PROVENANCE</span>
              <div className="truncate text-[#6EE7B7]">
                {dossier.research_benchmark_context
                  ? `SHA-256 ${dossier.research_benchmark_context.results_sha256.slice(0, 12)}… (${dossier.research_benchmark_context.checksum_verified ? 'VERIFIED' : 'MISMATCH'})`
                  : 'Optional benchmark feed not loaded'}
              </div>
            </div>
          </div>

          {/* Provenance Summary Badges */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
              <StatusPill label={`COMPUTED POSTURE · ${computedTotalCount} ITEMS`} tone="emerald" />
              <StatusPill
                label={`OBSERVED TELEMETRY · ${provSummary.observed_telemetry_events} EVENTS / ${provSummary.observed_incidents} INCIDENTS`}
                tone="cyan"
              />
              <StatusPill
                label={
                  overview.active_simulation
                    ? `SIMULATED · ${overview.active_simulation.scenario.code}`
                    : 'WHATIF NOT RUN'
                }
                tone={overview.active_simulation ? 'violet' : 'neutral'}
              />
            </div>
            {exportNote && (
              <span className="no-print font-mono text-[10px] text-[#34D399]">{exportNote}</span>
            )}
          </div>

          {/* Interactive Provenance Filter & Section Jump Bar */}
          <div className="no-print flex flex-wrap items-center justify-between gap-2 border-t border-[#1E2B52]/70 pt-2.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="mr-1 font-mono text-[9px] uppercase text-[#7C8DB5]">
                PROVENANCE VIEW:
              </span>
              {(
                [
                  { id: 'ALL', label: 'All Evidence' },
                  { id: 'COMPUTED', label: `Computed (${computedTotalCount})` },
                  { id: 'OBSERVED', label: `Observed (${observedTotalCount})` },
                  { id: 'SIMULATED', label: `Simulated (${simulatedTotalCount})` },
                ] as Array<{ id: ReportProvenanceFilter; label: string }>
              ).map((tab) => {
                const active = provenanceFilter === tab.id
                return (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setProvenanceFilter(tab.id)}
                    className={`rounded border px-2 py-0.5 font-mono text-[10px] transition ${
                      active
                        ? 'border-[#22E4FF]/70 bg-[#22E4FF]/15 text-[#22E4FF]'
                        : 'border-[#1E2B52] bg-[#0A1022]/75 text-[#AAB6D6] hover:border-[#22E4FF]/40 hover:text-[#EAF0FF]'
                    }`}
                  >
                    {tab.label}
                  </button>
                )
              })}
            </div>

            <nav aria-label="Dossier Sections" className="flex flex-wrap items-center gap-1">
              {quickJumpSections.map((sec) => (
                <a
                  key={sec.id}
                  href={`#${sec.id}`}
                  className="rounded border border-[#1E2B52]/90 bg-[#080E20] px-2 py-0.5 font-mono text-[9.5px] text-[#AAB6D6] transition hover:border-[#22E4FF]/45 hover:text-[#22E4FF]"
                >
                  {sec.label}
                </a>
              ))}
            </nav>
          </div>
        </div>
      </CyberPanel>

      {/* Sections 1 & 2: Computed Security Posture & Defense Layers */}
      {showComputed && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <div id="sec-posture">
            <CyberPanel
              title="1. Workspace Security Posture & Resilience"
              subtitle={`Structural graph metrics & containment · ${overview.resilience.provenance === 'SIMULATED' ? 'Simulated' : 'Computed'} ${overview.resilience.computed_at}`}
              badge={overview.resilience.provenance}
              accent="cyan"
            >
              <div className="grid grid-cols-2 gap-2.5 font-mono text-xs sm:grid-cols-3">
                <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                  <div className="text-[9px] text-[#AAB6D6]">OVERALL RESILIENCE</div>
                  <div className="mt-1 text-lg font-bold text-[#22E4FF]">
                    {overview.resilience.overall_score}%
                  </div>
                  <div className="text-[9px] text-[#AAB6D6]">
                    {overview.resilience.posture_label}
                  </div>
                </div>
                <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                  <div className="text-[9px] text-[#AAB6D6]">CONTAINMENT / RECOVERY</div>
                  <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                    {overview.resilience.containment_success}% /{' '}
                    {overview.resilience.recovery_success}%
                  </div>
                  <div className="text-[9px] text-[#34D399]">
                    -{overview.resilience.blast_radius_reduction}% blast surface
                  </div>
                </div>
                <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5">
                  <div className="text-[9px] text-[#AAB6D6]">TOPOLOGY &amp; SPOFS</div>
                  <div className="mt-1 text-sm font-bold text-[#EAF0FF]">
                    {dossier.workspace_security_posture.node_count} nodes ·{' '}
                    {dossier.workspace_security_posture.edge_count} edges
                  </div>
                  <div className="text-[9px] text-[#FF8FA3]">
                    {dossier.workspace_security_posture.single_points_of_failure.length} SPOFs ·{' '}
                    {dossier.workspace_security_posture.quarantined_components.length} quarantined
                  </div>
                </div>
              </div>

              <div className="nexus-print-card mt-3 space-y-1.5 rounded border border-[#1E2B52]/75 bg-[#060B18]/90 p-2.5 font-mono text-[10px] text-[#AAB6D6]">
                <div>
                  <strong className="text-[#EAF0FF]">Critical Components:</strong>{' '}
                  {dossier.workspace_security_posture.critical_components.join(', ') || 'None'}
                </div>
                <div>
                  <strong className="text-[#EAF0FF]">Single Points of Failure:</strong>{' '}
                  {dossier.workspace_security_posture.single_points_of_failure.join(', ') || 'None'}
                </div>
                <div>
                  <strong className="text-[#EAF0FF]">Active Quarantine Inventory:</strong>{' '}
                  {dossier.workspace_security_posture.quarantined_components.length === 0 ? (
                    'None isolated'
                  ) : (
                    <span className="text-[#FDE68A]">
                      {dossier.workspace_security_posture.quarantined_components
                        .map((q) => `${q.name} [${q.type}, trust=${q.trustLevel}]`)
                        .join(' · ')}
                    </span>
                  )}
                </div>
              </div>
            </CyberPanel>
          </div>

          <div id="sec-defenses">
            <CyberPanel
              title="2. Defense Layer Effectiveness"
              subtitle={`Structural & runtime guardrail evaluation · ${overview.defense_layers.provenance === 'SIMULATED' ? 'Simulated' : 'Computed'} ${overview.defense_layers.computed_at}`}
              badge={overview.defense_layers.provenance}
              accent="blue"
            >
              <div className="space-y-1.5">
                {overview.defense_layers.layers.map((layer) => (
                  <div
                    key={layer.id}
                    className="nexus-print-card flex items-center justify-between gap-2 rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 px-2.5 py-1.5 text-[11px]"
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
                      <div className="text-[9px] text-[#AAB6D6]">
                        {layer.status} · {layer.blocked_count}/{layer.inspected_count}
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </CyberPanel>
          </div>
        </div>
      )}

      {/* Section 3: Strictly Isolated OBSERVED Telemetry & Runtime Incidents */}
      {showObserved && (
        <div id="sec-observed">
          <CyberPanel
            title="3. Observed Attack Telemetry & Runtime Incidents"
            subtitle={`SQLite persisted telemetry strictly isolated from structural & counterfactual models · Window ${timeRange}`}
            badge="OBSERVED"
            accent="cyan"
          >
            <div className="space-y-3">
              <div className="grid grid-cols-2 gap-2.5 font-mono text-xs sm:grid-cols-4">
                <div className="nexus-print-card rounded border border-[#22E4FF]/30 bg-[#081523]/85 p-2.5">
                  <div className="text-[9px] text-[#7DD3FC]">OBSERVED EVENTS</div>
                  <div className="mt-1 text-lg font-bold text-[#EAF0FF]">
                    {dossier.observed_telemetry.totals.total_events}
                  </div>
                </div>
                <div className="nexus-print-card rounded border border-[#22E4FF]/30 bg-[#081523]/85 p-2.5">
                  <div className="text-[9px] text-[#7DD3FC]">ATTACKS BLOCKED</div>
                  <div className="mt-1 text-lg font-bold text-[#34D399]">
                    {dossier.observed_telemetry.totals.total_blocked}
                  </div>
                </div>
                <div className="nexus-print-card rounded border border-[#22E4FF]/30 bg-[#081523]/85 p-2.5">
                  <div className="text-[9px] text-[#7DD3FC]">BLOCK RATE</div>
                  <div className="mt-1 text-lg font-bold text-[#22E4FF]">
                    {dossier.observed_telemetry.totals.block_rate_percent}%
                  </div>
                </div>
                <div className="nexus-print-card rounded border border-[#22E4FF]/30 bg-[#081523]/85 p-2.5">
                  <div className="text-[9px] text-[#7DD3FC]">MEAN CONTAINMENT</div>
                  <div className="mt-1 text-lg font-bold text-[#EAF0FF]">
                    {dossier.observed_telemetry.totals.mean_containment_ms} ms
                  </div>
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between font-mono text-[10px] text-[#AAB6D6]">
                  <span>
                    OBSERVED TELEMETRY INCIDENTS (
                    {dossier.observed_telemetry.observed_incidents.length})
                  </span>
                  <StatusPill label="SQLITE OBSERVED ONLY" tone="cyan" />
                </div>
                {dossier.observed_telemetry.observed_incidents.length === 0 ? (
                  <p className="rounded border border-[#1E2B52]/70 bg-[#081123]/70 px-3 py-2 font-mono text-[10.5px] text-[#AAB6D6]">
                    No observed runtime telemetry incidents recorded in this workspace window.
                  </p>
                ) : (
                  <div className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
                    {dossier.observed_telemetry.observed_incidents.map((inc) => (
                      <div
                        key={inc.id}
                        className="nexus-print-card rounded border border-[#22E4FF]/35 bg-[#081523]/75 px-3 py-2 text-[11px]"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                          <StatusPill label={inc.severity} severity={inc.severity} />
                          <span className="text-[#7DD3FC]">{inc.status}</span>
                        </div>
                        <div className="mt-1 font-semibold text-[#EAF0FF]">{inc.title}</div>
                        <div className="font-mono text-[9.5px] text-[#AAB6D6]">
                          Component: {inc.affected_component} · Vector: {inc.vector}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </CyberPanel>
        </div>
      )}

      {/* Section 4: Risk Intelligence */}
      {showComputed && (
        <div id="sec-risk">
          <CyberPanel
            title="4. Risk Intelligence Matrix & Structural Incidents"
            subtitle={`${dossier.risk_assessment.total_risks} mapped risks · ${dossier.risk_assessment.active_structural_incidents.length} structural/ShadowLeak items (OBSERVED & SIMULATED separated)`}
            badge={overview.risk_matrix.provenance}
            accent="critical"
            headerAction={
              <Link
                to="/risk-intelligence"
                className="no-print inline-flex items-center gap-1 font-mono text-[10px] text-[#22E4FF] hover:underline"
              >
                Open Risk Workspace <ArrowUpRight className="h-3 w-3" />
              </Link>
            }
          >
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-2 gap-2 font-mono sm:grid-cols-4">
                {(
                  [
                    { label: 'CRITICAL', count: dossier.risk_assessment.severity_breakdown.CRITICAL, cls: 'text-[#FF4D6A]' },
                    { label: 'HIGH', count: dossier.risk_assessment.severity_breakdown.HIGH, cls: 'text-[#FF8FA3]' },
                    { label: 'MEDIUM', count: dossier.risk_assessment.severity_breakdown.MEDIUM, cls: 'text-[#FBBF24]' },
                    { label: 'LOW', count: dossier.risk_assessment.severity_breakdown.LOW, cls: 'text-[#6EE7B7]' },
                  ] as const
                ).map((bucket) => (
                  <div
                    key={bucket.label}
                    className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 px-2.5 py-2"
                  >
                    <div className="text-[9px] text-[#AAB6D6]">{bucket.label} RISKS</div>
                    <div className={`mt-0.5 text-base font-bold ${bucket.cls}`}>{bucket.count}</div>
                  </div>
                ))}
              </div>

              <div className="grid grid-cols-1 gap-3 lg:grid-cols-2">
                <div className="space-y-1.5">
                  <div className="font-mono text-[10px] text-[#AAB6D6]">
                    ACTIVE RISK MATRIX CELLS ({dossier.risk_assessment.active_matrix_cells.length})
                  </div>
                  {dossier.risk_assessment.active_matrix_cells.length === 0 ? (
                    <p className="text-xs text-[#AAB6D6]">No active risk matrix entries mapped.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {dossier.risk_assessment.active_matrix_cells.map((cell) => (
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
                            {cell.entries.slice(0, 3).map((e) => `${e.component}: ${e.title}`).join(' · ')}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="space-y-1.5">
                  <div className="font-mono text-[10px] text-[#AAB6D6]">
                    STRUCTURAL &amp; SHADOWLEAK INCIDENTS (
                    {dossier.risk_assessment.active_structural_incidents.length})
                  </div>
                  {dossier.risk_assessment.active_structural_incidents.length === 0 ? (
                    <p className="text-xs text-[#AAB6D6]">No structural/ShadowLeak incidents present.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {dossier.risk_assessment.active_structural_incidents.slice(0, 6).map((inc) => (
                        <div
                          key={inc.id}
                          className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[10px]">
                            <div className="flex items-center gap-1.5">
                              <StatusPill label={inc.severity} severity={inc.severity} />
                              <span className="text-[#22E4FF]">{inc.source_type.toUpperCase()}</span>
                            </div>
                            <span className="text-[#AAB6D6]">{inc.status}</span>
                          </div>
                          <div className="mt-1 text-[11px] font-medium text-[#EAF0FF]">
                            {inc.title}
                          </div>
                          <div className="font-mono text-[9.5px] text-[#AAB6D6]">
                            {inc.affected_component} · {inc.vector}
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          </CyberPanel>
        </div>
      )}

      {/* Section 5: ShadowLeak Findings & Evidence */}
      {showComputed && (
        <div id="sec-shadowleak">
          <CyberPanel
            title="5. ShadowLeak Structural Exposure Findings"
            subtitle={`Overall exposure ${overview.shadowleak.overall_exposure_percent}% · ${overview.shadowleak.flagged_count} flagged · ${overview.shadowleak.suppressed_redundant_count ?? 0} redundant relays suppressed · NOT observed exfiltration`}
            badge={overview.shadowleak.provenance}
            accent="violet"
            headerAction={
              <Link
                to="/shadowleak"
                className="no-print inline-flex items-center gap-1 font-mono text-[10px] text-[#F0ABFC] hover:underline"
              >
                Open ShadowLeak <ArrowUpRight className="h-3 w-3" />
              </Link>
            }
          >
            <div className="space-y-2.5">
              {overview.shadowleak.vectors.length === 0 ? (
                <p className="text-xs text-[#AAB6D6]">No ShadowLeak structural exposure paths flagged.</p>
              ) : (
                overview.shadowleak.vectors.map((vec) => {
                  const exp = vec.explanation
                  return (
                    <div
                      key={vec.id}
                      className="nexus-print-card rounded-md border border-[#1E2B52] bg-[#0A1022]/85 p-3 text-xs"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2">
                          <StatusPill
                            label={vec.status}
                            tone={vec.status === 'FLAGGED' ? 'critical' : 'violet'}
                          />
                          {exp && <StatusPill label={exp.severity} severity={exp.severity} />}
                          <span className="font-semibold text-[#EAF0FF]">{vec.channel}</span>
                          <span className="font-mono text-[10px] text-[#22E4FF]">
                            [{vec.bridge_type ?? 'directed_flow'}]
                          </span>
                        </div>
                        <span className="font-mono text-[11px] text-[#F0ABFC]">
                          Risk {vec.leak_risk_percent}%
                          {exp
                            ? ` · Evidence ${exp.evidence_strength.toFixed(2)} (${exp.evidence_strength_label})`
                            : ''}
                        </span>
                      </div>

                      <div className="mt-1.5 font-mono text-[10px] text-[#AAB6D6]">
                        Path:{' '}
                        <span className="text-[#EAF0FF]">
                          {vec.path.length > 0 ? vec.path.join(' → ') : vec.source_agent}
                        </span>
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
                })
              )}
            </div>
          </CyberPanel>
        </div>
      )}

      {/* Section 6: Adversarial Testing Guardrail Audit & Probe Matrix */}
      {showComputed && (
        <div id="sec-adversarial">
          <CyberPanel
            title="6. Adversarial Guardrail Audit & Structural Probe Matrix"
            subtitle={`${dossier.adversarial_testing.total_guardrail_gaps} guardrail control gaps across ${dossier.adversarial_testing.probe_matrix.length} attack categories`}
            badge={dossier.adversarial_testing.provenance}
            accent="blue"
            headerAction={
              <Link
                to="/adversarial"
                className="no-print inline-flex items-center gap-1 font-mono text-[10px] text-[#6EE7B7] hover:underline"
              >
                Open Adversarial Lab <ArrowUpRight className="h-3 w-3" />
              </Link>
            }
          >
            <div className="space-y-3 text-xs">
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
                {dossier.adversarial_testing.probe_matrix.map((probe) => (
                  <div
                    key={probe.id}
                    className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5"
                  >
                    <div className="flex items-center justify-between gap-1 font-mono text-[9.5px]">
                      <span className="text-[#22E4FF]">{probe.code}</span>
                      <StatusPill label={probe.structuralSeverity} severity={probe.structuralSeverity} />
                    </div>
                    <div className="mt-1 flex items-center gap-1.5 font-semibold text-[#EAF0FF]">
                      <Swords className="h-3.5 w-3.5 shrink-0 text-[#6EE7B7]" />
                      <span className="truncate">{probe.title}</span>
                    </div>
                    <div className="mt-1 font-mono text-[10px] text-[#AAB6D6]">
                      {probe.structuralFindingsCount} structural signals · Scenario{' '}
                      <span className="text-[#F0ABFC]">{probe.mappedScenarioCode ?? 'N/A'}</span>
                    </div>
                  </div>
                ))}
              </div>

              <div className="space-y-1.5">
                <div className="font-mono text-[10px] text-[#AAB6D6]">
                  PRIORITY MISSING GUARDRAILS ({dossier.adversarial_testing.total_guardrail_gaps} TOTAL ·
                  CRITICAL {dossier.adversarial_testing.gap_severity_breakdown.CRITICAL} · HIGH{' '}
                  {dossier.adversarial_testing.gap_severity_breakdown.HIGH})
                </div>
                {dossier.adversarial_testing.guardrail_gaps.length === 0 ? (
                  <p className="text-xs text-[#6EE7B7]">
                    No missing canonical guardrail controls detected on active non-quarantined nodes.
                  </p>
                ) : (
                  <div className="grid grid-cols-1 gap-1.5 md:grid-cols-2">
                    {dossier.adversarial_testing.guardrail_gaps.slice(0, 6).map((gap) => (
                      <div
                        key={gap.gapId}
                        className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                          <StatusPill label={gap.severity} severity={gap.severity} />
                          <span className="text-[#22E4FF]">{gap.domain}</span>
                        </div>
                        <div className="mt-1 font-semibold text-[#EAF0FF]">
                          {gap.componentName}{' '}
                          <span className="font-mono text-[9.5px] text-[#AAB6D6]">
                            ({gap.componentType})
                          </span>
                        </div>
                        <div className="text-[10.5px] text-[#AAB6D6]">
                          Missing: {gap.missingControls.join(', ')}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </CyberPanel>
        </div>
      )}

      {/* Section 7: WhatIf Counterfactual Simulation (SIMULATED / NOT RUN) */}
      {showSimulated && (
        <div id="sec-whatif">
          <CyberPanel
            title="7. WhatIf Counterfactual Simulation Report"
            subtitle={
              overview.active_simulation
                ? `${overview.active_simulation.scenario.code}: ${overview.active_simulation.scenario.name} · Target: ${overview.active_simulation.scenario.target_node_label} · Executed ${overview.active_simulation.executed_at}`
                : 'No active counterfactual simulation executed'
            }
            badge={overview.active_simulation ? 'SIMULATED' : 'NOT RUN'}
            accent={overview.active_simulation ? 'critical' : 'violet'}
            headerAction={
              <Link
                to="/whatif"
                className="no-print inline-flex items-center gap-1 font-mono text-[10px] text-[#F0ABFC] hover:underline"
              >
                Open WhatIf Lab <ArrowUpRight className="h-3 w-3" />
              </Link>
            }
          >
            {!overview.active_simulation ? (
              <div className="nexus-print-card flex flex-col items-center justify-center gap-2 rounded border border-dashed border-[#1E2B52] p-5 text-center text-xs text-[#AAB6D6]">
                <Shield className="h-5 w-5 text-[#8B5CF6]" />
                <span>
                  WhatIf status is STANDBY (`NOT RUN`). Execute any counterfactual scenario in WhatIf Lab to include simulated blast deltas and ranked mitigations here.
                </span>
                {scenarios.length > 0 && (
                  <div className="font-mono text-[10px] text-[#AAB6D6]">
                    Available scenarios: {scenarios.map((s) => `${s.code} (${s.target_node_label})`).join(' · ')}
                  </div>
                )}
              </div>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-2 font-mono text-[10px] sm:grid-cols-4">
                  <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                    <div className="text-[9px] text-[#AAB6D6]">RESILIENCE</div>
                    <div className="font-bold text-[#F0ABFC]">
                      {overview.active_simulation.delta.baseline_resilience_score}% →{' '}
                      {overview.active_simulation.delta.counterfactual_resilience_score}%
                    </div>
                  </div>
                  <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                    <div className="text-[9px] text-[#AAB6D6]">TARGET BLAST Δ</div>
                    <div className="font-bold text-[#FF8FA3]">
                      {(overview.active_simulation.delta.target_blast_radius_delta ?? 0) >= 0
                        ? '+'
                        : ''}
                      {overview.active_simulation.delta.target_blast_radius_delta ?? 0}
                    </div>
                  </div>
                  <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                    <div className="text-[9px] text-[#AAB6D6]">PRIVACY Δ</div>
                    <div className="font-bold text-[#F0ABFC]">
                      +{overview.active_simulation.delta.privacy_exposure_delta}%
                    </div>
                  </div>
                  <div className="nexus-print-card rounded border border-[#1E2B52] bg-[#0A1022] p-2">
                    <div className="text-[9px] text-[#AAB6D6]">CASCADING NODES</div>
                    <div className="font-bold text-[#EAF0FF]">
                      {overview.active_simulation.delta.cascading_affected_count ??
                        overview.active_simulation.cascade_impacts?.length ??
                        0}{' '}
                      ({overview.active_simulation.quarantined_nodes_applied.length} quarantined)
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
                        className="nexus-print-card rounded border border-[#10B981]/30 bg-[#081F1A]/65 px-2.5 py-1.5 text-[10.5px] text-[#A7F3D0]"
                      >
                        #{m.rank} <strong>{m.action}</strong> (+{m.estimated_resilience_gain}%
                        resilience, -{m.estimated_exposure_reduction}% exposure)
                      </div>
                    ))}
                  </div>
                )}

                {dossier.simulated_incidents.length > 0 && (
                  <div className="space-y-1">
                    <div className="font-mono text-[9px] text-[#F0ABFC]">
                      SIMULATED COUNTERFACTUAL INCIDENTS ({dossier.simulated_incidents.length})
                    </div>
                    {dossier.simulated_incidents.slice(0, 4).map((inc) => (
                      <div
                        key={inc.id}
                        className="nexus-print-card rounded border border-[#8B5CF6]/35 bg-[#150E2A]/75 px-2.5 py-1.5 text-[10.5px] text-[#E9D5FF]"
                      >
                        [{inc.severity}] {inc.title} — {inc.affected_component}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </CyberPanel>
        </div>
      )}

      {/* Section 8: Methodology, Provenance Guarantees, Benchmarks & Limitations */}
      <div id="sec-methodology">
        <CyberPanel
          title="8. Methodology, Provenance Guarantees & Limitations"
          subtitle="Strict audit boundary between OBSERVED telemetry, COMPUTED architecture intelligence, SIMULATED counterfactuals, and BENCHMARK verification"
          badge="AUDIT NOTICE"
          accent="blue"
        >
          <div className="grid grid-cols-1 gap-3 text-[11px] text-[#AAB6D6] md:grid-cols-2">
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-[#22E4FF]">
                <FileBarChart2 className="h-3.5 w-3.5" />
                ANALYTICAL METHODOLOGY
              </div>
              <ul className="list-disc space-y-1 pl-4">
                {dossier.methodology_and_limitations.methodology.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 font-mono text-[10px] font-semibold text-[#FF8FA3]">
                <ShieldAlert className="h-3.5 w-3.5" />
                PROVENANCE &amp; LIMITATIONS
              </div>
              <ul className="list-disc space-y-1 pl-4">
                {dossier.methodology_and_limitations.limitations.map((item, idx) => (
                  <li key={idx}>{item}</li>
                ))}
              </ul>
            </div>
          </div>

          {dossier.research_benchmark_context && (
            <div className="nexus-print-card mt-3 flex flex-wrap items-center justify-between gap-2 rounded border border-[#10B981]/35 bg-[#071A19]/80 px-3 py-2 font-mono text-[10px] text-[#A7F3D0]">
              <span className="inline-flex items-center gap-1.5">
                <FlaskConical className="h-3.5 w-3.5 text-[#34D399]" />
                Stage 9C/9D Empirical Reference ({dossier.research_benchmark_context.experiment_count}{' '}
                experiments · Schema {dossier.research_benchmark_context.schema_version}) · SHA-256{' '}
                {dossier.research_benchmark_context.results_sha256.slice(0, 16)}…
              </span>
              <Link
                to="/research-lab"
                className="no-print inline-flex items-center gap-1 text-[#22E4FF] hover:underline"
              >
                View Research Lab <ArrowUpRight className="h-3 w-3" />
              </Link>
            </div>
          )}
        </CyberPanel>
      </div>
    </div>
  )
}
