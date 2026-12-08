import {
  AlertTriangle,
  ArrowDownUp,
  ExternalLink,
  FlaskConical,
  Lock,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import { DefenseLayersPanel } from '../components/overview/DefenseLayersPanel'
import { IncidentStreamPanel } from '../components/overview/IncidentStreamPanel'
import { ResilienceCore } from '../components/overview/ResilienceCore'
import { RiskMatrixPanel } from '../components/overview/RiskMatrixPanel'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiIncidentItemResponse,
  ApiIncidentStatusUpdateRequest,
  ApiRiskCellResponse,
  ApiSeverity,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'
import {
  buildComponentRiskRows,
  DEFAULT_INCIDENT_FILTERS,
  DEFAULT_RISK_FILTERS,
  filterAndSortComponentRisks,
  filterIncidentsForTriage,
  type ComponentRiskFilterState,
  type IncidentTriageFilterState,
  type RiskSortField,
} from '../utils/riskIntelligence'

interface RiskIntelligencePageProps {
  workspaceId: string
  workspaces: ApiWorkspaceSummaryItem[]
  canWriteWorkspace: boolean
  searchQuery: string
  connectionStatus: BackendConnectionStatus
  architecture: ApiArchitectureSchema | null
  overview: ApiWorkspaceOverviewResponse | null
  savedAnalysis: ApiArchitectureAnalysisResponse | null
  isLoadingWorkspace: boolean
  isRunningWhatIf: boolean
  mutatingNodeId: string | null
  updatingLayerId: string | null
  updatingIncidentId: string | null
  errorMessage: string | null
  onRefreshWorkspace: () => Promise<void>
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => Promise<boolean>
  onSaveDefensePolicy: (layerId: string, policyNote: string) => Promise<boolean>
  onUpdateIncidentStatus: (
    incidentId: string,
    status: ApiIncidentStatusUpdateRequest['status'],
  ) => Promise<boolean>
}

export function RiskIntelligencePage({
  workspaceId,
  workspaces,
  canWriteWorkspace,
  searchQuery,
  connectionStatus,
  architecture,
  overview,
  savedAnalysis,
  isLoadingWorkspace,
  isRunningWhatIf,
  mutatingNodeId,
  updatingLayerId,
  updatingIncidentId,
  errorMessage,
  onRefreshWorkspace,
  onToggleQuarantine,
  onSaveDefensePolicy,
  onUpdateIncidentStatus,
}: RiskIntelligencePageProps) {
  const navigate = useNavigate()
  const [selectedCellCoords, setSelectedCellCoords] = useState<{
    impact: number
    likelihood: number
  } | null>(null)
  const [selectedComponentId, setSelectedComponentId] = useState<string | null>(null)
  const [riskFilters, setRiskFilters] = useState<ComponentRiskFilterState>(DEFAULT_RISK_FILTERS)
  const [sortField, setSortField] = useState<RiskSortField>('matrixScore')
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc')
  const [incidentFilters, setIncidentFilters] =
    useState<IncidentTriageFilterState>(DEFAULT_INCIDENT_FILTERS)
  const [actionBanner, setActionBanner] = useState<{
    tone: 'success' | 'error'
    text: string
  } | null>(null)

  const workspaceMeta = workspaces.find((w) => w.id === workspaceId) ?? null
  const effectiveAnalysis = overview?.effective_analysis ?? savedAnalysis
  const riskMatrix = overview?.risk_matrix ?? null
  const resilience = overview?.resilience ?? null
  const defenseLayers = overview?.defense_layers ?? null
  const incidentsResponse = overview?.incidents ?? null
  const quarantinedIds = useMemo(
    () => overview?.quarantined_node_ids ?? [],
    [overview?.quarantined_node_ids],
  )

  const selectedRiskCell = useMemo<ApiRiskCellResponse | null>(() => {
    const cells = riskMatrix?.cells ?? []
    if (cells.length === 0) return null
    if (selectedCellCoords) {
      const found = cells.find(
        (c) =>
          c.impact === selectedCellCoords.impact &&
          c.likelihood === selectedCellCoords.likelihood,
      )
      if (found) return found
    }
    return cells.find((c) => c.count > 0) ?? cells[0]
  }, [riskMatrix?.cells, selectedCellCoords])

  const allComponentRows = useMemo(
    () =>
      buildComponentRiskRows(
        architecture,
        effectiveAnalysis,
        riskMatrix,
        incidentsResponse?.incidents ?? [],
        defenseLayers?.layers ?? [],
        quarantinedIds,
      ),
    [
      architecture,
      effectiveAnalysis,
      riskMatrix,
      incidentsResponse?.incidents,
      defenseLayers?.layers,
      quarantinedIds,
    ],
  )

  const effectiveRiskFilters = useMemo<ComponentRiskFilterState>(
    () => ({
      ...riskFilters,
      search: riskFilters.search.trim() ? riskFilters.search : searchQuery,
    }),
    [riskFilters, searchQuery],
  )

  const filteredComponentRows = useMemo(
    () =>
      filterAndSortComponentRisks(
        allComponentRows,
        effectiveRiskFilters,
        sortField,
        sortDirection,
      ),
    [allComponentRows, effectiveRiskFilters, sortField, sortDirection],
  )

  const inspectedComponent = useMemo(() => {
    if (allComponentRows.length === 0) return null
    if (selectedComponentId) {
      const match = allComponentRows.find((r) => r.id === selectedComponentId)
      if (match) return match
    }
    return filteredComponentRows[0] ?? allComponentRows[0] ?? null
  }, [allComponentRows, filteredComponentRows, selectedComponentId])

  const effectiveIncidentFilters = useMemo<IncidentTriageFilterState>(
    () => ({
      ...incidentFilters,
      search: incidentFilters.search.trim() ? incidentFilters.search : searchQuery,
    }),
    [incidentFilters, searchQuery],
  )

  const filteredIncidents = useMemo(
    () =>
      filterIncidentsForTriage(incidentsResponse?.incidents ?? [], effectiveIncidentFilters),
    [incidentsResponse?.incidents, effectiveIncidentFilters],
  )

  const filteredIncidentsResponse = useMemo(
    () =>
      incidentsResponse
        ? {
            ...incidentsResponse,
            incidents: filteredIncidents,
          }
        : null,
    [incidentsResponse, filteredIncidents],
  )

  const criticalMatrixCount = useMemo(
    () =>
      (riskMatrix?.cells ?? []).reduce(
        (acc, cell) =>
          acc + cell.entries.filter((e) => e.severity === 'CRITICAL' || e.severity === 'HIGH').length,
        0,
      ),
    [riskMatrix?.cells],
  )

  const defenseSummary = useMemo(() => {
    const layers = defenseLayers?.layers ?? []
    if (layers.length === 0) {
      return { avgEffectiveness: 0, totalBlocked: 0, stressedCount: 0 }
    }
    const avg =
      layers.reduce((sum, l) => sum + l.effectiveness, 0) / Math.max(1, layers.length)
    const blocked = layers.reduce((sum, l) => sum + l.blocked_count, 0)
    const stressed = layers.filter((l) => l.status === 'STRESSED').length
    return {
      avgEffectiveness: Number(avg.toFixed(1)),
      totalBlocked: blocked,
      stressedCount: stressed,
    }
  }, [defenseLayers?.layers])

  const incidentSummary = useMemo(() => {
    const list = incidentsResponse?.incidents ?? []
    const investigating = list.filter((i) => i.status === 'INVESTIGATING').length
    const simulated = list.filter((i) => i.source_type === 'whatif').length
    const observed = list.filter((i) => i.source_type === 'telemetry').length
    return { total: list.length, investigating, simulated, observed }
  }, [incidentsResponse?.incidents])

  const handleSortToggle = (field: RiskSortField) => {
    if (sortField === field) {
      setSortDirection((prev) => (prev === 'desc' ? 'asc' : 'desc'))
    } else {
      setSortField(field)
      setSortDirection(field === 'name' ? 'asc' : 'desc')
    }
  }

  const handleSelectMatrixCell = (cell: ApiRiskCellResponse) => {
    setSelectedCellCoords({ impact: cell.impact, likelihood: cell.likelihood })
    setRiskFilters((prev) => ({
      ...prev,
      matrixCell:
        cell.count > 0 ? { impact: cell.impact, likelihood: cell.likelihood } : null,
    }))
    if (cell.entries[0]?.component_id) {
      setSelectedComponentId(cell.entries[0].component_id)
    }
  }

  const handleQuarantineAction = async (nodeId: string, currentlyIsolated: boolean) => {
    const ok = await onToggleQuarantine(nodeId, currentlyIsolated)
    setActionBanner(
      ok
        ? {
            tone: 'success',
            text: `${nodeId} ${currentlyIsolated ? 'quarantine released' : 'isolated via quarantine'}; risk matrix & resilience recalculated.`,
          }
        : {
            tone: 'error',
            text: `Failed to update quarantine state for ${nodeId}.`,
          },
    )
  }

  const handleSavePolicyAction = async (layerId: string, note: string) => {
    const ok = await onSaveDefensePolicy(layerId, note)
    setActionBanner(
      ok
        ? {
            tone: 'success',
            text: `Defense policy updated for layer '${layerId}'.`,
          }
        : {
            tone: 'error',
            text: `Failed to save defense policy for '${layerId}'.`,
          },
    )
  }

  const handleUpdateIncidentAction = async (
    incidentId: string,
    status: ApiIncidentStatusUpdateRequest['status'],
  ) => {
    const ok = await onUpdateIncidentStatus(incidentId, status)
    setActionBanner(
      ok
        ? {
            tone: 'success',
            text: `Incident '${incidentId}' transitioned to ${status}.`,
          }
        : {
            tone: 'error',
            text: `Failed to transition incident '${incidentId}' to ${status}.`,
          },
    )
  }

  const hasRiskFilters =
    riskFilters.search.trim() !== '' ||
    riskFilters.severity !== 'ALL' ||
    riskFilters.spofOnly ||
    riskFilters.activeIncidentsOnly ||
    riskFilters.quarantinedOnly ||
    riskFilters.matrixCell !== null

  const hasIncidentFilters =
    incidentFilters.search.trim() !== '' ||
    incidentFilters.severity !== 'ALL' ||
    incidentFilters.status !== 'ALL' ||
    incidentFilters.sourceType !== 'ALL'

  if (connectionStatus === 'disconnected' && !overview) {
    return (
      <div className="space-y-4 pb-6">
        <CyberPanel
          title="Risk Intelligence Unavailable"
          subtitle="Unable to reach FastAPI backend risk, resilience, or incident endpoints"
          badge="OFFLINE"
          accent="critical"
        >
          <div className="flex flex-col items-center justify-center gap-3 py-10 text-center">
            <AlertTriangle className="h-8 w-8 text-[#FF4D6A]" />
            <p className="max-w-md font-mono text-xs text-[#FFB3C0]">
              {errorMessage || 'Backend connection lost while loading workspace risk intelligence.'}
            </p>
            <button
              type="button"
              onClick={() => {
                void onRefreshWorkspace()
              }}
              className="rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-xs font-semibold text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
            >
              Retry Connection
            </button>
          </div>
        </CyberPanel>
      </div>
    )
  }

  return (
    <div className="space-y-4 pb-6">
      {/* Top Provenance Separation Header */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-2.5 text-xs">
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
          <StatusPill label={resilience?.provenance ?? 'COMPUTED'} tone="cyan" />
          <span className="text-[#EAF0FF]">
            Workspace: <strong>{workspaceMeta?.name ?? workspaceId}</strong>
          </span>
          <span className="text-[#AAB6D6]">
            · Risk matrix & SPOFs are <strong className="text-[#22E4FF]">COMPUTED</strong>; quarantine
            states & telemetry are <strong className="text-[#34D399]">OBSERVED</strong>; WhatIf
            markers are <strong className="text-[#F0ABFC]">SIMULATED</strong>.
          </span>
        </div>
        {!canWriteWorkspace && (
          <StatusPill label="READ-ONLY (VIEWER)" tone="neutral" />
        )}
      </div>

      {/* Inline Action Feedback Banner */}
      {actionBanner && (
        <div
          role="status"
          className={`flex items-center justify-between gap-3 rounded-xl border px-4 py-2 font-mono text-xs ${
            actionBanner.tone === 'success'
              ? 'border-[#10B981]/55 bg-[#081F1A]/90 text-[#A7F3D0]'
              : 'border-[#FF4D6A]/55 bg-[#1B0D1D]/90 text-[#FFD1D9]'
          }`}
        >
          <span>{actionBanner.text}</span>
          <button
            type="button"
            aria-label="Dismiss status message"
            onClick={() => setActionBanner(null)}
            className="rounded p-0.5 opacity-80 hover:opacity-100"
          >
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {/* KPI Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Mapped Matrix Risks
            </span>
            <StatusPill label={riskMatrix?.provenance ?? 'COMPUTED'} tone="violet" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {riskMatrix?.total_risks ?? 0}
            </span>
            <span className="font-mono text-[11px] text-[#FF8FA3]">
              {criticalMatrixCount} Critical/High
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Resilience Score
            </span>
            <StatusPill
              label={resilience?.provenance ?? 'COMPUTED'}
              tone={resilience?.provenance === 'SIMULATED' ? 'violet' : 'cyan'}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {resilience ? `${resilience.overall_score}%` : '—'}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {resilience?.posture_label ?? 'Loading'}
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Critical & SPOF Nodes
            </span>
            <StatusPill label="COMPUTED" tone="critical" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {effectiveAnalysis?.critical_components.length ?? 0}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {effectiveAnalysis?.single_points_of_failure.length ?? 0} SPOFs ·{' '}
              {quarantinedIds.length} isolated
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Defense Guardrails
            </span>
            <StatusPill label={defenseLayers?.provenance ?? 'COMPUTED'} tone="blue" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {defenseSummary.avgEffectiveness}%
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              {defenseSummary.totalBlocked} blocked · {defenseSummary.stressedCount} stressed
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Incident Posture
            </span>
            <StatusPill
              label={
                incidentSummary.simulated > 0
                  ? 'MIXED'
                  : incidentSummary.observed > 0
                    ? 'OBSERVED'
                    : 'COMPUTED'
              }
              tone={incidentSummary.investigating > 0 ? 'critical' : 'emerald'}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {incidentSummary.investigating}
            </span>
            <span className="font-mono text-[11px] text-[#AAB6D6]">
              open / {incidentSummary.total} total ({incidentSummary.simulated} simulated)
            </span>
          </div>
        </div>
      </div>

      {/* Row 1: Resilience Core | Interactive 5x5 Risk Matrix | Defense Layers & Policy Controls */}
      <div className="grid grid-cols-1 items-stretch gap-4 xl:grid-cols-12">
        <div className="xl:col-span-4">
          <ResilienceCore
            resilience={resilience}
            isLoading={isLoadingWorkspace}
            simulationRunning={isRunningWhatIf || overview?.active_simulation !== null}
          />
        </div>

        <div className="xl:col-span-4">
          <RiskMatrixPanel
            riskMatrix={riskMatrix}
            selectedCell={selectedRiskCell}
            isLoading={isLoadingWorkspace}
            onSelectCell={handleSelectMatrixCell}
            onSelectNode={(nodeId) => setSelectedComponentId(nodeId)}
          />
        </div>

        <div className="xl:col-span-4">
          <DefenseLayersPanel
            defenseLayers={defenseLayers}
            searchQuery={searchQuery}
            isLoading={isLoadingWorkspace}
            canWriteWorkspace={canWriteWorkspace}
            updatingLayerId={updatingLayerId}
            onSavePolicy={handleSavePolicyAction}
          />
        </div>
      </div>

      {/* Row 2: Component Risk Table + Component-Level Risk Inspector */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-8">
          <CyberPanel
            title="Component Risk Register"
            subtitle="Sortable architectural blast radius, SPOF status & 5×5 matrix risk coordinates"
            badge={`${filteredComponentRows.length} / ${allComponentRows.length} NODES · COMPUTED`}
            accent="blue"
          >
            <div className="space-y-3">
              {/* Risk Table Filters */}
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex flex-1 flex-wrap items-center gap-2">
                  <div className="relative min-w-[200px] flex-1 sm:max-w-xs">
                    <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#AAB6D6]/70" />
                    <input
                      id="risk-component-search"
                      type="text"
                      value={riskFilters.search}
                      onChange={(e) =>
                        setRiskFilters((prev) => ({ ...prev, search: e.target.value }))
                      }
                      placeholder="Filter components or matrix risks..."
                      aria-label="Filter component risk table"
                      className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] py-1.5 pr-3 pl-8 font-mono text-xs text-[#EAF0FF] placeholder:text-[#AAB6D6]/50 focus:border-[#22E4FF] focus:outline-none"
                    />
                  </div>

                  <select
                    aria-label="Filter components by matrix severity"
                    value={riskFilters.severity}
                    onChange={(e) =>
                      setRiskFilters((prev) => ({
                        ...prev,
                        severity: e.target.value as ApiSeverity | 'ALL' | 'UNMAPPED',
                      }))
                    }
                    className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
                  >
                    <option value="ALL">All Severities</option>
                    <option value="CRITICAL">CRITICAL (&gt;=15)</option>
                    <option value="HIGH">HIGH (10–14)</option>
                    <option value="MEDIUM">MEDIUM (6–9)</option>
                    <option value="LOW">LOW (&lt;6)</option>
                    <option value="UNMAPPED">Unmapped / Isolated</option>
                  </select>
                </div>

                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                  <button
                    type="button"
                    aria-pressed={riskFilters.spofOnly}
                    onClick={() =>
                      setRiskFilters((prev) => ({ ...prev, spofOnly: !prev.spofOnly }))
                    }
                    className={`rounded border px-2 py-1 transition ${
                      riskFilters.spofOnly
                        ? 'border-[#F59E0B] bg-[#F59E0B]/20 text-[#FDE68A]'
                        : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6]'
                    }`}
                  >
                    SPOFs Only
                  </button>
                  <button
                    type="button"
                    aria-pressed={riskFilters.activeIncidentsOnly}
                    onClick={() =>
                      setRiskFilters((prev) => ({
                        ...prev,
                        activeIncidentsOnly: !prev.activeIncidentsOnly,
                      }))
                    }
                    className={`rounded border px-2 py-1 transition ${
                      riskFilters.activeIncidentsOnly
                        ? 'border-[#FF4D6A] bg-[#FF4D6A]/20 text-[#FFB3C0]'
                        : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6]'
                    }`}
                  >
                    Active Incidents
                  </button>
                  <button
                    type="button"
                    aria-pressed={riskFilters.quarantinedOnly}
                    onClick={() =>
                      setRiskFilters((prev) => ({
                        ...prev,
                        quarantinedOnly: !prev.quarantinedOnly,
                      }))
                    }
                    className={`rounded border px-2 py-1 transition ${
                      riskFilters.quarantinedOnly
                        ? 'border-[#10B981] bg-[#10B981]/20 text-[#A7F3D0]'
                        : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6]'
                    }`}
                  >
                    Quarantined
                  </button>
                  {hasRiskFilters && (
                    <button
                      type="button"
                      onClick={() => setRiskFilters(DEFAULT_RISK_FILTERS)}
                      className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#111A36] px-2 py-1 text-[#22E4FF] hover:border-[#22E4FF]"
                    >
                      <RotateCcw className="h-3 w-3" />
                      Reset
                    </button>
                  )}
                </div>
              </div>

              {riskFilters.matrixCell && (
                <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#8B5CF6]/55 bg-[#120A20] px-3 py-1.5 font-mono text-[11px] text-[#DDD6FE]">
                  <span>
                    Filtered to Matrix Cell{' '}
                    <strong>
                      I{riskFilters.matrixCell.impact} × L{riskFilters.matrixCell.likelihood}
                    </strong>{' '}
                    (Score {riskFilters.matrixCell.impact * riskFilters.matrixCell.likelihood})
                  </span>
                  <button
                    type="button"
                    onClick={() => setRiskFilters((prev) => ({ ...prev, matrixCell: null }))}
                    className="rounded border border-[#8B5CF6]/50 px-2 py-0.5 text-[10px] hover:bg-[#8B5CF6]/20"
                  >
                    Clear Cell Filter
                  </button>
                </div>
              )}

              {isLoadingWorkspace && allComponentRows.length === 0 ? (
                <div className="space-y-2">
                  {[0, 1, 2, 3].map((i) => (
                    <div key={i} className="h-12 animate-pulse rounded bg-[#111A36]/60" />
                  ))}
                </div>
              ) : filteredComponentRows.length === 0 ? (
                <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-6 text-center font-mono text-xs text-[#AAB6D6]">
                  {allComponentRows.length === 0
                    ? 'No components loaded for the active workspace.'
                    : 'No components match the current risk filters.'}
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-xs">
                    <thead>
                      <tr className="border-b border-[#1E2B52] font-mono text-[10px] tracking-[0.06em] text-[#AAB6D6]/85 uppercase">
                        <th className="py-2 pr-3">
                          <button
                            type="button"
                            onClick={() => handleSortToggle('name')}
                            className="inline-flex items-center gap-1 hover:text-[#22E4FF]"
                          >
                            Component
                            <ArrowDownUp className="h-3 w-3" />
                          </button>
                        </th>
                        <th className="py-2 pr-3">
                          <button
                            type="button"
                            onClick={() => handleSortToggle('matrixScore')}
                            className="inline-flex items-center gap-1 hover:text-[#22E4FF]"
                          >
                            Matrix Score
                            <ArrowDownUp className="h-3 w-3" />
                          </button>
                        </th>
                        <th className="py-2 pr-3">
                          <button
                            type="button"
                            onClick={() => handleSortToggle('blastScore')}
                            className="inline-flex items-center gap-1 hover:text-[#22E4FF]"
                          >
                            Blast Score
                            <ArrowDownUp className="h-3 w-3" />
                          </button>
                        </th>
                        <th className="py-2 pr-3">
                          <button
                            type="button"
                            onClick={() => handleSortToggle('criticality')}
                            className="inline-flex items-center gap-1 hover:text-[#22E4FF]"
                          >
                            Criticality
                            <ArrowDownUp className="h-3 w-3" />
                          </button>
                        </th>
                        <th className="py-2 pr-3">
                          <button
                            type="button"
                            onClick={() => handleSortToggle('downstreamCount')}
                            className="inline-flex items-center gap-1 hover:text-[#22E4FF]"
                          >
                            Reach
                            <ArrowDownUp className="h-3 w-3" />
                          </button>
                        </th>
                        <th className="py-2">
                          <button
                            type="button"
                            onClick={() => handleSortToggle('activeIncidentCount')}
                            className="inline-flex items-center gap-1 hover:text-[#22E4FF]"
                          >
                            Incidents
                            <ArrowDownUp className="h-3 w-3" />
                          </button>
                        </th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[#1E2B52]/60">
                      {filteredComponentRows.map((row) => {
                        const isSelected = inspectedComponent?.id === row.id
                        return (
                          <tr
                            key={row.id}
                            onClick={() => setSelectedComponentId(row.id)}
                            className={`cursor-pointer transition ${
                              isSelected
                                ? 'bg-[#111A36]/90 ring-1 ring-inset ring-[#22E4FF]/55'
                                : 'hover:bg-[#0D1630]/75'
                            }`}
                          >
                            <td className="py-2.5 pr-3">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="font-display font-semibold text-[#EAF0FF]">
                                  {row.name}
                                </span>
                                {row.isSpof && (
                                  <span className="rounded border border-[#F59E0B]/50 bg-[#F59E0B]/10 px-1 py-0.5 font-mono text-[9px] text-[#FDE68A]">
                                    SPOF
                                  </span>
                                )}
                                {row.isQuarantined && (
                                  <span className="rounded border border-[#10B981]/50 bg-[#10B981]/10 px-1 py-0.5 font-mono text-[9px] text-[#A7F3D0]">
                                    QUARANTINED
                                  </span>
                                )}
                              </div>
                              <div className="font-mono text-[10px] text-[#AAB6D6]/75">
                                {row.type} · trust: {row.trustLevel}
                              </div>
                            </td>
                            <td className="py-2.5 pr-3 font-mono">
                              {row.matrixScore !== null && row.matrixSeverity ? (
                                <div className="flex items-center gap-1.5">
                                  <StatusPill
                                    label={`${row.matrixSeverity} (${row.matrixScore})`}
                                    severity={row.matrixSeverity}
                                  />
                                  <span className="text-[10px] text-[#AAB6D6]">
                                    I{row.matrixImpact}×L{row.matrixLikelihood}
                                  </span>
                                </div>
                              ) : (
                                <span className="text-[10px] text-[#AAB6D6]/65">Unmapped</span>
                              )}
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[#EAF0FF]">
                              {row.blastScore}
                              <span className="ml-1 text-[10px] text-[#AAB6D6]">
                                ({row.reachPercent}%)
                              </span>
                            </td>
                            <td className="py-2.5 pr-3 font-mono uppercase">
                              <StatusPill
                                label={row.criticality.toUpperCase()}
                                tone={
                                  row.criticality === 'critical'
                                    ? 'critical'
                                    : row.criticality === 'high'
                                      ? 'violet'
                                      : 'cyan'
                                }
                              />
                            </td>
                            <td className="py-2.5 pr-3 font-mono text-[11px] text-[#AAB6D6]">
                              {row.downstreamCount} down · {row.reachableSensitiveDestinations.length} sens
                            </td>
                            <td className="py-2.5 font-mono text-[11px]">
                              {row.activeIncidentCount > 0 ? (
                                <span className="text-[#FF8FA3] font-semibold">
                                  {row.activeIncidentCount} open
                                </span>
                              ) : (
                                <span className="text-[#34D399]">0 open</span>
                              )}
                            </td>
                          </tr>
                        )
                      })}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          </CyberPanel>
        </div>

        {/* Component-Level Risk Inspector */}
        <div className="xl:col-span-4">
          <CyberPanel
            title="Component Risk Inspector"
            subtitle="Backend-computed Impact, Likelihood & Severity explanation plus remediation actions"
            badge={inspectedComponent ? inspectedComponent.criticality.toUpperCase() : 'SELECT NODE'}
            accent={inspectedComponent?.isSpof ? 'critical' : 'violet'}
          >
            {!inspectedComponent ? (
              <div className="rounded-lg border border-dashed border-[#1E2B52] bg-[#060B18] p-6 text-center font-mono text-xs text-[#AAB6D6]">
                Select any row in the Component Risk Register or click a 5×5 matrix entry to inspect component risk drivers.
              </div>
            ) : (
              <div className="space-y-3 text-xs">
                <div className="flex items-start justify-between gap-2 border-b border-[#1E2B52] pb-2.5">
                  <div>
                    <h3 className="font-display text-base font-bold text-[#EAF0FF]">
                      {inspectedComponent.name}
                    </h3>
                    <div className="font-mono text-[10px] text-[#AAB6D6]">
                      {inspectedComponent.id} · {inspectedComponent.type} · trust:{' '}
                      {inspectedComponent.trustLevel}
                    </div>
                  </div>
                  <StatusPill
                    label={
                      inspectedComponent.isQuarantined
                        ? 'QUARANTINED'
                        : inspectedComponent.matrixSeverity ?? 'UNMAPPED'
                    }
                    tone={
                      inspectedComponent.isQuarantined
                        ? 'emerald'
                        : inspectedComponent.matrixSeverity === 'CRITICAL'
                          ? 'critical'
                          : inspectedComponent.matrixSeverity
                            ? 'violet'
                            : 'neutral'
                    }
                  />
                </div>

                {/* Risk Coordinate & Severity Formula Explanation */}
                <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-3 space-y-2">
                  <div className="flex items-center justify-between font-mono text-[10px]">
                    <span className="text-[#22E4FF] uppercase">
                      Severity, Impact & Likelihood (COMPUTED)
                    </span>
                    {inspectedComponent.matrixScore !== null && (
                      <span className="font-bold text-[#F0ABFC]">
                        I{inspectedComponent.matrixImpact} × L{inspectedComponent.matrixLikelihood} ={' '}
                        {inspectedComponent.matrixScore}
                      </span>
                    )}
                  </div>
                  <p className="text-[11px] leading-relaxed text-[#EAF0FF]/90">
                    {inspectedComponent.severityExplanation}
                  </p>
                  <div className="space-y-1 font-mono text-[10px]">
                    <div className="text-[#22E4FF] uppercase">Impact Drivers:</div>
                    <ul className="list-disc space-y-0.5 pl-4 text-[#AAB6D6]">
                      {inspectedComponent.impactDrivers.map((drv, idx) => (
                        <li key={idx}>{drv}</li>
                      ))}
                    </ul>
                    <div className="pt-1 text-[#C4B5FD] uppercase">Likelihood Drivers:</div>
                    <ul className="list-disc space-y-0.5 pl-4 text-[#AAB6D6]">
                      {inspectedComponent.likelihoodDrivers.map((drv, idx) => (
                        <li key={idx}>{drv}</li>
                      ))}
                    </ul>
                  </div>
                </div>

                {/* Mapped Matrix Findings */}
                {inspectedComponent.matrixEntries.length > 0 && (
                  <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-2.5 space-y-1.5">
                    <div className="font-mono text-[10px] text-[#F0ABFC] uppercase">
                      Matrix Risk Entries ({inspectedComponent.matrixEntries.length})
                    </div>
                    {inspectedComponent.matrixEntries.map(({ entry, impact, likelihood, score }) => (
                      <div
                        key={entry.id}
                        className="flex items-center justify-between gap-2 rounded border border-[#1E2B52]/70 bg-[#0A1022] px-2 py-1 font-mono text-[10px]"
                      >
                        <div className="min-w-0 truncate text-[#EAF0FF]" title={entry.title}>
                          {entry.title}
                        </div>
                        <span className="shrink-0 text-[#AAB6D6]">
                          I{impact}×L{likelihood} ({score})
                        </span>
                      </div>
                    ))}
                  </div>
                )}

                {/* Covering Defense Layers & Permissions */}
                <div className="rounded-lg border border-[#1E2B52] bg-[#060B18] p-2.5 space-y-1.5 font-mono text-[10px]">
                  <div className="text-[#AAB6D6] uppercase">
                    Covering Defense Layers ({inspectedComponent.coveringLayers.length})
                  </div>
                  {inspectedComponent.coveringLayers.length === 0 ? (
                    <div className="text-[#AAB6D6]/75">
                      Not directly bound to a specific evaluated defense layer.
                    </div>
                  ) : (
                    <div className="flex flex-wrap gap-1.5">
                      {inspectedComponent.coveringLayers.map((layer) => (
                        <span
                          key={layer.id}
                          className="rounded border border-[#1E2B52] bg-[#111A36] px-2 py-0.5 text-[#22E4FF]"
                        >
                          {layer.code} ({layer.effectiveness}% · {layer.status})
                        </span>
                      ))}
                    </div>
                  )}
                  <div className="pt-1 text-[#AAB6D6]/85">
                    Downstream: {inspectedComponent.downstreamDependencies.join(', ') || 'None'}
                  </div>
                  <div className="text-[#FF8FA3]">
                    Sensitive Dest:{' '}
                    {inspectedComponent.reachableSensitiveDestinations.join(', ') || 'None'}
                  </div>
                </div>

                {/* Component Remediation Actions */}
                <div className="space-y-2 border-t border-[#1E2B52] pt-2.5">
                  {canWriteWorkspace ? (
                    <button
                      type="button"
                      disabled={mutatingNodeId === inspectedComponent.id}
                      onClick={() => {
                        void handleQuarantineAction(
                          inspectedComponent.id,
                          inspectedComponent.isQuarantined,
                        )
                      }}
                      className={`flex w-full items-center justify-center gap-1.5 rounded border px-3 py-2 font-display text-[11px] font-semibold tracking-[0.06em] uppercase transition disabled:opacity-50 ${
                        inspectedComponent.isQuarantined
                          ? 'border-[#10B981]/60 bg-[#10B981]/15 text-[#34D399] hover:bg-[#10B981]/25'
                          : 'border-[#F59E0B]/60 bg-[#F59E0B]/15 text-[#FDE68A] hover:bg-[#F59E0B]/25'
                      }`}
                    >
                      {inspectedComponent.isQuarantined ? (
                        <>
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Release Component Quarantine
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Quarantine Component (Remediate)
                        </>
                      )}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled
                      title="Read-only VIEWER role cannot modify component quarantine state"
                      className="flex w-full cursor-not-allowed items-center justify-center gap-1.5 rounded border border-[#1E2B52] bg-[#0B1226] px-3 py-2 font-mono text-[10px] text-[#AAB6D6]/60 uppercase"
                    >
                      <Lock className="h-3.5 w-3.5" />
                      Read-Only (VIEWER)
                    </button>
                  )}

                  <div className="grid grid-cols-2 gap-2">
                    <button
                      type="button"
                      onClick={() =>
                        navigate(`/topology?node=${encodeURIComponent(inspectedComponent.id)}`)
                      }
                      className="inline-flex items-center justify-center gap-1 rounded border border-[#22E4FF]/55 bg-[#22E4FF]/10 px-2.5 py-1.5 font-mono text-[10px] text-[#22E4FF] hover:bg-[#22E4FF]/20"
                    >
                      <ExternalLink className="h-3 w-3" />
                      Agent Topology
                    </button>
                    <button
                      type="button"
                      onClick={() => navigate('/whatif')}
                      className="inline-flex items-center justify-center gap-1 rounded border border-[#8B5CF6]/55 bg-[#8B5CF6]/10 px-2.5 py-1.5 font-mono text-[10px] text-[#C4B5FD] hover:bg-[#8B5CF6]/20"
                    >
                      <FlaskConical className="h-3 w-3" />
                      WhatIf Sandbox
                    </button>
                  </div>
                </div>
              </div>
            )}
          </CyberPanel>
        </div>
      </div>

      {/* Row 3: Incident Investigation & Triage Workbench */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 p-3">
          <div className="flex flex-1 flex-wrap items-center gap-2">
            <div className="relative min-w-[210px] flex-1 sm:max-w-xs">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#AAB6D6]/70" />
              <input
                id="risk-incident-search"
                type="text"
                value={incidentFilters.search}
                onChange={(e) =>
                  setIncidentFilters((prev) => ({ ...prev, search: e.target.value }))
                }
                placeholder="Filter incidents by title, component, ID, vector..."
                aria-label="Filter incident triage feed"
                className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] py-1.5 pr-3 pl-8 font-mono text-xs text-[#EAF0FF] placeholder:text-[#AAB6D6]/50 focus:border-[#22E4FF] focus:outline-none"
              />
            </div>

            <select
              aria-label="Filter incidents by severity"
              value={incidentFilters.severity}
              onChange={(e) =>
                setIncidentFilters((prev) => ({
                  ...prev,
                  severity: e.target.value as ApiSeverity | 'ALL',
                }))
              }
              className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
            >
              <option value="ALL">All Incident Severities</option>
              <option value="CRITICAL">CRITICAL</option>
              <option value="HIGH">HIGH</option>
              <option value="MEDIUM">MEDIUM</option>
              <option value="LOW">LOW</option>
            </select>

            <select
              aria-label="Filter incidents by status"
              value={incidentFilters.status}
              onChange={(e) =>
                setIncidentFilters((prev) => ({
                  ...prev,
                  status: e.target.value as ApiIncidentItemResponse['status'] | 'ALL',
                }))
              }
              className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
            >
              <option value="ALL">All Triage Statuses</option>
              <option value="INVESTIGATING">INVESTIGATING</option>
              <option value="CONTAINED">CONTAINED</option>
              <option value="MITIGATED">MITIGATED</option>
              <option value="SIMULATED">SIMULATED</option>
            </select>

            <select
              aria-label="Filter incidents by provenance source"
              value={incidentFilters.sourceType}
              onChange={(e) =>
                setIncidentFilters((prev) => ({
                  ...prev,
                  sourceType: e.target.value as ApiIncidentItemResponse['source_type'] | 'ALL',
                }))
              }
              className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
            >
              <option value="ALL">All Sources & Provenance</option>
              <option value="structural">Structural (COMPUTED)</option>
              <option value="shadowleak">ShadowLeak (COMPUTED)</option>
              <option value="telemetry">Telemetry (OBSERVED)</option>
              <option value="whatif">WhatIf (SIMULATED)</option>
            </select>
          </div>

          {hasIncidentFilters && (
            <button
              type="button"
              onClick={() => setIncidentFilters(DEFAULT_INCIDENT_FILTERS)}
              className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#111A36] px-2.5 py-1.5 font-mono text-[11px] text-[#22E4FF] hover:border-[#22E4FF]"
            >
              <RotateCcw className="h-3 w-3" />
              Reset Incident Filters
            </button>
          )}
        </div>

        <IncidentStreamPanel
          incidentsResponse={filteredIncidentsResponse}
          searchQuery={effectiveIncidentFilters.search}
          isLoading={isLoadingWorkspace}
          canWriteWorkspace={canWriteWorkspace}
          updatingIncidentId={updatingIncidentId}
          onSelectComponentNode={(nodeId) => setSelectedComponentId(nodeId)}
          onUpdateIncidentStatus={handleUpdateIncidentAction}
        />
      </div>
    </div>
  )
}
