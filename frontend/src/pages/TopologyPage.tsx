import {
  AlertTriangle,
  FlaskConical,
  GitBranch,
  Layers,
  Network,
  RotateCcw,
  Search,
  ShieldAlert,
  Sparkles,
  Unplug,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { CyberPanel } from '../components/common/CyberPanel'
import { StatusPill } from '../components/common/StatusPill'
import { AgentTopologyPanel } from '../components/overview/topology/AgentTopologyPanel'
import {
  CustomArchitectureDrawer,
  type CustomSandboxResult,
} from '../components/topology/CustomArchitectureDrawer'
import type { BackendConnectionStatus } from '../hooks/useArchitectureIntelligence'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiNodeType,
  ApiTrustLevel,
  ApiWorkspaceOverviewResponse,
  ApiWorkspaceSummaryItem,
} from '../types/architectureApi'
import {
  DEFAULT_TOPOLOGY_FILTERS,
  describeCrossingRisk,
  filterTopologyGraph,
  type TopologyFilterState,
} from '../utils/topologyFilters'
import { mapBackendArchitectureToTopology } from '../utils/topologyMapper'

interface TopologyPageProps {
  workspaceId: string
  workspaces: ApiWorkspaceSummaryItem[]
  canWriteWorkspace: boolean
  searchQuery: string
  connectionStatus: BackendConnectionStatus
  architecture: ApiArchitectureSchema | null
  overview: ApiWorkspaceOverviewResponse | null
  savedAnalysis: ApiArchitectureAnalysisResponse | null
  isLoadingWorkspace: boolean
  isAnalyzing: boolean
  mutatingNodeId: string | null
  errorMessage: string | null
  onRefreshWorkspace: () => Promise<void>
  onAnalyzeWorkspace: () => Promise<void>
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => Promise<void>
}

const NODE_TYPE_OPTIONS: Array<{ value: ApiNodeType | 'ALL'; label: string }> = [
  { value: 'ALL', label: 'All Component Types' },
  { value: 'orchestrator', label: 'Orchestrator' },
  { value: 'agent', label: 'Agent' },
  { value: 'llm', label: 'LLM' },
  { value: 'api', label: 'API' },
  { value: 'database', label: 'Database' },
  { value: 'vector_database', label: 'Vector Database' },
  { value: 'external_tool', label: 'External Tool' },
  { value: 'memory', label: 'Memory' },
]

const TRUST_LEVEL_OPTIONS: Array<{ value: ApiTrustLevel | 'ALL'; label: string }> = [
  { value: 'ALL', label: 'All Trust Levels' },
  { value: 'privileged', label: 'Privileged' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'untrusted', label: 'Untrusted' },
]

export function TopologyPage({
  workspaceId,
  workspaces,
  canWriteWorkspace,
  searchQuery,
  connectionStatus,
  architecture,
  overview,
  savedAnalysis,
  isLoadingWorkspace,
  isAnalyzing,
  mutatingNodeId,
  errorMessage,
  onRefreshWorkspace,
  onAnalyzeWorkspace,
  onToggleQuarantine,
}: TopologyPageProps) {
  const [searchParams, setSearchParams] = useSearchParams()
  const [localSelectedNodeId, setLocalSelectedNodeId] = useState<string | null>(null)
  const [filters, setFilters] = useState<TopologyFilterState>(DEFAULT_TOPOLOGY_FILTERS)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [sandboxResult, setSandboxResult] = useState<CustomSandboxResult | null>(null)

  const workspaceMeta = useMemo(
    () => workspaces.find((ws) => ws.id === workspaceId) ?? null,
    [workspaces, workspaceId],
  )

  const activeArchitecture = sandboxResult ? sandboxResult.architecture : architecture
  const activeAnalysis = sandboxResult
    ? sandboxResult.analysis
    : (overview?.effective_analysis ?? savedAnalysis)
  const activeQuarantinedIds = useMemo(
    () => (sandboxResult ? [] : (overview?.quarantined_node_ids ?? [])),
    [sandboxResult, overview?.quarantined_node_ids],
  )

  const rawSelectedNodeId = searchParams.get('node') ?? localSelectedNodeId
  const selectedNodeId =
    rawSelectedNodeId && activeArchitecture?.nodes.some((n) => n.id === rawSelectedNodeId)
      ? rawSelectedNodeId
      : null

  const mappedTopology = useMemo(() => {
    if (!activeArchitecture) {
      return { trustZones: [], nodes: [], edges: [] }
    }
    return mapBackendArchitectureToTopology(activeArchitecture, activeAnalysis)
  }, [activeArchitecture, activeAnalysis])

  const effectiveFilters = useMemo<TopologyFilterState>(
    () => ({
      ...filters,
      search: filters.search.trim() ? filters.search : searchQuery,
    }),
    [filters, searchQuery],
  )

  const filteredTopology = useMemo(
    () =>
      filterTopologyGraph(
        mappedTopology,
        activeArchitecture,
        activeAnalysis,
        activeQuarantinedIds,
        effectiveFilters,
      ),
    [mappedTopology, activeArchitecture, activeAnalysis, activeQuarantinedIds, effectiveFilters],
  )

  const visibleTrustZones = useMemo(() => {
    if (filteredTopology.nodes.length === 0) return []
    const visibleZoneIds = new Set(filteredTopology.nodes.map((n) => n.parentId))
    return mappedTopology.trustZones.filter((zone) => visibleZoneIds.has(zone.id))
  }, [mappedTopology.trustZones, filteredTopology.nodes])

  const hasLocalFilters =
    filters.search.trim() !== '' ||
    filters.nodeType !== 'ALL' ||
    filters.trustLevel !== 'ALL' ||
    filters.sensitiveOnly ||
    filters.spofOnly ||
    filters.isolatedOnly ||
    filters.quarantinedOnly

  const hasAnyFilters = hasLocalFilters || searchQuery.trim() !== ''

  const handleResetFilters = () => {
    setFilters(DEFAULT_TOPOLOGY_FILTERS)
  }

  const handleSelectNode = (nodeId: string | null) => {
    setLocalSelectedNodeId(nodeId)
    if (searchParams.has('node')) {
      const nextParams = new URLSearchParams(searchParams)
      if (nodeId) {
        nextParams.set('node', nodeId)
      } else {
        nextParams.delete('node')
      }
      setSearchParams(nextParams, { replace: true })
    }
  }

  const handleApplySandbox = (result: CustomSandboxResult) => {
    setSandboxResult(result)
    setLocalSelectedNodeId(null)
    setFilters(DEFAULT_TOPOLOGY_FILTERS)
  }

  const handleExitSandbox = () => {
    setSandboxResult(null)
    setLocalSelectedNodeId(null)
  }

  const crossings = activeAnalysis?.trust_boundary_crossings ?? []
  const spofIds = activeAnalysis?.single_points_of_failure ?? []
  const sensitivePaths = activeAnalysis?.sensitive_data_flow_paths ?? []

  return (
    <div className="space-y-4 pb-4">
      {/* KPI / Provenance Summary Strip */}
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Visible / Total Nodes
            </span>
            <StatusPill label="COMPUTED" tone="cyan" />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {filteredTopology.summary.visibleNodes}
            </span>
            <span className="font-mono text-xs text-[#AAB6D6]">
              / {filteredTopology.summary.totalNodes} nodes · {filteredTopology.summary.visibleEdges} edges
            </span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Boundary Crossings
            </span>
            <StatusPill label="COMPUTED" tone={crossings.length > 0 ? 'violet' : 'cyan'} />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {filteredTopology.summary.boundaryCrossings}
            </span>
            <span className="font-mono text-xs text-[#AAB6D6]">trust transitions</span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Sensitive Edges
            </span>
            <StatusPill
              label="COMPUTED"
              tone={filteredTopology.summary.sensitiveEdges > 0 ? 'critical' : 'emerald'}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {filteredTopology.summary.sensitiveEdges}
            </span>
            <span className="font-mono text-xs text-[#AAB6D6]">PII / secret / boundary</span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Single Points of Failure
            </span>
            <StatusPill
              label="COMPUTED"
              tone={filteredTopology.summary.spofCount > 0 ? 'critical' : 'emerald'}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {filteredTopology.summary.spofCount}
            </span>
            <span className="font-mono text-xs text-[#AAB6D6]">NetworkX articulation</span>
          </div>
        </div>

        <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 px-4 py-3">
          <div className="flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-[0.1em] text-[#AAB6D6] uppercase">
              Isolated / Quarantined
            </span>
            <StatusPill
              label={sandboxResult ? 'SANDBOX' : 'OBSERVED'}
              tone={filteredTopology.summary.quarantinedCount > 0 ? 'violet' : 'neutral'}
            />
          </div>
          <div className="mt-1.5 flex items-baseline gap-2">
            <span className="font-display text-2xl font-bold text-[#EAF0FF]">
              {filteredTopology.summary.isolatedCount}
            </span>
            <span className="font-mono text-xs text-[#AAB6D6]">
              ({filteredTopology.summary.quarantinedCount} quarantined)
            </span>
          </div>
        </div>
      </div>

      {/* Custom Sandbox Banner */}
      {sandboxResult && (
        <div
          role="status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[#8B5CF6]/55 bg-[#8B5CF6]/12 px-4 py-2.5 text-xs"
        >
          <div className="flex items-center gap-2.5">
            <FlaskConical className="h-4 w-4 shrink-0 text-[#C4B5FD]" />
            <div>
              <span className="font-display text-xs font-bold tracking-[0.06em] text-[#EAF0FF] uppercase">
                Custom Architecture Sandbox Active: {sandboxResult.architecture.name}
              </span>
              <span className="ml-2 font-mono text-[11px] text-[#C4B5FD]">
                Ephemeral computed view · workspace quarantine mutations disabled
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={handleExitSandbox}
            className="inline-flex items-center gap-1.5 rounded border border-[#10B981]/55 bg-[#10B981]/15 px-3 py-1 font-mono text-[11px] font-semibold text-[#10B981] uppercase transition hover:bg-[#10B981]/25"
          >
            <RotateCcw className="h-3 w-3" />
            Exit Sandbox
          </button>
        </div>
      )}

      {/* Search & Structural Filter Toolbar */}
      <div className="rounded-xl border border-[#1E2B52] bg-[#0B1226]/90 p-3.5">
        <div className="flex flex-col gap-3 lg:flex-row lg:items-center lg:justify-between">
          <div className="flex flex-1 flex-wrap items-center gap-2.5">
            <div className="relative min-w-[220px] flex-1 sm:max-w-xs">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-[#AAB6D6]/70" />
              <input
                id="topology-filter-search"
                type="text"
                value={filters.search}
                onChange={(e) => setFilters((prev) => ({ ...prev, search: e.target.value }))}
                placeholder="Filter by name, ID, or permission..."
                aria-label="Filter topology nodes by name, ID, or permission"
                className="w-full rounded-lg border border-[#1E2B52] bg-[#050914] py-1.5 pr-3 pl-8 font-mono text-xs text-[#EAF0FF] placeholder:text-[#AAB6D6]/50 focus:border-[#22E4FF] focus:outline-none"
              />
            </div>

            <select
              aria-label="Filter by component type"
              value={filters.nodeType}
              onChange={(e) =>
                setFilters((prev) => ({
                  ...prev,
                  nodeType: e.target.value as ApiNodeType | 'ALL',
                }))
              }
              className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
            >
              {NODE_TYPE_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by trust level"
              value={filters.trustLevel}
              onChange={(e) =>
                setFilters((prev) => ({
                  ...prev,
                  trustLevel: e.target.value as ApiTrustLevel | 'ALL',
                }))
              }
              className="rounded-lg border border-[#1E2B52] bg-[#050914] px-2.5 py-1.5 font-mono text-xs text-[#EAF0FF] focus:border-[#22E4FF] focus:outline-none"
            >
              {TRUST_LEVEL_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() =>
                setFilters((prev) => ({ ...prev, sensitiveOnly: !prev.sensitiveOnly }))
              }
              aria-pressed={filters.sensitiveOnly}
              className={`rounded border px-2.5 py-1.5 font-mono text-[11px] transition ${
                filters.sensitiveOnly
                  ? 'border-[#FF4D6A] bg-[#FF4D6A]/20 text-[#FFB3C0]'
                  : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6] hover:border-[#FF4D6A]/50 hover:text-[#EAF0FF]'
              }`}
            >
              Sensitive Edges
            </button>

            <button
              type="button"
              onClick={() => setFilters((prev) => ({ ...prev, spofOnly: !prev.spofOnly }))}
              aria-pressed={filters.spofOnly}
              className={`rounded border px-2.5 py-1.5 font-mono text-[11px] transition ${
                filters.spofOnly
                  ? 'border-[#F59E0B] bg-[#F59E0B]/20 text-[#FDE68A]'
                  : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6] hover:border-[#F59E0B]/50 hover:text-[#EAF0FF]'
              }`}
            >
              SPOFs Only
            </button>

            <button
              type="button"
              onClick={() =>
                setFilters((prev) => ({ ...prev, isolatedOnly: !prev.isolatedOnly }))
              }
              aria-pressed={filters.isolatedOnly}
              className={`rounded border px-2.5 py-1.5 font-mono text-[11px] transition ${
                filters.isolatedOnly
                  ? 'border-[#22E4FF] bg-[#22E4FF]/20 text-[#22E4FF]'
                  : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6] hover:border-[#22E4FF]/50 hover:text-[#EAF0FF]'
              }`}
            >
              Isolated Nodes
            </button>

            <button
              type="button"
              onClick={() =>
                setFilters((prev) => ({ ...prev, quarantinedOnly: !prev.quarantinedOnly }))
              }
              aria-pressed={filters.quarantinedOnly}
              className={`rounded border px-2.5 py-1.5 font-mono text-[11px] transition ${
                filters.quarantinedOnly
                  ? 'border-[#8B5CF6] bg-[#8B5CF6]/25 text-[#DDD6FE]'
                  : 'border-[#1E2B52] bg-[#050914] text-[#AAB6D6] hover:border-[#8B5CF6]/50 hover:text-[#EAF0FF]'
              }`}
            >
              Quarantined
            </button>

            {hasLocalFilters && (
              <button
                type="button"
                onClick={handleResetFilters}
                className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#111A36] px-2.5 py-1.5 font-mono text-[11px] text-[#22E4FF] transition hover:border-[#22E4FF]"
              >
                <RotateCcw className="h-3 w-3" />
                Reset
              </button>
            )}

            <button
              type="button"
              onClick={() => setDrawerOpen((prev) => !prev)}
              aria-expanded={drawerOpen}
              className={`inline-flex items-center gap-1.5 rounded border px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.06em] uppercase transition ${
                drawerOpen || sandboxResult
                  ? 'border-[#8B5CF6] bg-[#8B5CF6]/25 text-[#DDD6FE]'
                  : 'border-[#8B5CF6]/55 bg-[#8B5CF6]/10 text-[#C4B5FD] hover:bg-[#8B5CF6]/20'
              }`}
            >
              <FlaskConical className="h-3.5 w-3.5" />
              Custom Architecture
            </button>

            {!sandboxResult && (
              <button
                type="button"
                disabled={!canWriteWorkspace || isAnalyzing}
                title={
                  !canWriteWorkspace
                    ? 'Read-only VIEWER role cannot trigger workspace analysis'
                    : 'Run backend NetworkX structural analysis on active workspace'
                }
                onClick={() => {
                  void onAnalyzeWorkspace()
                }}
                className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.06em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Sparkles className={`h-3.5 w-3.5 ${isAnalyzing ? 'animate-spin' : ''}`} />
                {isAnalyzing ? 'Analyzing...' : 'Re-Analyze Workspace'}
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Collapsible Custom Architecture Drawer */}
      <CustomArchitectureDrawer
        open={drawerOpen}
        activeWorkspaceArchitecture={architecture}
        isSandboxActive={sandboxResult !== null}
        onApplySandbox={handleApplySandbox}
        onExitSandbox={handleExitSandbox}
        onClose={() => setDrawerOpen(false)}
      />

      {/* Interactive Topology Canvas + Enriched Node Inspector */}
      <AgentTopologyPanel
        architectureName={
          sandboxResult
            ? sandboxResult.architecture.name
            : (overview?.name ?? architecture?.name ?? null)
        }
        subtitleOverride={
          sandboxResult
            ? `Custom Sandbox (${sandboxResult.architecture.architecture_id}) · read-only computed graph`
            : `${workspaceMeta?.name ?? workspaceId} (${workspaceMeta?.environment ?? 'workspace'}) · interactive trust zones, SPOFs & dependency inspector`
        }
        badgeOverride={sandboxResult ? 'SANDBOX COMPUTED' : undefined}
        workspaceName={
          sandboxResult ? `${sandboxResult.architecture.name} (Sandbox)` : (workspaceMeta?.name ?? workspaceId)
        }
        workspaceEnvironment={sandboxResult ? 'ephemeral-sandbox' : workspaceMeta?.environment}
        trustZones={visibleTrustZones}
        nodesData={filteredTopology.nodes}
        edgesSpec={filteredTopology.edges}
        rawEdges={activeArchitecture?.edges ?? []}
        relatedIncidents={sandboxResult ? [] : (overview?.incidents.incidents ?? [])}
        selectedNodeId={selectedNodeId}
        quarantinedIds={activeQuarantinedIds}
        searchQuery={effectiveFilters.search}
        connectionStatus={connectionStatus}
        isLoading={isLoadingWorkspace}
        isAnalyzed={activeAnalysis !== null}
        canWriteWorkspace={canWriteWorkspace && !sandboxResult}
        readOnlyMode={Boolean(sandboxResult)}
        mutatingNodeId={mutatingNodeId}
        errorMessage={errorMessage}
        canvasHeightClassName="h-[540px] xl:h-[620px]"
        emptyFilterMessage={
          hasAnyFilters && mappedTopology.nodes.length > 0
            ? 'No components match your active search or topology filters.'
            : null
        }
        onResetFilters={handleResetFilters}
        onSelectNode={handleSelectNode}
        onToggleQuarantine={(nodeId, isolated) => {
          void onToggleQuarantine(nodeId, isolated)
        }}
        onRefresh={() => {
          void onRefreshWorkspace()
        }}
        onAnalyze={() => {
          void onAnalyzeWorkspace()
        }}
      />

      {/* Trust Boundary Crossing Analysis & Structural Indicators */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <div className="xl:col-span-8">
          <CyberPanel
            title="Trust Boundary Crossings"
            subtitle="Computed directed transitions across privilege zones & inferred trust deltas"
            badge={`${crossings.length} CROSSINGS`}
            accent={crossings.length > 0 ? 'critical' : 'blue'}
          >
            {crossings.length === 0 ? (
              <div className="rounded-lg border border-[#1E2B52] bg-[#060B1A] p-4 font-mono text-xs text-[#AAB6D6]">
                No trust-boundary crossings reported for the active architecture.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full border-collapse text-left text-xs">
                  <thead>
                    <tr className="border-b border-[#1E2B52] font-mono text-[10px] tracking-[0.08em] text-[#AAB6D6]/80 uppercase">
                      <th className="py-2 pr-3">Direction & Risk</th>
                      <th className="py-2 pr-3">Source → Target</th>
                      <th className="py-2 pr-3">Channel & Class</th>
                      <th className="py-2">Structural Assessment</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#1E2B52]/60">
                    {crossings.map((crossing, idx) => {
                      const risk = describeCrossingRisk(crossing)
                      return (
                        <tr
                          key={`${crossing.source}-${crossing.target}-${crossing.relationship}-${idx}`}
                          className="align-top transition hover:bg-[#111A36]/50"
                        >
                          <td className="py-2.5 pr-3">
                            <StatusPill label={risk.badge} tone={risk.tone} />
                            <div className="mt-1 font-mono text-[10px] text-[#AAB6D6]/80">
                              {crossing.declared_crossing ? 'Declared' : 'Unmarked'}
                              {crossing.inferred_trust_delta ? ' · Trust Delta' : ''}
                            </div>
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-[11px]">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() => handleSelectNode(crossing.source)}
                                className="rounded border border-[#1E2B52] bg-[#050914] px-1.5 py-0.5 text-[#22E4FF] transition hover:border-[#22E4FF]"
                              >
                                {crossing.source_name} ({crossing.source_trust_level})
                              </button>
                              <span className="text-[#AAB6D6]">→</span>
                              <button
                                type="button"
                                onClick={() => handleSelectNode(crossing.target)}
                                className="rounded border border-[#1E2B52] bg-[#050914] px-1.5 py-0.5 text-[#EAF0FF] transition hover:border-[#22E4FF]"
                              >
                                {crossing.target_name} ({crossing.target_trust_level})
                              </button>
                            </div>
                          </td>
                          <td className="py-2.5 pr-3 font-mono text-[11px]">
                            <div className="text-[#EAF0FF]">{crossing.relationship}</div>
                            <span className="mt-0.5 inline-block rounded border border-[#FF4D6A]/40 bg-[#FF4D6A]/10 px-1.5 py-0.5 text-[10px] text-[#FF8A9E] uppercase">
                              {crossing.data_classification}
                            </span>
                          </td>
                          <td className="py-2.5 text-[11px] leading-relaxed text-[#AAB6D6]">
                            {risk.explanation}
                          </td>
                        </tr>
                      )
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </CyberPanel>
        </div>

        <div className="xl:col-span-4">
          <CyberPanel
            title="Structural Hotspots"
            subtitle="Click any component ID to focus it in the Node Inspector"
            badge="COMPUTED"
            accent="violet"
          >
            <div className="space-y-4 text-xs">
              {/* Single Points of Failure */}
              <div>
                <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-[#FBBF24] uppercase">
                  <AlertTriangle className="h-3.5 w-3.5" />
                  Single Points of Failure ({spofIds.length})
                </div>
                {spofIds.length === 0 ? (
                  <p className="font-mono text-[11px] text-[#AAB6D6]/75">
                    No articulation bottlenecks detected.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {spofIds.map((id) => {
                      const comp = activeAnalysis?.component_analysis.find((c) => c.id === id)
                      return (
                        <button
                          key={id}
                          type="button"
                          onClick={() => handleSelectNode(id)}
                          className="rounded border border-[#F59E0B]/50 bg-[#F59E0B]/10 px-2 py-1 font-mono text-[10px] text-[#FDE68A] transition hover:bg-[#F59E0B]/20"
                        >
                          {comp?.name ?? id}
                        </button>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* Isolated / Quarantined Components */}
              <div>
                <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-[#22E4FF] uppercase">
                  <Unplug className="h-3.5 w-3.5" />
                  Isolated / Quarantined Nodes ({filteredTopology.isolatedNodeIds.size})
                </div>
                {filteredTopology.isolatedNodeIds.size === 0 ? (
                  <p className="font-mono text-[11px] text-[#AAB6D6]/75">
                    All components have active inbound or outbound connections.
                  </p>
                ) : (
                  <div className="flex flex-wrap gap-1.5">
                    {Array.from(filteredTopology.isolatedNodeIds).map((id) => {
                      const isQuar = activeQuarantinedIds.includes(id)
                      const nodeName =
                        activeArchitecture?.nodes.find((n) => n.id === id)?.name ?? id
                      return (
                        <button
                          key={id}
                          type="button"
                          onClick={() => handleSelectNode(id)}
                          className={`rounded border px-2 py-1 font-mono text-[10px] transition ${
                            isQuar
                              ? 'border-[#8B5CF6]/60 bg-[#8B5CF6]/20 text-[#DDD6FE]'
                              : 'border-[#22E4FF]/50 bg-[#22E4FF]/10 text-[#22E4FF]'
                          }`}
                        >
                          {nodeName} {isQuar ? '· QUARANTINED' : '· ISOLATED'}
                        </button>
                      )
                    })}
                  </div>
                )}
              </div>

              {/* Sensitive Data Flow Paths */}
              <div>
                <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-[#FF6B84] uppercase">
                  <GitBranch className="h-3.5 w-3.5" />
                  Sensitive Data Flows ({sensitivePaths.length})
                </div>
                {sensitivePaths.length === 0 ? (
                  <p className="font-mono text-[11px] text-[#AAB6D6]/75">
                    No multi-hop PII/secret paths detected.
                  </p>
                ) : (
                  <div className="max-h-52 space-y-1.5 overflow-y-auto pr-1">
                    {sensitivePaths.slice(0, 6).map((flow, idx) => (
                      <div
                        key={`${flow.path.join('>')}-${idx}`}
                        className="rounded border border-[#1E2B52] bg-[#060B1A] px-2.5 py-2"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono text-[10px]">
                          <span className="text-[#FF8A9E] uppercase">
                            {flow.highest_classification}
                          </span>
                          <span className="text-[#AAB6D6]/80">
                            {flow.crosses_trust_boundary ? 'Crosses Boundary' : 'Same Trust Zone'}
                          </span>
                        </div>
                        <div className="mt-1 flex flex-wrap items-center gap-1 font-mono text-[10px] text-[#EAF0FF]">
                          {flow.path.map((nodeId, stepIdx) => (
                            <span key={`${nodeId}-${stepIdx}`} className="inline-flex items-center gap-1">
                              {stepIdx > 0 && <span className="text-[#22E4FF]">→</span>}
                              <button
                                type="button"
                                onClick={() => handleSelectNode(nodeId)}
                                className="underline decoration-[#1E2B52] underline-offset-2 hover:text-[#22E4FF]"
                              >
                                {flow.path_names[stepIdx] ?? nodeId}
                              </button>
                            </span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Zone Legend */}
              <div className="border-t border-[#1E2B52] pt-3">
                <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-[#AAB6D6] uppercase">
                  <Layers className="h-3.5 w-3.5 text-[#22E4FF]" />
                  Trust Zone Architecture
                </div>
                <div className="space-y-1 font-mono text-[10px] text-[#AAB6D6]">
                  <div className="flex items-center justify-between">
                    <span>TZ-01 · External & Orchestration</span>
                    <span className="text-[#22E4FF]">Untrusted / Low</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span>TZ-02 · Agent Mesh & Runtime</span>
                    <span className="text-[#C4B5FD]">Medium Trust</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span>TZ-03 · Tools, Memory & Vaults</span>
                    <span className="text-[#FF6B84]">High / Privileged</span>
                  </div>
                </div>
              </div>

              {activeAnalysis?.analysis_warnings && activeAnalysis.analysis_warnings.length > 0 && (
                <div className="border-t border-[#1E2B52] pt-3">
                  <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[10px] font-semibold tracking-[0.08em] text-[#FF6B84] uppercase">
                    <ShieldAlert className="h-3.5 w-3.5" />
                    Analysis Warnings ({activeAnalysis.analysis_warnings.length})
                  </div>
                  <ul className="space-y-1 font-mono text-[10px] text-[#AAB6D6]">
                    {activeAnalysis.analysis_warnings.slice(0, 4).map((w, idx) => (
                      <li key={idx} className="flex items-start gap-1.5">
                        <Network className="mt-0.5 h-3 w-3 shrink-0 text-[#FF6B84]" />
                        <span>{w}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              )}
            </div>
          </CyberPanel>
        </div>
      </div>
    </div>
  )
}
