import { AnimatePresence, motion } from 'framer-motion'
import {
  AlertTriangle,
  Database,
  GitFork,
  Layers,
  Lock,
  PanelRightClose,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import type {
  ApiArchitectureEdge,
  ApiIncidentItemResponse,
} from '../../../types/architectureApi'
import type { TopologyNodeData } from '../../../types/commandCenter'
import { StatusPill } from '../../common/StatusPill'

interface TopologyInspectorProps {
  node: TopologyNodeData | null
  quarantined: boolean
  canWriteWorkspace: boolean
  isMutating: boolean
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => void
  onClose: () => void
  workspaceName?: string
  workspaceEnvironment?: string
  rawEdges?: ApiArchitectureEdge[]
  relatedIncidents?: ApiIncidentItemResponse[]
  readOnlyMode?: boolean
}

export function TopologyInspector({
  node,
  quarantined,
  canWriteWorkspace,
  isMutating,
  onToggleQuarantine,
  onClose,
  workspaceName,
  workspaceEnvironment,
  rawEdges = [],
  relatedIncidents = [],
  readOnlyMode = false,
}: TopologyInspectorProps) {
  const connectedEdges = node
    ? rawEdges.filter((e) => e.source === node.id || e.target === node.id)
    : []

  const metadataEntries = node
    ? Object.entries(node.metadata ?? {}).filter(
        ([, val]) => val !== null && val !== undefined && String(val).trim() !== '',
      )
    : []

  const nodeIncidents = node
    ? relatedIncidents.filter((inc) => inc.affected_node_id === node.id)
    : []

  const adjacentClassifications = Array.from(
    new Set(connectedEdges.map((e) => e.data_classification.toUpperCase())),
  )

  return (
    <AnimatePresence initial={false}>
      {node && (
        <motion.aside
          key="topology-inspector-drawer"
          initial={{ width: 0, opacity: 0 }}
          animate={{ width: 312, opacity: 1 }}
          exit={{ width: 0, opacity: 0 }}
          transition={{ duration: 0.24, ease: [0.22, 1, 0.36, 1] }}
          aria-label="Node Details Inspector"
          className="flex h-full shrink-0 flex-col overflow-hidden border-l border-[#22E4FF]/35 bg-[#070D1D]/98 shadow-[-12px_0_28px_rgba(0,0,0,0.5)]"
        >
          <div className="flex h-full w-[312px] flex-col p-3.5">
            <div className="flex items-start justify-between gap-2 border-b border-[#1E2B52] pb-2.5">
              <div className="min-w-0">
                <div className="font-mono text-[9px] tracking-[0.12em] text-[#22E4FF] uppercase">
                  NODE INSPECTOR · {node.provenance}
                </div>
                <h3 className="mt-0.5 font-display text-sm font-bold leading-snug text-[#EAF0FF]">
                  {node.label}
                </h3>
                <div className="font-mono text-[10px] text-[#AAB6D6]/80">
                  {node.codeName} · id: {node.id}
                </div>
              </div>
              <button
                type="button"
                onClick={onClose}
                title="Collapse node inspector"
                aria-label="Collapse node inspector"
                className="rounded border border-[#1E2B52] bg-[#111A36] p-1 text-[#AAB6D6] transition hover:border-[#22E4FF] hover:text-[#22E4FF]"
              >
                <PanelRightClose className="h-3.5 w-3.5" />
              </button>
            </div>

            <div className="mt-3 flex-1 space-y-3 overflow-y-auto pr-1 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <StatusPill
                  label={
                    quarantined
                      ? 'QUARANTINED'
                      : node.criticalityIndicator
                        ? node.criticalityIndicator.toUpperCase()
                        : 'NOT RUN'
                  }
                  tone={
                    quarantined
                      ? 'violet'
                      : node.criticalityIndicator === 'critical'
                        ? 'critical'
                        : node.criticalityIndicator === 'high'
                          ? 'violet'
                          : node.criticalityIndicator
                            ? 'cyan'
                            : 'neutral'
                  }
                  pulse={node.criticalityIndicator === 'critical' && !quarantined}
                />
                <span className="font-mono text-[11px] text-[#EAF0FF]">
                  Blast:{' '}
                  <strong>
                    {node.blastRadiusScore !== null ? node.blastRadiusScore : 'NOT RUN'}
                  </strong>
                </span>
              </div>

              {node.isSinglePointOfFailure && (
                <div className="flex items-center gap-2 rounded border border-[#FF4D6A]/55 bg-[#FF4D6A]/12 px-2.5 py-2 text-[11px] text-[#FF8FA3]">
                  <AlertTriangle className="h-3.5 w-3.5 shrink-0" />
                  <span>Structural Single Point of Failure (SPOF)</span>
                </div>
              )}

              {(workspaceName || workspaceEnvironment) && (
                <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2.5 space-y-1">
                  <div className="flex items-center gap-1.5 font-mono text-[9px] tracking-[0.1em] text-[#AAB6D6]/75 uppercase">
                    <Layers className="h-3 w-3 text-[#22E4FF]" />
                    Workspace Context
                  </div>
                  <div className="text-[11px] font-medium text-[#EAF0FF]">
                    {workspaceName ?? 'Active Workspace'}
                  </div>
                  {workspaceEnvironment && (
                    <div className="font-mono text-[10px] text-[#AAB6D6]/80">
                      {workspaceEnvironment}
                    </div>
                  )}
                </div>
              )}

              <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2.5 space-y-1.5">
                <div className="font-mono text-[9px] tracking-[0.1em] text-[#AAB6D6]/75 uppercase">
                  Trust Level &amp; Classification
                </div>
                <div className="text-[11px] font-medium text-[#EAF0FF]">
                  {node.trustBoundaryLabel}
                </div>
                <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10px]">
                  <span className="text-[#22E4FF]">trust_level: {node.trustLevel}</span>
                  {node.rawType && (
                    <span className="text-[#AAB6D6]">· type: {node.rawType}</span>
                  )}
                </div>
                {adjacentClassifications.length > 0 && (
                  <div className="flex flex-wrap items-center gap-1 pt-0.5">
                    <span className="font-mono text-[9px] text-[#AAB6D6]/75">
                      Edge Classes:
                    </span>
                    {adjacentClassifications.map((cls) => (
                      <span
                        key={cls}
                        className="rounded border border-[#8B5CF6]/45 bg-[#8B5CF6]/12 px-1.5 py-0.5 font-mono text-[9px] text-[#C4B5FD]"
                      >
                        {cls}
                      </span>
                    ))}
                  </div>
                )}
              </div>

              <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2.5">
                <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[9px] tracking-[0.1em] text-[#AAB6D6]/80 uppercase">
                  <GitFork className="h-3 w-3 text-[#22E4FF]" />
                  Graph Dependencies ({node.provenance})
                </div>
                {node.provenance === 'COMPUTED' ? (
                  <div className="space-y-1.5 font-mono text-[10px] text-[#AAB6D6]">
                    <div>
                      <span className="text-[#EAF0FF]">Direct:</span>{' '}
                      {node.directDependencies.length > 0
                        ? node.directDependencies.join(', ')
                        : 'None (sink)'}
                    </div>
                    <div>
                      <span className="text-[#EAF0FF]">Upstream ({node.upstreamDependencies.length}):</span>{' '}
                      {node.upstreamDependencies.length > 0
                        ? node.upstreamDependencies.join(', ')
                        : 'None (entry)'}
                    </div>
                    <div>
                      <span className="text-[#EAF0FF]">Downstream ({node.downstreamCount ?? 0}):</span>{' '}
                      {node.downstreamDependencies.length > 0
                        ? node.downstreamDependencies.join(', ')
                        : 'None'}
                    </div>
                    <div>
                      <span className="text-[#F0ABFC]">Sensitive Dest:</span>{' '}
                      {node.reachableSensitiveDestinations.length > 0
                        ? node.reachableSensitiveDestinations.join(', ')
                        : 'None reachable'}
                    </div>
                  </div>
                ) : (
                  <p className="text-[11px] text-[#AAB6D6]/80">
                    Click <strong>Analyze Architecture</strong> to compute upstream,
                    downstream, and sensitive destination metrics from NetworkX.
                  </p>
                )}
              </div>

              {nodeIncidents.length > 0 && (
                <div className="rounded border border-[#FF4D6A]/45 bg-[#FF4D6A]/10 p-2.5 space-y-1.5">
                  <div className="flex items-center gap-1.5 font-mono text-[9px] tracking-[0.1em] text-[#FF8FA3] uppercase">
                    <ShieldAlert className="h-3 w-3" />
                    Related Security Findings ({nodeIncidents.length})
                  </div>
                  <div className="space-y-1">
                    {nodeIncidents.slice(0, 4).map((inc) => (
                      <div
                        key={inc.id}
                        className="rounded border border-[#1E2B52] bg-[#070D1D] px-2 py-1 text-[10px]"
                      >
                        <div className="flex items-center justify-between gap-1 font-mono text-[9px]">
                          <span className="text-[#FF8FA3]">{inc.severity}</span>
                          <span className="text-[#AAB6D6]/75">{inc.source_type.toUpperCase()}</span>
                        </div>
                        <div className="mt-0.5 text-[#EAF0FF]">{inc.title}</div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[9px] tracking-[0.1em] text-[#AAB6D6]/80 uppercase">
                  <Lock className="h-3 w-3 text-[#22E4FF]" />
                  Declared Permissions
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {node.permissions.length > 0 ? (
                    node.permissions.map((perm) => (
                      <span
                        key={perm}
                        className="rounded border border-[#1E2B52] bg-[#111A36] px-1.5 py-0.5 font-mono text-[10px] text-[#22E4FF]"
                      >
                        {perm}
                      </span>
                    ))
                  ) : (
                    <span className="font-mono text-[10px] text-[#AAB6D6]/65">
                      No permissions declared
                    </span>
                  )}
                </div>
              </div>

              {metadataEntries.length > 0 && (
                <div className="rounded border border-[#1E2B52] bg-[#0A1022] p-2.5">
                  <div className="mb-1.5 flex items-center gap-1.5 font-mono text-[9px] tracking-[0.1em] text-[#AAB6D6]/80 uppercase">
                    <Database className="h-3 w-3 text-[#22E4FF]" />
                    Declared Node Metadata
                  </div>
                  <dl className="space-y-1 font-mono text-[10px]">
                    {metadataEntries.map(([k, v]) => (
                      <div key={k} className="flex items-start justify-between gap-2">
                        <dt className="text-[#AAB6D6]/75">{k}:</dt>
                        <dd className="text-right text-[#EAF0FF] break-all">
                          {typeof v === 'object' ? JSON.stringify(v) : String(v)}
                        </dd>
                      </div>
                    ))}
                  </dl>
                </div>
              )}
            </div>

            {!readOnlyMode && (
              <div className="mt-3 border-t border-[#1E2B52] pt-2.5">
                <button
                  type="button"
                  disabled={isMutating || !canWriteWorkspace}
                  title={
                    !canWriteWorkspace
                      ? 'Read-only VIEWER role cannot isolate or release topology nodes'
                      : undefined
                  }
                  onClick={() => onToggleQuarantine(node.id, quarantined)}
                  className={`flex w-full items-center justify-center gap-1.5 rounded border px-3 py-2 font-display text-[11px] font-semibold tracking-[0.1em] uppercase transition disabled:cursor-not-allowed disabled:opacity-45 ${
                    quarantined
                      ? 'border-[#22E4FF]/60 bg-[#22E4FF]/15 text-[#22E4FF] hover:bg-[#22E4FF]/25'
                      : 'border-[#FF4D6A]/60 bg-[#FF4D6A]/15 text-[#FF8FA3] hover:bg-[#FF4D6A]/25'
                  }`}
                >
                  <ShieldCheck className="h-3.5 w-3.5" />
                  {isMutating
                    ? 'Updating Backend...'
                    : !canWriteWorkspace
                      ? 'Read-Only (VIEWER)'
                      : quarantined
                        ? 'Release Quarantine'
                        : 'Isolate Node (Persist)'}
                </button>
              </div>
            )}
          </div>
        </motion.aside>
      )}
    </AnimatePresence>
  )
}
