import {
  Background,
  BackgroundVariant,
  Controls,
  MarkerType,
  ReactFlow,
  useReactFlow,
  type Edge,
  type EdgeTypes,
  type Node,
  type NodeTypes,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import {
  AlertTriangle,
  ExternalLink,
  Lock,
  PanelRightClose,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { useEffect, useMemo, useRef, type RefObject } from 'react'
import { useNavigate } from 'react-router-dom'
import type {
  ApiArchitectureAnalysisResponse,
  ApiArchitectureSchema,
  ApiCascadeComponentImpact,
  ApiWhatIfSimulationResponse,
} from '../../types/architectureApi'
import type { TopologyNodeData, TrustBoundaryData } from '../../types/commandCenter'
import { buildWhatIfBlastGraph } from '../../utils/whatIfSimulation'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'
import { AgentNode } from '../overview/topology/AgentNode'
import { CyberEdge, type CyberEdgeData } from '../overview/topology/CyberEdge'
import { TrustBoundaryNode } from '../overview/topology/TrustBoundaryNode'

interface WhatIfBlastGraphProps {
  architecture: ApiArchitectureSchema | null
  analysis: ApiArchitectureAnalysisResponse | null
  activeSimulation: ApiWhatIfSimulationResponse | null
  previewTargetNodeId: string | null
  quarantinedIds: string[]
  selectedNodeId: string | null
  canWriteWorkspace: boolean
  mutatingNodeId: string | null
  isLoading: boolean
  onSelectNode: (nodeId: string | null) => void
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => Promise<unknown>
}

const NODE_TYPES: NodeTypes = {
  agentNode: AgentNode,
  trustBoundary: TrustBoundaryNode,
}

const EDGE_TYPES: EdgeTypes = {
  cyberEdge: CyberEdge,
}

function BlastViewportSync({
  containerRef,
  drawerOpen,
  nodeCount,
  simId,
}: {
  containerRef: RefObject<HTMLDivElement | null>
  drawerOpen: boolean
  nodeCount: number
  simId: string | null
}) {
  const { fitView } = useReactFlow()

  useEffect(() => {
    const timer = window.setTimeout(() => {
      fitView({ padding: 0.08, duration: 220 })
    }, 220)
    return () => window.clearTimeout(timer)
  }, [drawerOpen, nodeCount, simId, fitView])

  useEffect(() => {
    const el = containerRef.current
    if (!el || typeof ResizeObserver === 'undefined') return

    const observer = new ResizeObserver(() => {
      fitView({ padding: 0.08, duration: 180 })
    })
    observer.observe(el)
    return () => observer.disconnect()
  }, [containerRef, fitView])

  return null
}

export function WhatIfBlastGraph({
  architecture,
  analysis,
  activeSimulation,
  previewTargetNodeId,
  quarantinedIds,
  selectedNodeId,
  canWriteWorkspace,
  mutatingNodeId,
  isLoading,
  onSelectNode,
  onToggleQuarantine,
}: WhatIfBlastGraphProps) {
  const navigate = useNavigate()
  const canvasContainerRef = useRef<HTMLDivElement | null>(null)

  const mapped = useMemo(
    () =>
      buildWhatIfBlastGraph(
        architecture,
        analysis,
        activeSimulation,
        previewTargetNodeId,
        quarantinedIds,
      ),
    [architecture, analysis, activeSimulation, previewTargetNodeId, quarantinedIds],
  )

  const impactByNode = useMemo(() => {
    const map = new Map<string, ApiCascadeComponentImpact>()
    for (const item of activeSimulation?.cascade_impacts ?? []) {
      map.set(item.node_id, item)
    }
    return map
  }, [activeSimulation])

  const flowNodes = useMemo<Array<Node<TopologyNodeData | TrustBoundaryData>>>(() => {
    const zoneNodes: Array<Node<TrustBoundaryData>> = mapped.trustZones.map((zone) => ({
      id: zone.id,
      type: 'trustBoundary',
      position: zone.position,
      data: zone.data,
      style: zone.style,
      draggable: false,
      selectable: false,
      zIndex: 0,
    }))

    const agentNodes: Array<Node<TopologyNodeData>> = mapped.nodes.map((item) => {
      const isQuarantined = quarantinedIds.includes(item.data.id)
      return {
        id: item.data.id,
        type: 'agentNode',
        parentId: item.parentId,
        extent: 'parent',
        position: item.position,
        selected: selectedNodeId === item.data.id,
        zIndex: 10,
        data: {
          ...item.data,
          status: isQuarantined ? 'QUARANTINED' : item.data.status,
          isQuarantined,
          isSelected: selectedNodeId === item.data.id,
        },
      }
    })

    return [...zoneNodes, ...agentNodes]
  }, [mapped, quarantinedIds, selectedNodeId])

  const flowEdges = useMemo<Array<Edge<CyberEdgeData>>>(() => {
    return mapped.edges.map((spec) => {
      const effectiveType = spec.pathType
      return {
        id: spec.id,
        source: spec.source,
        target: spec.target,
        type: 'cyberEdge',
        zIndex: spec.isSimulatedPropagation ? 8 : 5,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: effectiveType === 'suspicious' ? '#FF4D6A' : '#22E4FF',
          width: 16,
          height: 16,
        },
        data: { ...spec },
      }
    })
  }, [mapped.edges])

  const selectedNode = useMemo(() => {
    if (!selectedNodeId) return null
    return mapped.nodes.find((n) => n.data.id === selectedNodeId)?.data ?? null
  }, [mapped.nodes, selectedNodeId])

  const selectedImpact = selectedNode ? (impactByNode.get(selectedNode.id) ?? null) : null
  const isSelectedQuarantined = selectedNode ? quarantinedIds.includes(selectedNode.id) : false

  return (
    <CyberPanel
      title="Blast Radius & Cascade Graph"
      subtitle={
        activeSimulation
          ? `SIMULATED propagation overlay from target '${activeSimulation.scenario.target_node_id}' across workspace trust zones`
          : 'Pre-execution architecture view · target component highlighted before simulation'
      }
      badge={activeSimulation ? 'SIMULATED' : 'STANDBY VIEW'}
      accent={activeSimulation ? 'critical' : 'blue'}
      contentClassName="!p-0"
      headerAction={
        <div className="flex flex-wrap items-center gap-2.5 font-mono text-[10px]">
          <span className="flex items-center gap-1.5 text-[#FF6B84]">
            <span className="h-2 w-2 rounded-full bg-[#FF4D6A]" />
            Target (H0)
          </span>
          <span className="flex items-center gap-1.5 text-[#F0ABFC]">
            <span className="h-2 w-2 rounded-full bg-[#C026D3]" />
            Cascade (H1+)
          </span>
          <span className="flex items-center gap-1.5 text-[#34D399]">
            <span className="h-2 w-2 rounded-full bg-[#10B981]" />
            Contained / Quarantined
          </span>
          <span className="flex items-center gap-1.5 text-[#AAB6D6]">
            <span className="h-2 w-2 rounded-full bg-[#22E4FF]/55" />
            Unaffected
          </span>
        </div>
      }
    >
      <div className="nexus-reactflow flex h-[480px] xl:h-[540px] w-full grow overflow-hidden bg-[#040814]">
        {isLoading && mapped.nodes.length === 0 ? (
          <div className="flex h-full w-full items-center justify-center font-mono text-xs text-[#AAB6D6]">
            Loading workspace topology for simulation...
          </div>
        ) : mapped.nodes.length === 0 ? (
          <div className="flex h-full w-full items-center justify-center p-6 text-center font-mono text-xs text-[#AAB6D6]">
            No architecture components available in the selected workspace.
          </div>
        ) : (
          <>
            <div ref={canvasContainerRef} className="relative h-full min-w-0 flex-1">
              <ReactFlow
                nodes={flowNodes}
                edges={flowEdges}
                nodeTypes={NODE_TYPES}
                edgeTypes={EDGE_TYPES}
                fitView
                fitViewOptions={{ padding: 0.08 }}
                minZoom={0.45}
                maxZoom={1.6}
                onNodeClick={(_, node) => {
                  if (node.type === 'agentNode') {
                    onSelectNode(selectedNodeId === node.id ? null : node.id)
                  }
                }}
                onPaneClick={() => onSelectNode(null)}
                proOptions={{ hideAttribution: true }}
              >
                <BlastViewportSync
                  containerRef={canvasContainerRef}
                  drawerOpen={selectedNode !== null}
                  nodeCount={mapped.nodes.length}
                  simId={activeSimulation?.simulation_id ?? null}
                />
                <Background
                  variant={BackgroundVariant.Dots}
                  gap={20}
                  size={1}
                  color="rgba(47, 107, 255, 0.22)"
                />
                <Controls showInteractive={false} />
              </ReactFlow>
            </div>

            {selectedNode && (
              <aside
                aria-label="Simulation Component Inspector"
                className="flex h-full w-[312px] shrink-0 flex-col border-l border-[#C026D3]/45 bg-[#070D1D]/98 p-3.5 shadow-[-12px_0_28px_rgba(0,0,0,0.5)]"
              >
                <div className="flex items-start justify-between gap-2 border-b border-[#1E2B52] pb-2.5">
                  <div className="min-w-0">
                    <div className="font-mono text-[9px] tracking-[0.12em] text-[#C026D3] uppercase">
                      BLAST INSPECTOR · {activeSimulation ? 'SIMULATED' : selectedNode.provenance}
                    </div>
                    <h3 className="mt-0.5 font-display text-sm font-bold leading-snug text-[#EAF0FF]">
                      {selectedNode.label}
                    </h3>
                    <div className="font-mono text-[10px] text-[#AAB6D6]/80">
                      {selectedNode.codeName} · id: {selectedNode.id}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => onSelectNode(null)}
                    aria-label="Close simulation component inspector"
                    className="rounded border border-[#1E2B52] bg-[#111A36] p-1 text-[#AAB6D6] transition hover:border-[#22E4FF] hover:text-[#22E4FF]"
                  >
                    <PanelRightClose className="h-3.5 w-3.5" />
                  </button>
                </div>

                <div className="mt-3 flex-1 space-y-3 overflow-y-auto pr-1 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <StatusPill
                      label={
                        isSelectedQuarantined
                          ? 'QUARANTINED'
                          : selectedNode.simulationRole === 'target'
                            ? 'SIM TARGET (H0)'
                            : selectedNode.simulationRole === 'cascade'
                              ? `CASCADE H${selectedNode.simulationHop ?? 1}`
                              : selectedNode.simulationRole === 'contained'
                                ? 'CONTAINED'
                                : activeSimulation
                                  ? 'UNAFFECTED'
                                  : selectedNode.criticalityIndicator?.toUpperCase() ?? 'LOADED'
                      }
                      tone={
                        isSelectedQuarantined || selectedNode.simulationRole === 'contained'
                          ? 'emerald'
                          : selectedNode.simulationRole === 'target'
                            ? 'critical'
                            : selectedNode.simulationRole === 'cascade'
                              ? 'violet'
                              : 'neutral'
                      }
                    />
                    <span className="font-mono text-[11px] text-[#AAB6D6]">
                      Blast{' '}
                      <strong className="text-[#EAF0FF]">
                        {selectedNode.blastRadiusScore ?? 0}
                      </strong>
                    </span>
                  </div>

                  {selectedNode.isSinglePointOfFailure && (
                    <div className="flex items-center gap-2 rounded border border-[#FF4D6A]/45 bg-[#FF4D6A]/10 px-2.5 py-2 text-[11px] text-[#FFB3C0]">
                      <AlertTriangle className="h-3.5 w-3.5 shrink-0 text-[#FF4D6A]" />
                      Structural Single Point of Failure (SPOF)
                    </div>
                  )}

                  {activeSimulation ? (
                    <div className="rounded border border-[#C026D3]/45 bg-[#120A20] p-2.5 space-y-1.5">
                      <div className="font-mono text-[9px] tracking-[0.08em] text-[#F0ABFC] uppercase">
                        Counterfactual Impact (SIMULATED)
                      </div>
                      {selectedImpact ? (
                        <div className="space-y-1 font-mono text-[10px] text-[#EAF0FF]">
                          <div>
                            Consequence:{' '}
                            <span className="text-[#F0ABFC]">
                              {selectedImpact.consequence_type}
                            </span>
                          </div>
                          <div>
                            Hop Distance: <strong>H{selectedImpact.hop_distance}</strong> · Score:{' '}
                            <strong className="text-[#FF8FA3]">
                              {selectedImpact.propagated_impact_score}%
                            </strong>
                          </div>
                          <div className="text-[#AAB6D6]">
                            Path: {selectedImpact.propagation_path.join(' → ')}
                          </div>
                          {selectedImpact.attenuating_controls.length > 0 && (
                            <div className="text-[#34D399]">
                              Controls: {selectedImpact.attenuating_controls.join(', ')}
                            </div>
                          )}
                        </div>
                      ) : (
                        <p className="font-mono text-[10px] text-[#AAB6D6]">
                          Not reached by counterfactual propagation in the active simulation.
                        </p>
                      )}
                    </div>
                  ) : (
                    <div className="rounded border border-[#1E2B52] bg-[#0B1226]/70 p-2.5 font-mono text-[10px] text-[#AAB6D6]">
                      Run a WhatIf simulation to compute counterfactual impact for this node.
                    </div>
                  )}

                  <div className="rounded border border-[#1E2B52] bg-[#0B1226]/70 p-2.5 space-y-1">
                    <div className="font-mono text-[9px] text-[#AAB6D6] uppercase">
                      Trust Zone & Classification
                    </div>
                    <div className="text-[11px] font-semibold text-[#EAF0FF]">
                      {selectedNode.trustBoundaryLabel}
                    </div>
                    <div className="font-mono text-[10px] text-[#22E4FF]">
                      trust_level: {selectedNode.trustLevel} · type:{' '}
                      {selectedNode.rawType ?? selectedNode.kind}
                    </div>
                  </div>

                  <div className="rounded border border-[#1E2B52] bg-[#0B1226]/70 p-2.5 space-y-1 font-mono text-[10px]">
                    <div className="text-[9px] text-[#AAB6D6] uppercase">
                      Baseline Dependencies (COMPUTED)
                    </div>
                    <div className="text-[#EAF0FF]">
                      Downstream ({selectedNode.downstreamDependencies.length}):{' '}
                      {selectedNode.downstreamDependencies.join(', ') || 'None'}
                    </div>
                    <div className="text-[#F0ABFC]">
                      Sensitive Dest:{' '}
                      {selectedNode.reachableSensitiveDestinations.join(', ') || 'None'}
                    </div>
                  </div>
                </div>

                <div className="mt-3 space-y-2 border-t border-[#1E2B52] pt-3">
                  <button
                    type="button"
                    onClick={() => navigate(`/topology?node=${encodeURIComponent(selectedNode.id)}`)}
                    className="flex w-full items-center justify-center gap-1.5 rounded border border-[#22E4FF]/55 bg-[#22E4FF]/10 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.06em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/20"
                  >
                    <ExternalLink className="h-3.5 w-3.5" />
                    Inspect in Agent Topology
                  </button>

                  {canWriteWorkspace ? (
                    <button
                      type="button"
                      disabled={mutatingNodeId === selectedNode.id}
                      onClick={() => {
                        void onToggleQuarantine(selectedNode.id, isSelectedQuarantined)
                      }}
                      className={`flex w-full items-center justify-center gap-1.5 rounded border px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.06em] uppercase transition disabled:opacity-50 ${
                        isSelectedQuarantined
                          ? 'border-[#10B981]/60 bg-[#10B981]/15 text-[#34D399] hover:bg-[#10B981]/25'
                          : 'border-[#F59E0B]/60 bg-[#F59E0B]/15 text-[#FDE68A] hover:bg-[#F59E0B]/25'
                      }`}
                    >
                      {isSelectedQuarantined ? (
                        <>
                          <ShieldCheck className="h-3.5 w-3.5" />
                          Release Quarantine
                        </>
                      ) : (
                        <>
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Quarantine Component
                        </>
                      )}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled
                      title="Read-only VIEWER role cannot modify quarantine state"
                      className="flex w-full cursor-not-allowed items-center justify-center gap-1.5 rounded border border-[#1E2B52] bg-[#0B1226] px-3 py-1.5 font-mono text-[10px] text-[#AAB6D6]/60 uppercase"
                    >
                      <Lock className="h-3.5 w-3.5" />
                      Read-Only (VIEWER)
                    </button>
                  )}
                </div>
              </aside>
            )}
          </>
        )}
      </div>
    </CyberPanel>
  )
}
