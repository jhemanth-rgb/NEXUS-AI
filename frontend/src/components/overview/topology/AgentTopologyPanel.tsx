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
import { AlertCircle, RefreshCw, Sparkles } from 'lucide-react'
import { useEffect, useMemo, useRef, type RefObject } from 'react'
import type {
  ApiArchitectureEdge,
  ApiIncidentItemResponse,
} from '../../../types/architectureApi'
import type { BackendConnectionStatus } from '../../../hooks/useArchitectureIntelligence'
import type {
  TopologyEdgeSpec,
  TopologyNodeData,
  TrustBoundaryData,
} from '../../../types/commandCenter'
import type { MappedNodeLayout, MappedTrustZone } from '../../../utils/topologyMapper'
import { CyberPanel } from '../../common/CyberPanel'
import { AgentNode } from './AgentNode'
import { CyberEdge, type CyberEdgeData } from './CyberEdge'
import { TopologyInspector } from './TopologyInspector'
import { TrustBoundaryNode } from './TrustBoundaryNode'

interface AgentTopologyPanelProps {
  architectureName: string | null
  trustZones: MappedTrustZone[]
  nodesData: MappedNodeLayout[]
  edgesSpec: TopologyEdgeSpec[]
  selectedNodeId: string | null
  quarantinedIds: string[]
  searchQuery: string
  connectionStatus: BackendConnectionStatus
  isLoading: boolean
  isAnalyzed: boolean
  canWriteWorkspace: boolean
  mutatingNodeId: string | null
  errorMessage: string | null
  onSelectNode: (nodeId: string | null) => void
  onToggleQuarantine: (nodeId: string, currentlyIsolated: boolean) => void
  onRefresh: () => void
  onAnalyze: () => void
  canvasHeightClassName?: string
  subtitleOverride?: string
  badgeOverride?: string
  workspaceName?: string
  workspaceEnvironment?: string
  rawEdges?: ApiArchitectureEdge[]
  relatedIncidents?: ApiIncidentItemResponse[]
  emptyFilterMessage?: string | null
  onResetFilters?: () => void
  readOnlyMode?: boolean
}

const NODE_TYPES: NodeTypes = {
  agentNode: AgentNode,
  trustBoundary: TrustBoundaryNode,
}

const EDGE_TYPES: EdgeTypes = {
  cyberEdge: CyberEdge,
}

function TopologyViewportSync({
  containerRef,
  drawerOpen,
  nodeCount,
}: {
  containerRef: RefObject<HTMLDivElement | null>
  drawerOpen: boolean
  nodeCount: number
}) {
  const { fitView } = useReactFlow()

  useEffect(() => {
    const timer = window.setTimeout(() => {
      fitView({ padding: 0.08, duration: 240 })
    }, 260)
    return () => window.clearTimeout(timer)
  }, [drawerOpen, nodeCount, fitView])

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

export function AgentTopologyPanel({
  architectureName,
  trustZones,
  nodesData,
  edgesSpec,
  selectedNodeId,
  quarantinedIds,
  searchQuery,
  connectionStatus,
  isLoading,
  isAnalyzed,
  canWriteWorkspace,
  mutatingNodeId,
  errorMessage,
  onSelectNode,
  onToggleQuarantine,
  onRefresh,
  onAnalyze,
  canvasHeightClassName = 'h-[470px] xl:h-[515px]',
  subtitleOverride,
  badgeOverride,
  workspaceName,
  workspaceEnvironment,
  rawEdges,
  relatedIncidents,
  emptyFilterMessage = null,
  onResetFilters,
  readOnlyMode = false,
}: AgentTopologyPanelProps) {
  const normalizedQuery = searchQuery.trim().toLowerCase()
  const canvasContainerRef = useRef<HTMLDivElement | null>(null)

  const flowNodes = useMemo<Array<Node<TopologyNodeData | TrustBoundaryData>>>(() => {
    const zoneNodes: Array<Node<TrustBoundaryData>> = trustZones.map((zone) => ({
      id: zone.id,
      type: 'trustBoundary',
      position: zone.position,
      data: zone.data,
      style: zone.style,
      draggable: false,
      selectable: false,
      zIndex: 0,
    }))

    const agentNodes: Array<Node<TopologyNodeData>> = nodesData.map((item) => {
      const isQuarantined = quarantinedIds.includes(item.data.id)
      const matchesQuery =
        normalizedQuery.length > 0 &&
        (item.data.label.toLowerCase().includes(normalizedQuery) ||
          item.data.codeName.toLowerCase().includes(normalizedQuery))

      return {
        id: item.data.id,
        type: 'agentNode',
        parentId: item.parentId,
        extent: 'parent',
        position: item.position,
        selected: selectedNodeId === item.data.id || matchesQuery,
        zIndex: 10,
        data: {
          ...item.data,
          status: isQuarantined ? 'QUARANTINED' : item.data.status,
          isQuarantined,
          isSelected: selectedNodeId === item.data.id || matchesQuery,
        },
      }
    })

    return [...zoneNodes, ...agentNodes]
  }, [trustZones, nodesData, quarantinedIds, selectedNodeId, normalizedQuery])

  const flowEdges = useMemo<Array<Edge<CyberEdgeData>>>(() => {
    return edgesSpec.map((spec) => {
      const sourceQuarantined = quarantinedIds.includes(spec.source)
      const targetQuarantined = quarantinedIds.includes(spec.target)
      const effectiveType =
        sourceQuarantined || targetQuarantined ? 'normal' : spec.pathType

      return {
        id: spec.id,
        source: spec.source,
        target: spec.target,
        type: 'cyberEdge',
        zIndex: 5,
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: effectiveType === 'suspicious' ? '#FF4D6A' : '#22E4FF',
          width: 16,
          height: 16,
        },
        data: {
          ...spec,
          pathType: effectiveType,
          channelLabel:
            sourceQuarantined || targetQuarantined
              ? 'Isolated (Quarantined)'
              : spec.channelLabel,
        },
      }
    })
  }, [edgesSpec, quarantinedIds])

  const selectedNode = useMemo(() => {
    if (!selectedNodeId) return null
    return nodesData.find((n) => n.data.id === selectedNodeId)?.data ?? null
  }, [nodesData, selectedNodeId])

  const badgeText =
    badgeOverride ??
    (isAnalyzed
      ? 'COMPUTED'
      : connectionStatus === 'connected'
        ? 'BACKEND SCHEMA'
        : connectionStatus === 'checking'
          ? 'LOADING'
          : 'OFFLINE')

  return (
    <CyberPanel
      title="Agent Topology Mesh"
      subtitle={
        subtitleOverride ??
        (architectureName
          ? `${architectureName} · select any node to inspect dependencies & permissions`
          : 'Live architecture topology from FastAPI /api/v1/architectures/sample')
      }
      badge={badgeText}
      accent={connectionStatus === 'disconnected' ? 'critical' : 'blue'}
      delay={0.06}
      contentClassName="!p-0"
      headerAction={
        <div className="flex flex-wrap items-center gap-2.5 font-mono text-[10px]">
          <span className="flex items-center gap-1.5 text-[#22E4FF]">
            <span className="h-0.5 w-3.5 bg-[#22E4FF]" />
            Standard Flow
          </span>
          <span className="flex items-center gap-1.5 text-[#FF6B84]">
            <span className="h-0.5 w-3.5 border-t-2 border-dashed border-[#FF4D6A]" />
            Sensitive / Boundary Crossing
          </span>
          <button
            type="button"
            onClick={onRefresh}
            disabled={isLoading}
            title="Refresh sample architecture from backend"
            className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#0A1022] px-2 py-1 text-[10px] text-[#AAB6D6] transition hover:border-[#22E4FF]/60 hover:text-[#22E4FF] disabled:opacity-50"
          >
            <RefreshCw className={`h-3 w-3 ${isLoading ? 'animate-spin' : ''}`} />
            Refresh
          </button>
        </div>
      }
    >
      <div
        className={`nexus-reactflow flex ${canvasHeightClassName} w-full grow overflow-hidden bg-[#040814]`}
      >
        {nodesData.length === 0 ? (
          emptyFilterMessage && connectionStatus !== 'disconnected' ? (
            <div className="flex h-full w-full flex-col items-center justify-center gap-3 p-6 text-center">
              <AlertCircle className="h-8 w-8 text-[#22E4FF]" />
              <div className="max-w-md space-y-1">
                <div className="font-display text-sm font-bold text-[#EAF0FF] uppercase">
                  No Matching Components
                </div>
                <p className="text-xs text-[#AAB6D6]">{emptyFilterMessage}</p>
              </div>
              {onResetFilters && (
                <button
                  type="button"
                  onClick={onResetFilters}
                  className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.08em] text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
                >
                  Reset Filters
                </button>
              )}
            </div>
          ) : (
            <div className="flex h-full w-full flex-col items-center justify-center gap-3 p-6 text-center">
              <AlertCircle
                className={`h-8 w-8 ${
                  connectionStatus === 'disconnected'
                    ? 'text-[#FF4D6A]'
                    : 'text-[#22E4FF] animate-pulse'
                }`}
              />
              <div className="max-w-md space-y-1">
                <div className="font-display text-sm font-bold text-[#EAF0FF] uppercase">
                  {connectionStatus === 'disconnected'
                    ? 'Backend Topology Unavailable'
                    : 'Fetching Architecture Topology...'}
                </div>
                <p className="text-xs text-[#AAB6D6]">
                  {errorMessage ||
                    'Connecting to FastAPI backend to retrieve sample architecture nodes and edges.'}
                </p>
              </div>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={onRefresh}
                  className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.08em] text-[#22E4FF] uppercase hover:bg-[#22E4FF]/25"
                >
                  <RefreshCw className="h-3.5 w-3.5" />
                  Retry Backend Connection
                </button>
                <button
                  type="button"
                  disabled={!canWriteWorkspace}
                  title={
                    !canWriteWorkspace
                      ? 'Read-only VIEWER role cannot trigger workspace analysis'
                      : undefined
                  }
                  onClick={onAnalyze}
                  className="inline-flex items-center gap-1.5 rounded border border-[#8B5CF6]/60 bg-[#8B5CF6]/15 px-3 py-1.5 font-display text-[11px] font-semibold tracking-[0.08em] text-[#C4B5FD] uppercase hover:bg-[#8B5CF6]/25 disabled:cursor-not-allowed disabled:opacity-45"
                >
                  <Sparkles className="h-3.5 w-3.5" />
                  Analyze Architecture
                </button>
              </div>
            </div>
          )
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
                <TopologyViewportSync
                  containerRef={canvasContainerRef}
                  drawerOpen={selectedNode !== null}
                  nodeCount={nodesData.length}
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

            <TopologyInspector
              node={selectedNode}
              quarantined={selectedNode ? quarantinedIds.includes(selectedNode.id) : false}
              canWriteWorkspace={canWriteWorkspace}
              isMutating={selectedNode ? mutatingNodeId === selectedNode.id : false}
              onToggleQuarantine={onToggleQuarantine}
              onClose={() => onSelectNode(null)}
              workspaceName={workspaceName}
              workspaceEnvironment={workspaceEnvironment}
              rawEdges={rawEdges}
              relatedIncidents={relatedIncidents}
              readOnlyMode={readOnlyMode}
            />
          </>
        )}
      </div>
    </CyberPanel>
  )
}
