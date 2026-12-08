import { Handle, Position, type Node, type NodeProps } from '@xyflow/react'
import {
  Bot,
  BrainCircuit,
  Cpu,
  Database,
  HardDrive,
  Layers,
  Network,
  ShieldCheck,
  Wrench,
} from 'lucide-react'
import type { AgentNodeKind, TopologyNodeData } from '../../../types/commandCenter'

const KIND_ICONS: Record<AgentNodeKind, typeof Bot> = {
  orchestrator: Cpu,
  agent: Bot,
  llm: BrainCircuit,
  gateway: ShieldCheck,
  database: Database,
  vector: HardDrive,
  tools: Wrench,
  memory: Layers,
}

export function AgentNode({ data, selected }: NodeProps<Node<TopologyNodeData>>) {
  const Icon = KIND_ICONS[data.kind] ?? Network
  const simRole = data.simulationRole
  const isSuspicious = data.status === 'SUSPICIOUS' || simRole === 'target'
  const isQuarantined =
    data.status === 'QUARANTINED' || data.isQuarantined || simRole === 'contained'
  const isElevated = data.status === 'ELEVATED' || simRole === 'cascade'
  const isPreviewTarget = simRole === 'preview-target'
  const isUnaffected = simRole === 'unaffected'

  const frameStyle = isQuarantined
    ? 'border-[#10B981] bg-[#081F1A]/95 shadow-[0_0_20px_rgba(16,185,129,0.32)]'
    : simRole === 'target'
      ? 'border-[#FF4D6A] bg-[#240B1B]/95 shadow-[0_0_26px_rgba(255,77,106,0.52)]'
      : simRole === 'cascade'
        ? 'border-[#C026D3] bg-[#1A0D2B]/95 shadow-[0_0_22px_rgba(192,38,211,0.4)]'
        : isPreviewTarget
          ? 'border-[#22E4FF] bg-[#0F1B3D]/95 shadow-[0_0_22px_rgba(34,228,255,0.4)]'
          : isSuspicious
            ? 'border-[#FF4D6A] bg-[#1B0D1D]/95 shadow-[0_0_22px_rgba(255,77,106,0.38)]'
            : isElevated
              ? 'border-[#8B5CF6] bg-[#131633]/95 shadow-[0_0_18px_rgba(139,92,246,0.3)]'
              : 'border-[#22E4FF]/55 bg-[#0C152E]/95 shadow-[0_0_18px_rgba(34,228,255,0.18)]'

  const selectedRing =
    selected || data.isSelected
      ? 'ring-2 ring-[#22E4FF] ring-offset-2 ring-offset-[#02040A]'
      : ''

  const dotColor = isQuarantined
    ? 'bg-[#10B981]'
    : simRole === 'target' || isSuspicious
      ? 'bg-[#FF4D6A] animate-pulse'
      : simRole === 'cascade' || isElevated
        ? 'bg-[#C026D3]'
        : isPreviewTarget
          ? 'bg-[#22E4FF] animate-pulse'
          : 'bg-[#22E4FF]'

  const statusLabel =
    simRole === 'target'
      ? `SIM TARGET · H${data.simulationHop ?? 0}`
      : simRole === 'cascade'
        ? `CASCADE H${data.simulationHop ?? 1} · ${data.simulationScore ?? 0}%`
        : simRole === 'contained'
          ? 'CONTAINED'
          : simRole === 'preview-target'
            ? 'SELECTED TARGET'
            : isQuarantined
              ? 'QUARANTINED'
              : data.criticalityIndicator
                ? data.criticalityIndicator.toUpperCase()
                : 'LOADED'

  return (
    <div
      className={`relative w-[198px] rounded-md border px-3 py-2.5 transition-all backdrop-blur-md ${frameStyle} ${selectedRing} ${
        isUnaffected ? 'opacity-55 hover:opacity-90' : ''
      }`}
    >
      <Handle
        type="target"
        position={Position.Left}
        className="!h-2.5 !w-2.5 !border !border-[#22E4FF] !bg-[#0A1022]"
      />
      <Handle
        type="source"
        position={Position.Right}
        className="!h-2.5 !w-2.5 !border !border-[#22E4FF] !bg-[#0A1022]"
      />

      <span className="pointer-events-none absolute top-0.5 left-0.5 h-1.5 w-1.5 border-t border-l border-[#22E4FF]/70" />
      <span className="pointer-events-none absolute right-0.5 bottom-0.5 h-1.5 w-1.5 border-r border-b border-[#22E4FF]/70" />

      <div className="flex items-start justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[#1E2B52] bg-[#060B18] text-[#22E4FF]">
            <Icon className="h-3.5 w-3.5" />
          </div>
          <div className="min-w-0">
            <div className="truncate font-display text-xs font-semibold tracking-wide text-[#EAF0FF]">
              {data.label}
            </div>
            <div className="truncate font-mono text-[9px] text-[#AAB6D6]/75">
              {data.codeName}
            </div>
          </div>
        </div>
        <span className={`mt-1 h-2 w-2 shrink-0 rounded-full ${dotColor}`} />
      </div>

      <div className="mt-2 flex items-center justify-between gap-1 border-t border-[#1E2B52]/75 pt-1.5 font-mono text-[9px]">
        <span
          className={
            isQuarantined
              ? 'text-[#FBBF24]'
              : isSuspicious
                ? 'text-[#FF6B84]'
                : isElevated
                  ? 'text-[#C4B5FD]'
                  : 'text-[#22E4FF]'
          }
        >
          {statusLabel}
          {data.isSinglePointOfFailure ? ' · SPOF' : ''}
        </span>
        <span className="text-[#AAB6D6]">
          {data.blastRadiusScore !== null ? (
            <>
              BLAST <strong className="text-[#EAF0FF]">{data.blastRadiusScore}</strong>
            </>
          ) : (
            <span className="text-[#AAB6D6]/70">NOT RUN</span>
          )}
        </span>
      </div>
    </div>
  )
}
