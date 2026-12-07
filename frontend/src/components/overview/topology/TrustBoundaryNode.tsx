import type { Node, NodeProps } from '@xyflow/react'
import type { TrustBoundaryData } from '../../../types/commandCenter'

const ACCENT_MAP: Record<TrustBoundaryData['accent'], string> = {
  cyan: 'border-[#22E4FF]/35 bg-[#22E4FF]/[0.03]',
  blue: 'border-[#2F6BFF]/40 bg-[#2F6BFF]/[0.04]',
  violet: 'border-[#8B5CF6]/40 bg-[#8B5CF6]/[0.04]',
}

const LABEL_COLOR: Record<TrustBoundaryData['accent'], string> = {
  cyan: 'text-[#22E4FF]',
  blue: 'text-[#7BA4FF]',
  violet: 'text-[#C4B5FD]',
}

export function TrustBoundaryNode({ data }: NodeProps<Node<TrustBoundaryData>>) {
  return (
    <div
      className={`h-full w-full rounded-lg border border-dashed p-3 pointer-events-none ${ACCENT_MAP[data.accent]}`}
    >
      <div className="flex items-center justify-between gap-2 border-b border-[#1E2B52]/55 pb-1.5">
        <span
          className={`font-display text-[10px] font-bold tracking-[0.16em] uppercase ${LABEL_COLOR[data.accent]}`}
        >
          {data.label}
        </span>
        <span className="font-mono text-[8px] tracking-[0.1em] text-[#AAB6D6]/70">
          {data.zoneCode}
        </span>
      </div>
    </div>
  )
}
