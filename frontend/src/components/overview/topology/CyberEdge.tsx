import {
  BaseEdge,
  EdgeLabelRenderer,
  getSmoothStepPath,
  type Edge,
  type EdgeProps,
} from '@xyflow/react'
import type { TopologyEdgeSpec } from '../../../types/commandCenter'

export type CyberEdgeData = TopologyEdgeSpec & Record<string, unknown>

export function CyberEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
  markerEnd,
}: EdgeProps<Edge<CyberEdgeData>>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    sourcePosition,
    targetX,
    targetY,
    targetPosition,
    borderRadius: 12,
  })

  const isSuspicious = data?.pathType === 'suspicious'
  const isDimmed = Boolean(data?.isDimmed)
  const isSimulatedPropagation = Boolean(data?.isSimulatedPropagation)
  const strokeColor = isSuspicious ? '#FF4D6A' : '#22E4FF'

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        markerEnd={markerEnd}
        className={isSuspicious ? 'nexus-edge-suspicious' : 'nexus-edge-normal'}
        style={{
          stroke: strokeColor,
          strokeWidth: isSimulatedPropagation ? 2.8 : isSuspicious ? 2.4 : 1.75,
          opacity: isDimmed ? 0.25 : 1,
          strokeDasharray: data?.isSimulatedChannel ? '6 4' : undefined,
          filter: isDimmed
            ? undefined
            : isSuspicious
              ? 'drop-shadow(0 0 6px rgba(255, 77, 106, 0.7))'
              : 'drop-shadow(0 0 4px rgba(34, 228, 255, 0.45))',
        }}
      />
      {data?.channelLabel && (
        <EdgeLabelRenderer>
          <div
            style={{
              transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)`,
            }}
            className={`pointer-events-none nodrag nopan absolute rounded border px-1.5 py-0.5 font-mono text-[8px] tracking-[0.06em] backdrop-blur-md ${
              isSuspicious
                ? 'border-[#FF4D6A]/60 bg-[#1B0D1D]/90 text-[#FF8FA3]'
                : 'border-[#1E2B52] bg-[#060B18]/85 text-[#AAB6D6]'
            }`}
          >
            {data.channelLabel}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  )
}
