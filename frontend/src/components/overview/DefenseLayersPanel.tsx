import { motion } from 'framer-motion'
import { DatabaseZap, Filter, KeyRound, ScanSearch } from 'lucide-react'
import { useState } from 'react'
import type { DefenseLayer } from '../../types/commandCenter'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface DefenseLayersPanelProps {
  layers: DefenseLayer[]
  searchQuery: string
}

const LAYER_ICONS: Record<string, typeof Filter> = {
  'input-filtering': Filter,
  'tool-permissions': KeyRound,
  'memory-isolation': DatabaseZap,
  'output-inspection': ScanSearch,
}

export function DefenseLayersPanel({ layers, searchQuery }: DefenseLayersPanelProps) {
  const [expandedLayerId, setExpandedLayerId] = useState<string | null>(null)
  const normalizedQuery = searchQuery.trim().toLowerCase()

  return (
    <CyberPanel
      title="Defense Layers"
      subtitle="Runtime guardrail controls across prompt, tool, memory & egress"
      accent="blue"
      delay={0.08}
    >
      <div className="space-y-2.5">
        {layers.map((layer) => {
          const Icon = LAYER_ICONS[layer.id] ?? Filter
          const isExpanded = expandedLayerId === layer.id
          const matchesSearch =
            normalizedQuery.length > 0 &&
            (layer.name.toLowerCase().includes(normalizedQuery) ||
              layer.code.toLowerCase().includes(normalizedQuery) ||
              layer.policyNote.toLowerCase().includes(normalizedQuery))

          const tone =
            layer.status === 'HARDENED'
              ? 'cyan'
              : layer.status === 'ENFORCING'
                ? 'blue'
                : 'critical'

          const barGradient =
            layer.status === 'STRESSED'
              ? 'from-[#FF4D6A] to-[#C026D3]'
              : layer.status === 'ENFORCING'
                ? 'from-[#2F6BFF] to-[#8B5CF6]'
                : 'from-[#22E4FF] to-[#2F6BFF]'

          return (
            <button
              key={layer.id}
              type="button"
              onClick={() =>
                setExpandedLayerId((prev) => (prev === layer.id ? null : layer.id))
              }
              className={`w-full rounded-md border px-3 py-2.5 text-left transition ${
                matchesSearch
                  ? 'border-[#22E4FF] bg-[#111A36] shadow-[0_0_14px_rgba(34,228,255,0.2)]'
                  : 'border-[#1E2B52]/90 bg-[#0A1022]/80 hover:border-[#2F6BFF]/70 hover:bg-[#111A36]/75'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[#1E2B52] bg-[#111A36] text-[#22E4FF]">
                    <Icon className="h-3.5 w-3.5" />
                  </span>
                  <div className="min-w-0">
                    <div className="truncate text-xs font-semibold text-[#EAF0FF]">
                      {layer.name}
                    </div>
                    <div className="font-mono text-[9px] text-[#AAB6D6]/75">
                      {layer.code} · {layer.inspectedCount}
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2 shrink-0">
                  <StatusPill label={layer.status} tone={tone} />
                  <span className="font-display text-sm font-bold text-[#EAF0FF] w-10 text-right">
                    {layer.effectiveness}%
                  </span>
                </div>
              </div>

              {/* Animated Effectiveness Bar */}
              <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                <motion.div
                  initial={{ width: 0 }}
                  animate={{ width: `${layer.effectiveness}%` }}
                  transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
                  className={`h-full rounded-full bg-gradient-to-r ${barGradient}`}
                />
              </div>

              {isExpanded && (
                <div className="mt-2 border-t border-[#1E2B52]/70 pt-2 text-[11px] text-[#AAB6D6]">
                  <p>{layer.policyNote}</p>
                  <div className="mt-1 font-mono text-[10px] text-[#22E4FF]">
                    Blocked events (demo window): {layer.blockedCount}
                  </div>
                </div>
              )}
            </button>
          )
        })}
      </div>
    </CyberPanel>
  )
}
