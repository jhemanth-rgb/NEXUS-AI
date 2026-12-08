import { motion } from 'framer-motion'
import { Check, DatabaseZap, Edit3, Filter, KeyRound, ScanSearch } from 'lucide-react'
import { useState } from 'react'
import type { ApiDefenseLayersResponse } from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface DefenseLayersPanelProps {
  defenseLayers: ApiDefenseLayersResponse | null
  searchQuery: string
  isLoading: boolean
  canWriteWorkspace: boolean
  updatingLayerId: string | null
  onSavePolicy: (layerId: string, policyNote: string) => Promise<void>
}

const LAYER_ICONS: Record<string, typeof Filter> = {
  'input-filtering': Filter,
  'tool-permissions': KeyRound,
  'memory-isolation': DatabaseZap,
  'output-inspection': ScanSearch,
}

export function DefenseLayersPanel({
  defenseLayers,
  searchQuery,
  isLoading,
  canWriteWorkspace,
  updatingLayerId,
  onSavePolicy,
}: DefenseLayersPanelProps) {
  const [expandedLayerId, setExpandedLayerId] = useState<string | null>(null)
  const [editingLayerId, setEditingLayerId] = useState<string | null>(null)
  const [draftNote, setDraftNote] = useState('')
  const normalizedQuery = searchQuery.trim().toLowerCase()

  const layers = defenseLayers?.layers ?? []

  return (
    <CyberPanel
      title="Defense Layers"
      subtitle="Guardrail evaluation from topology controls & observed telemetry"
      badge={defenseLayers ? defenseLayers.provenance : isLoading ? 'LOADING' : 'NOT RUN'}
      accent="blue"
      delay={0.08}
    >
      {isLoading && layers.length === 0 ? (
        <div className="space-y-2.5">
          {[0, 1, 2, 3].map((idx) => (
            <div key={idx} className="h-16 rounded-md bg-[#111A36]/60 animate-pulse" />
          ))}
        </div>
      ) : layers.length === 0 ? (
        <div className="rounded border border-dashed border-[#1E2B52] p-6 text-center text-xs text-[#AAB6D6]">
          Defense layer posture unavailable while backend is disconnected.
        </div>
      ) : (
        <div className="space-y-2.5">
          {layers.map((layer) => {
            const Icon = LAYER_ICONS[layer.id] ?? Filter
            const isExpanded = expandedLayerId === layer.id
            const isEditing = editingLayerId === layer.id
            const isSaving = updatingLayerId === layer.id

            const matchesSearch =
              normalizedQuery.length > 0 &&
              (layer.name.toLowerCase().includes(normalizedQuery) ||
                layer.code.toLowerCase().includes(normalizedQuery) ||
                layer.policy_note.toLowerCase().includes(normalizedQuery))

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
              <div
                key={layer.id}
                className={`rounded-md border px-3 py-2.5 transition ${
                  matchesSearch
                    ? 'border-[#22E4FF] bg-[#111A36] shadow-[0_0_14px_rgba(34,228,255,0.2)]'
                    : 'border-[#1E2B52]/90 bg-[#0A1022]/80 hover:border-[#2F6BFF]/70'
                }`}
              >
                <button
                  type="button"
                  onClick={() =>
                    setExpandedLayerId((prev) => (prev === layer.id ? null : layer.id))
                  }
                  className="w-full text-left"
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded border border-[#1E2B52] bg-[#111A36] text-[#22E4FF]">
                        <Icon className="h-3.5 w-3.5" />
                      </span>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold leading-snug text-[#EAF0FF]">
                          {layer.name}
                        </div>
                        <div className="font-mono text-[9px] text-[#AAB6D6]/75">
                          {layer.code} · {layer.inspected_count}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-col items-end gap-0.5 shrink-0">
                      <span className="font-display text-sm font-bold leading-none text-[#EAF0FF]">
                        {layer.effectiveness}%
                      </span>
                      <StatusPill label={layer.status} tone={tone} />
                    </div>
                  </div>

                  <div className="mt-2 h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                    <motion.div
                      initial={{ width: 0 }}
                      animate={{ width: `${layer.effectiveness}%` }}
                      transition={{ duration: 0.65, ease: [0.22, 1, 0.36, 1] }}
                      className={`h-full rounded-full bg-gradient-to-r ${barGradient}`}
                    />
                  </div>
                </button>

                {isExpanded && (
                  <div className="mt-2.5 border-t border-[#1E2B52]/70 pt-2 text-[11px] text-[#AAB6D6]">
                    {isEditing && canWriteWorkspace ? (
                      <div className="space-y-2">
                        <input
                          type="text"
                          value={draftNote}
                          onChange={(e) => setDraftNote(e.target.value)}
                          aria-label={`Edit policy note for ${layer.name}`}
                          className="w-full rounded border border-[#22E4FF]/60 bg-[#060B18] px-2 py-1 text-[11px] text-[#EAF0FF] focus:outline-none"
                        />
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={isSaving || !draftNote.trim()}
                            onClick={async () => {
                              await onSavePolicy(layer.id, draftNote.trim())
                              setEditingLayerId(null)
                            }}
                            className="inline-flex items-center gap-1 rounded border border-[#10B981]/60 bg-[#10B981]/15 px-2 py-0.5 font-mono text-[10px] text-[#34D399] hover:bg-[#10B981]/25 disabled:opacity-50"
                          >
                            <Check className="h-3 w-3" />
                            {isSaving ? 'Saving...' : 'Save Policy'}
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditingLayerId(null)}
                            className="font-mono text-[10px] text-[#AAB6D6] hover:text-[#EAF0FF]"
                          >
                            Cancel
                          </button>
                        </div>
                      </div>
                    ) : (
                      <>
                        <p>{layer.policy_note}</p>
                        <div className="mt-1.5 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px]">
                          <span className="text-[#22E4FF]">
                            Blocked events: {layer.blocked_count} · Scope:{' '}
                            {layer.evaluated_components.length} nodes
                          </span>
                          <button
                            type="button"
                            disabled={!canWriteWorkspace}
                            title={
                              !canWriteWorkspace
                                ? 'Read-only VIEWER role cannot modify defense policy notes'
                                : undefined
                            }
                            onClick={() => {
                              if (!canWriteWorkspace) return
                              setDraftNote(layer.policy_note)
                              setEditingLayerId(layer.id)
                            }}
                            className="inline-flex items-center gap-1 text-[#AAB6D6] hover:text-[#22E4FF] disabled:cursor-not-allowed disabled:opacity-45 disabled:hover:text-[#AAB6D6]"
                          >
                            <Edit3 className="h-3 w-3" />
                            Edit Policy
                          </button>
                        </div>
                      </>
                    )}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
    </CyberPanel>
  )
}
