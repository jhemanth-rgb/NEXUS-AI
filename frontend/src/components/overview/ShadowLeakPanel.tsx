import {
  AlertCircle,
  ArrowRight,
  Bot,
  Database,
  ExternalLink,
  EyeOff,
  Info,
  Scan,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react'
import { useMemo, useState } from 'react'
import type {
  ApiArchitectureNode,
  ApiShadowLeakScanResponse,
  ApiShadowLeakVector,
} from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface ShadowLeakPanelProps {
  shadowleak: ApiShadowLeakScanResponse | null
  nodes: ApiArchitectureNode[]
  isLoading: boolean
  isScanningShadowLeak: boolean
  canWriteWorkspace: boolean
  onRunShadowLeakScan: () => Promise<void>
  onFocusNode?: (nodeId: string) => void
  fullPage?: boolean
}

type HopRole = 'origin' | 'store' | 'agent' | 'egress'

function classifyHopRole(
  node: ApiArchitectureNode | undefined,
  index: number,
  total: number,
  reachesExternal: boolean,
): { role: HopRole; badge: string; classes: string; icon: typeof Bot } {
  const isLast = index === total - 1
  const isFirst = index === 0
  const nodeType = node?.type ?? 'agent'
  const trust = node?.trust_level ?? 'medium'

  if (
    isLast &&
    (reachesExternal ||
      nodeType === 'external_tool' ||
      trust === 'untrusted' ||
      trust === 'low')
  ) {
    return {
      role: 'egress',
      badge: 'UNTRUSTED EGRESS',
      classes: 'border-[#FF4D6A]/70 bg-[#FF4D6A]/14 text-[#FFD1D9]',
      icon: ExternalLink,
    }
  }

  if (
    nodeType === 'database' ||
    nodeType === 'vector_database' ||
    nodeType === 'memory'
  ) {
    return {
      role: 'store',
      badge: isFirst ? 'ORIGIN · SENSITIVE STORE' : 'SENSITIVE STORE',
      classes: 'border-[#C026D3]/65 bg-[#C026D3]/14 text-[#F5D0FE]',
      icon: Database,
    }
  }

  if (isFirst) {
    return {
      role: 'origin',
      badge: 'ORIGIN COMPONENT',
      classes: 'border-[#22E4FF]/65 bg-[#22E4FF]/12 text-[#22E4FF]',
      icon: ShieldAlert,
    }
  }

  return {
    role: 'agent',
    badge: nodeType === 'orchestrator' ? 'ORCHESTRATOR' : nodeType === 'llm' ? 'MODEL' : 'INTERMEDIATE AGENT',
    classes: 'border-[#2F6BFF]/60 bg-[#2F6BFF]/14 text-[#BFDBFE]',
    icon: Bot,
  }
}

export function ShadowLeakPanel({
  shadowleak,
  nodes,
  isLoading,
  isScanningShadowLeak,
  canWriteWorkspace,
  onRunShadowLeakScan,
  onFocusNode,
  fullPage = false,
}: ShadowLeakPanelProps) {
  const [selectedVectorId, setSelectedVectorId] = useState<string | null>(null)

  const nodeMap = useMemo(
    () => new Map(nodes.map((node) => [node.id, node])),
    [nodes],
  )

  const selectedVector: ApiShadowLeakVector | null = useMemo(() => {
    const list = shadowleak?.vectors ?? []
    if (list.length === 0) return null
    if (selectedVectorId) {
      const matched = list.find((item) => item.id === selectedVectorId)
      if (matched) return matched
    }
    return list[0]
  }, [shadowleak?.vectors, selectedVectorId])

  const explanation = selectedVector?.explanation ?? null
  const scopeNote =
    shadowleak?.analysis_scope_note ??
    'Potential structural exposure derived from declared graph topology and metadata; does not prove actual runtime data exfiltration.'

  return (
    <CyberPanel
      title="ShadowLeak Privacy Monitor"
      subtitle={
        shadowleak
          ? `Overall exposure ${shadowleak.overall_exposure_percent}% · ${shadowleak.flagged_count} flagged paths${
              shadowleak.suppressed_redundant_count
                ? ` · ${shadowleak.suppressed_redundant_count} redundant suppressed`
                : ''
            }`
          : 'NetworkX sensitive-data flow, bridge & egress exposure scanner'
      }
      badge={shadowleak ? shadowleak.provenance : isLoading ? 'LOADING' : 'NOT RUN'}
      accent="violet"
      delay={0.16}
      headerAction={
        <button
          type="button"
          disabled={isScanningShadowLeak || isLoading || !canWriteWorkspace}
          title={
            !canWriteWorkspace
              ? 'Read-only VIEWER role cannot execute ShadowLeak scans'
              : undefined
          }
          onClick={() => void onRunShadowLeakScan()}
          className="inline-flex items-center gap-1.5 rounded border border-[#C026D3]/60 bg-[#C026D3]/15 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.08em] text-[#F0ABFC] uppercase transition hover:bg-[#C026D3]/25 disabled:cursor-not-allowed disabled:opacity-45"
        >
          <Scan className={`h-3 w-3 ${isScanningShadowLeak ? 'animate-spin' : ''}`} />
          {isScanningShadowLeak ? 'Scanning...' : 'Scan ShadowLeak'}
        </button>
      }
    >
      {isLoading && !shadowleak ? (
        <div className="space-y-2.5">
          {[0, 1, 2].map((i) => (
            <div key={i} className="h-16 rounded-md bg-[#111A36]/60 animate-pulse" />
          ))}
        </div>
      ) : !shadowleak ? (
        <div className="flex flex-1 items-center justify-center rounded border border-dashed border-[#1E2B52] p-6 text-center text-xs text-[#AAB6D6]">
          ShadowLeak scan unavailable while backend is disconnected.
        </div>
      ) : shadowleak.vectors.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 rounded border border-dashed border-[#1E2B52] p-6 text-center text-xs text-[#AAB6D6]">
          <ShieldCheck className="h-5 w-5 text-[#34D399]" />
          <span>Zero sensitive-data egress paths detected on the effective topology.</span>
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          {/* Structural Disclaimer */}
          <div className="flex items-start gap-2 rounded border border-[#C026D3]/35 bg-[#120B22]/85 px-2.5 py-2 text-[10px] text-[#E9D5FF]">
            <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#C026D3]" />
            <span>{scopeNote}</span>
          </div>

          <div
            className={`grid grid-cols-1 gap-3 ${
              fullPage ? 'lg:grid-cols-12' : 'lg:grid-cols-12'
            }`}
          >
            {/* Left: Selectable Vector Findings List */}
            <div
              className={`${
                fullPage ? 'lg:col-span-5 max-h-[540px]' : 'lg:col-span-5 max-h-[340px]'
              } space-y-2 overflow-y-auto pr-1`}
            >
              {shadowleak.vectors.map((vec) => {
                const tone =
                  vec.status === 'FLAGGED'
                    ? 'critical'
                    : vec.status === 'GUARDED'
                      ? 'violet'
                      : 'cyan'
                const active = selectedVector?.id === vec.id
                const bridgeBadge =
                  vec.bridge_type === 'read_then_exfiltrate'
                    ? 'READ-THEN-EXFIL'
                    : vec.bridge_type === 'ingress_context'
                      ? 'INGRESS'
                      : 'DIRECTED'

                return (
                  <button
                    key={vec.id}
                    type="button"
                    onClick={() => setSelectedVectorId(vec.id)}
                    aria-pressed={active}
                    className={`w-full rounded-md border p-2.5 text-left transition ${
                      active
                        ? 'border-[#C026D3]/80 bg-[#180E2A]/95 shadow-[0_0_14px_rgba(192,38,211,0.22)]'
                        : 'border-[#1E2B52]/90 bg-[#0A1022]/85 hover:border-[#C026D3]/45'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 text-xs font-semibold text-[#EAF0FF]">
                          <EyeOff className="h-3.5 w-3.5 shrink-0 text-[#C026D3]" />
                          <span className="truncate">{vec.channel}</span>
                        </div>
                        <div className="mt-0.5 truncate font-mono text-[10px] text-[#AAB6D6]/80">
                          {vec.source_agent}
                        </div>
                      </div>
                      <StatusPill label={vec.status} tone={tone} />
                    </div>

                    <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5">
                      <div className="flex flex-wrap items-center gap-1">
                        <span className="rounded border border-[#22E4FF]/35 bg-[#22E4FF]/10 px-1.5 py-0.5 font-mono text-[9px] text-[#22E4FF]">
                          {bridgeBadge}
                        </span>
                        {vec.explanation && (
                          <StatusPill
                            label={vec.explanation.severity}
                            severity={vec.explanation.severity}
                          />
                        )}
                      </div>
                      <span className="font-mono text-[10px] text-[#EAF0FF]">
                        Risk:{' '}
                        <strong className="text-[#F0ABFC]">{vec.leak_risk_percent}%</strong>
                      </span>
                    </div>
                  </button>
                )
              })}
            </div>

            {/* Right: Selected Finding Interactive Path & Explanation Inspector */}
            {selectedVector && (
              <div
                className={`${
                  fullPage ? 'lg:col-span-7 max-h-[540px]' : 'lg:col-span-7 max-h-[340px]'
                } space-y-2.5 overflow-y-auto rounded-md border border-[#1E2B52] bg-[#060B18]/92 p-3`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1E2B52]/75 pb-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="font-mono text-[10px] text-[#C026D3]">
                        {explanation?.finding_id ?? selectedVector.id.toUpperCase()}
                      </span>
                      <StatusPill
                        label={explanation?.provenance ?? shadowleak.provenance}
                        tone="emerald"
                      />
                      {explanation && (
                        <StatusPill
                          label={`${explanation.category.replace('shadowleak_', '').toUpperCase()}`}
                          tone="violet"
                        />
                      )}
                    </div>
                    <h4 className="mt-1 font-display text-xs font-semibold text-[#EAF0FF]">
                      {selectedVector.channel}
                    </h4>
                  </div>

                  {explanation && (
                    <div className="text-right font-mono text-[10px]">
                      <div className="text-[#AAB6D6]">Evidence Strength</div>
                      <div className="font-bold text-[#22E4FF]">
                        {explanation.evidence_strength.toFixed(2)} ({explanation.evidence_strength_label})
                      </div>
                    </div>
                  )}
                </div>

                {/* Interactive Differentiated Path Visualization */}
                <div>
                  <div className="mb-1.5 flex items-center justify-between text-[10px] font-mono text-[#AAB6D6]">
                    <span>INTERACTIVE DATA-FLOW PATH ({selectedVector.path.length} NODES)</span>
                    <span className="text-[#22E4FF]/80">Click node to inspect in topology</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2">
                    {selectedVector.path.map((nodeId, idx) => {
                      const node = nodeMap.get(nodeId)
                      const meta = classifyHopRole(
                        node,
                        idx,
                        selectedVector.path.length,
                        selectedVector.reaches_external,
                      )
                      const Icon = meta.icon
                      return (
                        <div key={`${nodeId}-${idx}`} className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => onFocusNode?.(nodeId)}
                            className={`rounded border px-2 py-1 text-left transition hover:brightness-125 ${meta.classes}`}
                          >
                            <div className="flex items-center gap-1 font-mono text-[8px] opacity-85">
                              <Icon className="h-2.5 w-2.5" />
                              <span>{meta.badge}</span>
                            </div>
                            <div className="text-[10px] font-semibold">
                              {node?.name ?? nodeId}
                            </div>
                          </button>
                          {idx < selectedVector.path.length - 1 && (
                            <ArrowRight className="h-3 w-3 shrink-0 text-[#AAB6D6]/60" />
                          )}
                        </div>
                      )
                    })}
                  </div>
                </div>

                {/* Key Metadata Grid */}
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 font-mono text-[10px]">
                  <div className="rounded border border-[#1E2B52]/75 bg-[#0A1022]/75 p-2">
                    <div className="text-[9px] text-[#AAB6D6]">ORIGIN COMPONENT</div>
                    <div className="mt-0.5 text-[#EAF0FF]">
                      {explanation?.origin ?? selectedVector.path[0]}
                    </div>
                  </div>
                  <div className="rounded border border-[#1E2B52]/75 bg-[#0A1022]/75 p-2">
                    <div className="text-[9px] text-[#AAB6D6]">TRUST-BOUNDARY EXIT</div>
                    <div className="mt-0.5 text-[#FFD1D9]">
                      {explanation?.trust_boundary_exit ??
                        (selectedVector.reaches_external
                          ? `External egress (${selectedVector.path[selectedVector.path.length - 1]})`
                          : 'Contained inside trusted zones')}
                    </div>
                  </div>
                </div>

                {/* Data at Risk */}
                <div className="flex flex-wrap items-center gap-1">
                  <span className="font-mono text-[9px] text-[#AAB6D6]">DATA AT RISK:</span>
                  {(explanation?.data_at_risk ?? selectedVector.pii_classes).map((tag) => (
                    <span
                      key={tag}
                      className="rounded border border-[#1E2B52] bg-[#111A36] px-1.5 py-0.5 font-mono text-[9px] text-[#F0ABFC]"
                    >
                      {tag}
                    </span>
                  ))}
                </div>

                {/* Unprotected Hops */}
                {(selectedVector.unprotected_hops?.length ?? 0) > 0 && (
                  <div className="rounded border border-[#FF4D6A]/35 bg-[#1B0D1D]/55 p-2 text-[10px] text-[#FFD1D9]">
                    <div className="mb-1 flex items-center gap-1 font-mono text-[9px] font-semibold uppercase text-[#FF8FA3]">
                      <AlertCircle className="h-3 w-3" />
                      Unprotected Hops &amp; Control Gaps
                    </div>
                    <ul className="list-disc space-y-0.5 pl-4">
                      {selectedVector.unprotected_hops?.map((gap) => (
                        <li key={gap}>{gap}</li>
                      ))}
                    </ul>
                  </div>
                )}

                {/* Evidence Formula & Caveat */}
                {explanation && (
                  <div className="rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2 text-[10px]">
                    <div className="font-mono text-[9px] text-[#22E4FF]">
                      EVIDENCE FORMULA: {explanation.evidence_formula}
                    </div>
                    <p className="mt-1 text-[10px] text-[#AAB6D6]/85">
                      {explanation.evidence_note}
                    </p>
                  </div>
                )}

                {/* 6-Part Reasoning */}
                {explanation && explanation.reasoning.length > 0 && (
                  <div className="space-y-1">
                    <div className="font-mono text-[9px] uppercase text-[#AAB6D6]">
                      STRUCTURED REASONING TRACE
                    </div>
                    <ol className="space-y-1 text-[10.5px] leading-relaxed text-[#EAF0FF]/90">
                      {explanation.reasoning.map((step, i) => (
                        <li
                          key={i}
                          className="rounded border border-[#1E2B52]/60 bg-[#0A1022]/65 px-2 py-1"
                        >
                          {step}
                        </li>
                      ))}
                    </ol>
                  </div>
                )}

                {/* Recommended Mitigations */}
                {(explanation?.recommended_mitigations?.length ?? 0) > 0 && (
                  <div className="rounded border border-[#10B981]/35 bg-[#081F1A]/75 p-2 text-[10.5px] text-[#A7F3D0]">
                    <div className="mb-1 font-mono text-[9px] font-semibold uppercase text-[#34D399]">
                      RECOMMENDED MITIGATIONS
                    </div>
                    <ul className="list-disc space-y-0.5 pl-4">
                      {explanation?.recommended_mitigations.map((mit) => (
                        <li key={mit}>{mit}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </CyberPanel>
  )
}
