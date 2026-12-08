import { motion } from 'framer-motion'
import {
  AlertTriangle,
  ArrowRight,
  GitMerge,
  Layers,
  Route,
  ShieldAlert,
  Sparkles,
} from 'lucide-react'
import { useState } from 'react'
import type { ApiArchitectureAnalysisResponse } from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface ArchitectureIntelligencePanelProps {
  analysis: ApiArchitectureAnalysisResponse | null
  isAnalyzing: boolean
  analysisProgress: number
  analysisStepLabel: string
  lastAnalysisTimestamp: string | null
  canWriteWorkspace: boolean
  onRunAnalyze: () => void
  onSelectNode: (nodeId: string) => void
}

type IntelligenceTab = 'blast' | 'crossings' | 'paths' | 'warnings'

export function ArchitectureIntelligencePanel({
  analysis,
  isAnalyzing,
  analysisProgress,
  analysisStepLabel,
  lastAnalysisTimestamp,
  canWriteWorkspace,
  onRunAnalyze,
  onSelectNode,
}: ArchitectureIntelligencePanelProps) {
  const [activeTab, setActiveTab] = useState<IntelligenceTab>('blast')

  const tabs: Array<{ id: IntelligenceTab; label: string; count: number }> = [
    {
      id: 'blast',
      label: 'Blast Radius & Critical',
      count: analysis ? analysis.blast_radius_results.length : 0,
    },
    {
      id: 'crossings',
      label: 'Trust Crossings',
      count: analysis ? analysis.trust_boundary_crossings.length : 0,
    },
    {
      id: 'paths',
      label: 'Sensitive Flows',
      count: analysis ? analysis.sensitive_data_flow_paths.length : 0,
    },
    {
      id: 'warnings',
      label: 'Structural Warnings',
      count: analysis ? analysis.analysis_warnings.length : 0,
    },
  ]

  return (
    <CyberPanel
      title="Architecture Intelligence Engine"
      subtitle={
        analysis
          ? `${analysis.architecture_summary.name} · ${analysis.node_count} nodes, ${analysis.edge_count} edges`
          : 'NetworkX structural dependency, blast-radius, trust-boundary & sensitive-data analysis'
      }
      badge={analysis ? 'COMPUTED' : 'NOT RUN'}
      accent={analysis ? 'cyan' : 'violet'}
      delay={0.14}
      headerAction={
        <div className="flex flex-wrap items-center gap-2">
          {lastAnalysisTimestamp && (
            <span className="font-mono text-[10px] text-[#AAB6D6]/85">
              Last run: {lastAnalysisTimestamp}
            </span>
          )}
          <button
            type="button"
            onClick={onRunAnalyze}
            disabled={isAnalyzing || !canWriteWorkspace}
            title={
              !canWriteWorkspace
                ? 'Read-only VIEWER role cannot trigger workspace analysis'
                : undefined
            }
            className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/14 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.09em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/24 disabled:cursor-not-allowed disabled:opacity-45"
          >
            <Sparkles className={`h-3 w-3 ${isAnalyzing ? 'animate-spin' : ''}`} />
            {isAnalyzing ? `Analyzing ${analysisProgress}%` : 'Analyze Architecture'}
          </button>
        </div>
      }
    >
      {isAnalyzing && (
        <div className="mb-3 rounded border border-[#22E4FF]/40 bg-[#0A1022] p-2.5">
          <div className="flex items-center justify-between font-mono text-[10px] text-[#22E4FF]">
            <span>{analysisStepLabel}</span>
            <span>{analysisProgress}%</span>
          </div>
          <div className="mt-1.5 h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
            <motion.div
              initial={{ width: 0 }}
              animate={{ width: `${analysisProgress}%` }}
              className="h-full rounded-full bg-gradient-to-r from-[#2F6BFF] to-[#22E4FF]"
            />
          </div>
        </div>
      )}

      {!analysis ? (
        <div className="flex flex-col items-center justify-center rounded-md border border-dashed border-[#1E2B52] bg-[#060B18]/75 px-4 py-8 text-center">
          <Layers className="h-7 w-7 text-[#8B5CF6]" />
          <div className="mt-2 font-display text-sm font-semibold text-[#EAF0FF]">
            Backend Structural Analysis Not Run Yet
          </div>
          <p className="mt-1 max-w-xl text-xs text-[#AAB6D6]">
            Click <strong>Analyze Architecture</strong> to fetch the sample architecture from
            FastAPI and compute real NetworkX blast-radius scores, single points of failure,
            trust-boundary crossings, and sensitive-data flow paths.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {/* Summary Strip */}
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/90 px-3 py-2">
              <div className="font-mono text-[9px] text-[#AAB6D6] uppercase">
                Critical Components
              </div>
              <div className="mt-0.5 font-display text-lg font-bold text-[#FF6B84]">
                {analysis.critical_components.length}
              </div>
              <div className="mt-1 flex flex-wrap gap-1">
                {analysis.critical_components.map((id) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => onSelectNode(id)}
                    className="rounded border border-[#FF4D6A]/45 bg-[#FF4D6A]/12 px-1.5 py-0.5 font-mono text-[9px] text-[#FF8FA3] hover:border-[#22E4FF]"
                  >
                    {id}
                  </button>
                ))}
              </div>
            </div>

            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/90 px-3 py-2">
              <div className="font-mono text-[9px] text-[#AAB6D6] uppercase">
                Single Points of Failure
              </div>
              <div className="mt-0.5 font-display text-lg font-bold text-[#FBBF24]">
                {analysis.single_points_of_failure.length}
              </div>
              <div className="mt-1 flex flex-wrap gap-1">
                {analysis.single_points_of_failure.map((id) => (
                  <button
                    key={id}
                    type="button"
                    onClick={() => onSelectNode(id)}
                    className="rounded border border-[#F59E0B]/45 bg-[#F59E0B]/12 px-1.5 py-0.5 font-mono text-[9px] text-[#FCD34D] hover:border-[#22E4FF]"
                  >
                    {id}
                  </button>
                ))}
              </div>
            </div>

            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/90 px-3 py-2">
              <div className="font-mono text-[9px] text-[#AAB6D6] uppercase">
                Trust Crossings
              </div>
              <div className="mt-0.5 font-display text-lg font-bold text-[#C4B5FD]">
                {analysis.architecture_summary.trust_boundary_crossing_count}
              </div>
              <div className="mt-0.5 font-mono text-[9px] text-[#AAB6D6]/75">
                Max Blast: {analysis.architecture_summary.max_blast_radius_score}
              </div>
            </div>

            <div className="rounded border border-[#1E2B52] bg-[#0A1022]/90 px-3 py-2">
              <div className="font-mono text-[9px] text-[#AAB6D6] uppercase">
                Sensitive Flow Paths
              </div>
              <div className="mt-0.5 font-display text-lg font-bold text-[#22E4FF]">
                {analysis.architecture_summary.sensitive_flow_path_count}
              </div>
              <div className="mt-0.5 font-mono text-[9px] text-[#AAB6D6]/75">
                Cycles: {analysis.reachability_summary.has_cycles ? 'Yes' : 'No (DAG)'}
              </div>
            </div>
          </div>

          {/* Tabs */}
          <div className="flex flex-wrap gap-1.5 border-b border-[#1E2B52] pb-2">
            {tabs.map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`inline-flex items-center gap-1.5 rounded border px-2.5 py-1 font-mono text-[10px] transition ${
                  activeTab === tab.id
                    ? 'border-[#22E4FF]/65 bg-[#2F6BFF]/25 text-[#22E4FF]'
                    : 'border-[#1E2B52] bg-[#0A1022] text-[#AAB6D6] hover:text-[#EAF0FF]'
                }`}
              >
                <span>{tab.label}</span>
                <span className="rounded bg-[#111A36] px-1 text-[9px] text-[#EAF0FF]">
                  {tab.count}
                </span>
              </button>
            ))}
          </div>

          {/* Tab Content */}
          {activeTab === 'blast' && (
            <div className="grid grid-cols-1 gap-2 md:grid-cols-2">
              {analysis.blast_radius_results.map((item) => (
                <button
                  key={item.component_id}
                  type="button"
                  onClick={() => onSelectNode(item.component_id)}
                  className="flex flex-col gap-1.5 rounded border border-[#1E2B52] bg-[#0A1022]/85 p-2.5 text-left transition hover:border-[#22E4FF]/60"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-display text-xs font-semibold text-[#EAF0FF]">
                      {item.component_name}{' '}
                      <span className="font-mono text-[9px] text-[#AAB6D6]">
                        ({item.component_type})
                      </span>
                    </span>
                    <span className="font-display text-sm font-bold text-[#22E4FF]">
                      {item.structural_blast_radius_score}
                    </span>
                  </div>
                  <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                    <div
                      style={{ width: `${item.structural_blast_radius_score}%` }}
                      className={`h-full rounded-full ${
                        item.structural_blast_radius_score >= 70
                          ? 'bg-gradient-to-r from-[#FF4D6A] to-[#C026D3]'
                          : 'bg-gradient-to-r from-[#2F6BFF] to-[#22E4FF]'
                      }`}
                    />
                  </div>
                  <div className="flex flex-wrap items-center justify-between gap-1 font-mono text-[9px] text-[#AAB6D6]">
                    <span>
                      Downstream: {item.downstream_component_count} (
                      {item.architecture_reach_percent}%)
                    </span>
                    <span>
                      Sensitive dests:{' '}
                      {item.reachable_sensitive_destinations.length > 0
                        ? item.reachable_sensitive_destinations.join(', ')
                        : 'None'}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          )}

          {activeTab === 'crossings' && (
            <div className="max-h-[260px] space-y-2 overflow-y-auto pr-1">
              {analysis.trust_boundary_crossings.map((c, idx) => (
                <div
                  key={`${c.source}-${c.target}-${idx}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52] bg-[#0A1022]/85 px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-1.5">
                    <GitMerge className="h-3.5 w-3.5 text-[#8B5CF6]" />
                    <span className="font-semibold text-[#EAF0FF]">{c.source_name}</span>
                    <span className="font-mono text-[9px] text-[#AAB6D6]">
                      ({c.source_trust_level})
                    </span>
                    <ArrowRight className="h-3 w-3 text-[#22E4FF]" />
                    <span className="font-semibold text-[#EAF0FF]">{c.target_name}</span>
                    <span className="font-mono text-[9px] text-[#AAB6D6]">
                      ({c.target_trust_level})
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <StatusPill
                      label={c.data_classification.toUpperCase()}
                      tone={
                        c.data_classification === 'secret' ||
                        c.data_classification === 'pii'
                          ? 'critical'
                          : 'violet'
                      }
                    />
                    <StatusPill
                      label={c.crossing_direction.replace(/_/g, ' ')}
                      tone="cyan"
                    />
                    {!c.declared_crossing && c.inferred_trust_delta && (
                      <StatusPill label="UNDECLARED DELTA" tone="critical" />
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {activeTab === 'paths' && (
            <div className="max-h-[260px] space-y-2 overflow-y-auto pr-1">
              {analysis.sensitive_data_flow_paths.map((p, idx) => (
                <div
                  key={`${p.path.join('->')}-${idx}`}
                  className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52] bg-[#0A1022]/85 px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-1.5">
                    <Route className="h-3.5 w-3.5 text-[#22E4FF]" />
                    <span className="font-mono text-[11px] text-[#EAF0FF]">
                      {p.path_names.join(' → ')}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5">
                    <StatusPill
                      label={p.highest_classification.toUpperCase()}
                      tone={
                        p.highest_classification === 'secret' ||
                        p.highest_classification === 'pii'
                          ? 'critical'
                          : 'violet'
                      }
                    />
                    {p.reaches_external_or_low_trust && (
                      <StatusPill label="REACHES EXTERNAL/LOW TRUST" tone="critical" />
                    )}
                  </div>
                </div>
              ))}
            </div>
          )}

          {activeTab === 'warnings' && (
            <div className="space-y-2">
              {analysis.analysis_warnings.map((warn, idx) => (
                <div
                  key={`${warn}-${idx}`}
                  className="flex items-start gap-2 rounded border border-[#F59E0B]/40 bg-[#F59E0B]/10 px-3 py-2 text-xs text-[#FDE68A]"
                >
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#FBBF24]" />
                  <span>{warn}</span>
                </div>
              ))}
              <div className="flex items-start gap-2 rounded border border-[#1E2B52] bg-[#060B18] px-3 py-2 font-mono text-[10px] text-[#AAB6D6]">
                <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#22E4FF]" />
                <span>{analysis.analysis_scope}</span>
              </div>
            </div>
          )}
        </div>
      )}
    </CyberPanel>
  )
}
