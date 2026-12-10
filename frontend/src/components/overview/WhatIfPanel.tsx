import {
  Activity,
  ArrowRight,
  GitBranch,
  Layers,
  Play,
  RotateCcw,
  Shield,
  ShieldCheck,
} from 'lucide-react'
import { useState } from 'react'
import type {
  ApiSimulationScenarioSpec,
  ApiWhatIfSimulationResponse,
} from '../../types/architectureApi'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface WhatIfPanelProps {
  scenarios: ApiSimulationScenarioSpec[]
  selectedScenarioId: string | null
  activeSimulation: ApiWhatIfSimulationResponse | null
  isLoading: boolean
  isRunningWhatIf: boolean
  canWriteWorkspace: boolean
  isDemo?: boolean
  onSelectScenario: (scenarioId: string) => void
  onRunSimulation: () => Promise<void>
  onClearSimulation: () => Promise<void>
  onFocusNode?: (nodeId: string) => void
  fullPage?: boolean
}

type SimulationViewTab = 'cascade' | 'mitigations' | 'explanation'

export function WhatIfPanel({
  scenarios,
  selectedScenarioId,
  activeSimulation,
  isLoading,
  isRunningWhatIf,
  canWriteWorkspace,
  isDemo = false,
  onSelectScenario,
  onRunSimulation,
  onClearSimulation,
  onFocusNode,
  fullPage = false,
}: WhatIfPanelProps) {
  const [activeTab, setActiveTab] = useState<SimulationViewTab>('cascade')

  const canSimulate = canWriteWorkspace || isDemo
  const activeScenario =
    scenarios.find((s) => s.id === selectedScenarioId) ??
    activeSimulation?.scenario ??
    scenarios[0] ??
    null

  const d = activeSimulation?.delta ?? null
  const cascadeImpacts = activeSimulation?.cascade_impacts ?? []
  const layerStresses = activeSimulation?.defense_layer_stresses ?? []
  const mitigations = activeSimulation?.ranked_mitigations ?? []
  const explanation = activeSimulation?.explanation ?? null

  const consequenceStyle = (type: string) => {
    switch (type) {
      case 'DIRECT_COMPROMISE':
        return 'border-[#FF4D6A]/65 bg-[#FF4D6A]/14 text-[#FFD1D9]'
      case 'SENSITIVE_DATA_EXPOSURE':
        return 'border-[#C026D3]/65 bg-[#C026D3]/14 text-[#F5D0FE]'
      case 'CONTAINED_BY_CONTROL':
        return 'border-[#10B981]/60 bg-[#10B981]/14 text-[#A7F3D0]'
      default:
        return 'border-[#2F6BFF]/60 bg-[#2F6BFF]/14 text-[#BFDBFE]'
    }
  }

  return (
    <CyberPanel
      title="WhatIf Simulation Engine"
      subtitle="Multi-hop counterfactual cascade, blast delta & mitigation verification"
      badge={activeSimulation ? 'SIMULATED' : 'NOT RUN'}
      accent={activeSimulation ? 'critical' : 'cyan'}
      delay={0.18}
      headerAction={
        <div className="flex items-center gap-2">
          <StatusPill
            label={isRunningWhatIf ? 'RUNNING' : activeSimulation ? 'ACTIVE' : 'STANDBY'}
            tone={isRunningWhatIf || activeSimulation ? 'critical' : 'cyan'}
            pulse={isRunningWhatIf}
          />
          {activeSimulation && canSimulate && (
            <button
              type="button"
              disabled={isRunningWhatIf}
              onClick={() => void onClearSimulation()}
              title={
                isDemo
                  ? 'Clear in-session WhatIf preview'
                  : 'Clear active WhatIf simulation'
              }
              className="inline-flex items-center gap-1 rounded border border-[#1E2B52] bg-[#0A1022] px-2 py-0.5 font-mono text-[10px] text-[#AAB6D6] hover:border-[#22E4FF] hover:text-[#22E4FF]"
            >
              <RotateCcw className="h-3 w-3" />
              Clear
            </button>
          )}
        </div>
      }
    >
      {isLoading && scenarios.length === 0 ? (
        <div className="space-y-2.5">
          <div className="h-14 rounded bg-[#111A36]/60 animate-pulse" />
          <div className="h-44 rounded bg-[#111A36]/40 animate-pulse" />
        </div>
      ) : !activeScenario ? (
        <div className="flex flex-1 items-center justify-center rounded border border-dashed border-[#1E2B52] p-6 text-center text-xs text-[#AAB6D6]">
          WhatIf scenarios unavailable while backend is disconnected.
        </div>
      ) : (
        <div className="space-y-3">
          {/* Scenario Selector Grid */}
          <div className="grid grid-cols-1 gap-1.5 sm:grid-cols-3">
            {scenarios.map((scenario) => {
              const selected = scenario.id === activeScenario.id
              return (
                <button
                  key={scenario.id}
                  type="button"
                  onClick={() => onSelectScenario(scenario.id)}
                  className={`rounded border px-2.5 py-2 text-left transition ${
                    selected
                      ? 'border-[#22E4FF]/70 bg-[#111A36] shadow-[0_0_12px_rgba(34,228,255,0.18)]'
                      : 'border-[#1E2B52] bg-[#0A1022]/80 hover:border-[#2F6BFF]/70'
                  }`}
                >
                  <div className="font-mono text-[9px] text-[#22E4FF]">
                    {scenario.code}
                  </div>
                  <div className="mt-0.5 line-clamp-1 text-[11px] font-semibold text-[#EAF0FF]">
                    {scenario.name}
                  </div>
                </button>
              )
            })}
          </div>

          {/* Initial Scenario Assumption & Controls */}
          <div className="rounded-md border border-[#1E2B52] bg-[#060B18]/90 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-display text-xs font-semibold text-[#EAF0FF]">
                <GitBranch className="h-3.5 w-3.5 text-[#22E4FF]" />
                Target: {activeScenario.target_node_label}
              </span>
              <span className="font-mono text-[10px] text-[#C026D3]">
                {activeScenario.code} · {activeScenario.category.toUpperCase()}
              </span>
            </div>
            <p className="mt-1.5 text-[11px] leading-relaxed text-[#AAB6D6]">
              {activeScenario.summary}
            </p>
            <div className="mt-2.5 flex flex-wrap items-center justify-between gap-2 border-t border-[#1E2B52]/70 pt-2">
              <span className="font-mono text-[10px] text-[#22E4FF]">
                {activeScenario.expected_impact}
              </span>
              <button
                type="button"
                onClick={() => void onRunSimulation()}
                disabled={isRunningWhatIf || !canSimulate}
                title={
                  isDemo
                    ? 'Run stateless counterfactual WhatIf preview (non-persisting)'
                    : !canWriteWorkspace
                      ? 'Read-only VIEWER role cannot execute counterfactual simulations'
                      : undefined
                }
                className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.1em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:cursor-not-allowed disabled:opacity-45"
              >
                <Play className="h-3 w-3" />
                {isRunningWhatIf
                  ? 'Simulating...'
                  : isDemo
                    ? 'Preview WhatIf'
                    : 'Execute WhatIf'}
              </button>
            </div>
          </div>

          {/* Active Counterfactual Result View */}
          {activeSimulation && d && (
            <div className="space-y-2.5 rounded-md border border-[#C026D3]/50 bg-[#120A20]/90 p-3">
              {/* Baseline vs Counterfactual Visual Summary */}
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#C026D3]/30 pb-2">
                <div className="flex items-center gap-2">
                  <StatusPill label="SIMULATED" tone="violet" />
                  <span className="font-mono text-[10px] text-[#F5D0FE]">
                    Baseline vs. Counterfactual Comparison
                  </span>
                </div>
                <span className="font-mono text-[9px] text-[#AAB6D6]">
                  Cascading nodes: <strong className="text-[#F0ABFC]">{d.cascading_affected_count ?? cascadeImpacts.length}</strong> · Boundary crossings: <strong className="text-[#F0ABFC]">{d.exposed_trust_boundaries_count ?? 0}</strong>
                </span>
              </div>

              {/* Dual Bar Comparisons */}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3 font-mono text-[10px]">
                {/* Resilience Comparison */}
                <div className="rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2">
                  <div className="flex items-center justify-between text-[9px] text-[#AAB6D6]">
                    <span>RESILIENCE SCORE</span>
                    <span className="font-bold text-[#F0ABFC]">
                      {d.resilience_delta >= 0 ? '+' : ''}
                      {d.resilience_delta}%
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] font-semibold text-[#EAF0FF]">
                    <span>{d.baseline_resilience_score}%</span>
                    <ArrowRight className="h-3 w-3 text-[#AAB6D6]" />
                    <span className="text-[#F0ABFC]">{d.counterfactual_resilience_score}%</span>
                  </div>
                  <div className="mt-1.5 space-y-1">
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                      <div
                        className="h-full bg-[#10B981]"
                        style={{ width: `${Math.min(100, d.baseline_resilience_score)}%` }}
                      />
                    </div>
                    <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#111A36]">
                      <div
                        className="h-full bg-[#C026D3]"
                        style={{ width: `${Math.min(100, d.counterfactual_resilience_score)}%` }}
                      />
                    </div>
                  </div>
                </div>

                {/* Target Blast Radius Comparison */}
                <div className="rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2">
                  <div className="flex items-center justify-between text-[9px] text-[#AAB6D6]">
                    <span>TARGET BLAST RADIUS</span>
                    <span className="font-bold text-[#FF8FA3]">
                      {(d.target_blast_radius_delta ?? 0) >= 0 ? '+' : ''}
                      {d.target_blast_radius_delta ?? 0}
                    </span>
                  </div>
                  <div className="mt-1 flex items-center justify-between text-[11px] font-semibold text-[#EAF0FF]">
                    <span>{d.baseline_target_blast_radius ?? 0}</span>
                    <ArrowRight className="h-3 w-3 text-[#AAB6D6]" />
                    <span className="text-[#FF8FA3]">
                      {d.counterfactual_target_blast_radius ?? 0}
                    </span>
                  </div>
                  <div className="mt-1 text-[9px] text-[#AAB6D6]/85">
                    Mean arch blast: {d.baseline_mean_blast_radius ?? 0} →{' '}
                    <strong className="text-[#EAF0FF]">
                      {d.counterfactual_mean_blast_radius ?? 0}
                    </strong>{' '}
                    ({(d.mean_blast_radius_delta ?? 0) >= 0 ? '+' : ''}
                    {d.mean_blast_radius_delta ?? 0})
                  </div>
                </div>

                {/* Privacy Exposure Delta */}
                <div className="rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2">
                  <div className="flex items-center justify-between text-[9px] text-[#AAB6D6]">
                    <span>PRIVACY EXPOSURE Δ</span>
                    <span className="font-bold text-[#F0ABFC]">
                      {d.privacy_exposure_delta >= 0 ? '+' : ''}
                      {d.privacy_exposure_delta}%
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] font-semibold text-[#EAF0FF]">
                    Contain {d.containment_delta >= 0 ? '+' : ''}
                    {d.containment_delta}% · Recover {d.recovery_delta >= 0 ? '+' : ''}
                    {d.recovery_delta}%
                  </div>
                  <div className="mt-1 text-[9px] text-[#FFD1D9]">
                    New sensitive paths: {d.newly_exposed_sensitive_paths.length}
                  </div>
                </div>
              </div>

              {/* Detail Tabs (Hidden/Stacked in fullPage mode, Tabbed inside Overview card) */}
              {!fullPage && (
                <div className="flex flex-wrap gap-1 border-b border-[#1E2B52] pb-1.5 font-mono text-[10px]">
                  {(
                    [
                      ['cascade', `Cascade (${cascadeImpacts.length})`],
                      ['mitigations', `Stress & Mitigations (${mitigations.length})`],
                      ['explanation', 'Reasoning & Formula'],
                    ] as const
                  ).map(([tabKey, tabLabel]) => (
                    <button
                      key={tabKey}
                      type="button"
                      onClick={() => setActiveTab(tabKey)}
                      className={`rounded px-2 py-1 transition ${
                        activeTab === tabKey
                          ? 'bg-[#C026D3]/25 text-[#F5D0FE] border border-[#C026D3]/60'
                          : 'text-[#AAB6D6] hover:text-[#EAF0FF] border border-transparent'
                      }`}
                    >
                      {tabLabel}
                    </button>
                  ))}
                </div>
              )}

              {/* Tab 1 / Cascade Section */}
              {(fullPage || activeTab === 'cascade') && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between font-mono text-[9px] text-[#AAB6D6]">
                    <span className="flex items-center gap-1 uppercase">
                      <Activity className="h-3 w-3 text-[#C026D3]" />
                      Multi-Hop Cascade Propagation (Non-Additive Max Rule)
                    </span>
                  </div>
                  <div
                    className={`${
                      fullPage ? 'max-h-[320px]' : 'max-h-[165px]'
                    } space-y-1.5 overflow-y-auto pr-1`}
                  >
                    {cascadeImpacts.map((impact) => (
                      <button
                        key={impact.node_id}
                        type="button"
                        onClick={() => onFocusNode?.(impact.node_id)}
                        className="w-full rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2 text-left transition hover:border-[#22E4FF]/60"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-1.5">
                            <span className="rounded bg-[#111A36] px-1.5 py-0.5 font-mono text-[9px] text-[#22E4FF]">
                              H{impact.hop_distance}
                            </span>
                            <span className="text-[11px] font-semibold text-[#EAF0FF]">
                              {impact.node_name}
                            </span>
                            <span className="font-mono text-[9px] text-[#AAB6D6]">
                              ({impact.node_type})
                            </span>
                          </div>
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`rounded border px-1.5 py-0.5 font-mono text-[8px] ${consequenceStyle(
                                impact.consequence_type,
                              )}`}
                            >
                              {impact.consequence_type}
                            </span>
                            <span className="font-mono text-[10px] font-bold text-[#F0ABFC]">
                              {impact.propagated_impact_score}%
                            </span>
                          </div>
                        </div>

                        <div className="mt-1 flex flex-wrap items-center justify-between gap-2 font-mono text-[9px] text-[#AAB6D6]/85">
                          <span>Path: {impact.propagation_path.join(' → ')}</span>
                          {impact.attenuating_controls.length > 0 && (
                            <span className="text-[#34D399]">
                              Controls: {impact.attenuating_controls.join(', ')}
                            </span>
                          )}
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {/* Tab 2 / Defense Stress & Ranked Mitigations */}
              {(fullPage || activeTab === 'mitigations') && (
                <div className="grid grid-cols-1 gap-2 lg:grid-cols-2">
                  {/* Defense Layer Stress */}
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-1 font-mono text-[9px] uppercase text-[#AAB6D6]">
                      <Layers className="h-3 w-3 text-[#22E4FF]" />
                      Scenario Defense-Layer Stress
                    </div>
                    <div className="space-y-1">
                      {layerStresses.map((layer) => (
                        <div
                          key={layer.layer_id}
                          className="rounded border border-[#1E2B52]/75 bg-[#0A1022]/85 p-1.5 text-[10px]"
                        >
                          <div className="flex items-center justify-between font-mono">
                            <span className="font-semibold text-[#EAF0FF]">
                              {layer.layer_name}
                            </span>
                            <span
                              className={
                                layer.stress_penalty > 0
                                  ? 'font-bold text-[#FF8FA3]'
                                  : 'text-[#34D399]'
                              }
                            >
                              {layer.stress_penalty > 0 ? `-${layer.stress_penalty}%` : '0.0%'} (eff{' '}
                              {layer.stressed_effectiveness}%)
                            </span>
                          </div>
                          <div className="mt-0.5 text-[9.5px] text-[#AAB6D6]/85">
                            {layer.reason}
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>

                  {/* Ranked Mitigations */}
                  <div className="space-y-1.5">
                    <div className="flex items-center gap-1 font-mono text-[9px] uppercase text-[#34D399]">
                      <ShieldCheck className="h-3 w-3 text-[#34D399]" />
                      Ranked Counterfactual Mitigations
                    </div>
                    <div className="space-y-1">
                      {mitigations.map((mit) => (
                        <div
                          key={`${mit.rank}-${mit.target_component}`}
                          className="rounded border border-[#10B981]/35 bg-[#081F1A]/75 p-1.5 text-[10px]"
                        >
                          <div className="flex items-center justify-between gap-2 font-mono">
                            <span className="font-semibold text-[#A7F3D0]">
                              #{mit.rank} · {mit.action}
                            </span>
                          </div>
                          <div className="mt-0.5 flex flex-wrap gap-2 font-mono text-[9px] text-[#34D399]">
                            <span>+{mit.estimated_resilience_gain}% resilience</span>
                            <span>-{mit.estimated_exposure_reduction}% exposure</span>
                          </div>
                          <p className="mt-0.5 text-[9.5px] text-[#A7F3D0]/85">
                            {mit.rationale}
                          </p>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>
              )}

              {/* Tab 3 / Reasoning & Formula */}
              {(fullPage || activeTab === 'explanation') && (
                <div className="space-y-2 text-[10px]">
                  {activeSimulation.cascade_formula && (
                    <div className="rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2 font-mono text-[9px] text-[#22E4FF]">
                      CASCADE FORMULA: {activeSimulation.cascade_formula}
                    </div>
                  )}
                  {explanation && (
                    <>
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#1E2B52]/80 bg-[#0A1022]/85 p-2">
                        <span className="flex items-center gap-1 font-mono text-[9px] text-[#F0ABFC]">
                          <Shield className="h-3 w-3" />
                          {explanation.finding_id} · Evidence {explanation.evidence_strength.toFixed(2)} (
                          {explanation.evidence_strength_label})
                        </span>
                        <span className="font-mono text-[9px] text-[#AAB6D6]">
                          {explanation.evidence_formula}
                        </span>
                      </div>
                      <ol className="space-y-1 text-[10px] leading-relaxed text-[#EAF0FF]/90">
                        {explanation.reasoning.map((step, i) => (
                          <li
                            key={i}
                            className="rounded border border-[#1E2B52]/65 bg-[#0A1022]/75 px-2 py-1"
                          >
                            {step}
                          </li>
                        ))}
                      </ol>
                    </>
                  )}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </CyberPanel>
  )
}
