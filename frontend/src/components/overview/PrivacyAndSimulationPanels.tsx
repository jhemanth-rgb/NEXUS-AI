import { EyeOff, GitBranch, Play } from 'lucide-react'
import type {
  DemoSimulationState,
  PrivacyExposureVector,
  SimulationScenario,
} from '../../types/commandCenter'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface PrivacyAndSimulationPanelsProps {
  privacyVectors: PrivacyExposureVector[]
  scenarios: SimulationScenario[]
  simulation: DemoSimulationState
  onSelectScenario: (scenarioId: string) => void
  onRunSimulation: () => void
}

export function PrivacyAndSimulationPanels({
  privacyVectors,
  scenarios,
  simulation,
  onSelectScenario,
  onRunSimulation,
}: PrivacyAndSimulationPanelsProps) {
  const activeScenario =
    scenarios.find((s) => s.id === simulation.scenarioId) ?? scenarios[0]

  return (
    <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
      {/* ShadowLeak Privacy Exposure Panel */}
      <CyberPanel
        title="ShadowLeak Privacy Monitor"
        subtitle="Covert PII, credential & embedding leakage telemetry"
        accent="violet"
        delay={0.16}
        headerAction={<StatusPill label="SHADOWLEAK WATCH" tone="violet" />}
      >
        <div className="space-y-2.5">
          {privacyVectors.map((vec) => {
            const tone =
              vec.status === 'FLAGGED'
                ? 'critical'
                : vec.status === 'GUARDED'
                  ? 'violet'
                  : 'cyan'

            return (
              <div
                key={vec.id}
                className="rounded-md border border-[#1E2B52]/90 bg-[#0A1022]/85 p-2.5"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-[#EAF0FF]">
                      <EyeOff className="h-3.5 w-3.5 shrink-0 text-[#C026D3]" />
                      <span className="truncate">{vec.channel}</span>
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-[#AAB6D6]/80">
                      {vec.sourceAgent}
                    </div>
                  </div>
                  <StatusPill label={vec.status} tone={tone} />
                </div>

                <div className="mt-2 flex items-center justify-between gap-3">
                  <div className="flex flex-wrap gap-1">
                    {vec.piiClasses.map((tag) => (
                      <span
                        key={tag}
                        className="rounded border border-[#1E2B52] bg-[#111A36] px-1.5 py-0.5 font-mono text-[9px] text-[#AAB6D6]"
                      >
                        {tag}
                      </span>
                    ))}
                  </div>
                  <span className="font-mono text-[10px] text-[#EAF0FF]">
                    Exposure: <strong className="text-[#F0ABFC]">{vec.leakRiskPercent}%</strong>
                  </span>
                </div>
              </div>
            )
          })}
        </div>
      </CyberPanel>

      {/* WhatIf Counterfactual Simulation Panel */}
      <CyberPanel
        title="WhatIf Simulation Engine"
        subtitle="Local counterfactual blast-radius & defense stress test (demo)"
        badge="SIMULATION DEMO"
        accent={simulation.isRunning ? 'critical' : 'cyan'}
        delay={0.18}
        headerAction={
          <StatusPill
            label={simulation.isRunning ? 'RUNNING' : simulation.runCount > 0 ? 'COMPLETE' : 'STANDBY'}
            tone={simulation.isRunning ? 'critical' : 'cyan'}
            pulse={simulation.isRunning}
          />
        }
      >
        <div className="space-y-3">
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

          <div className="rounded-md border border-[#1E2B52] bg-[#060B18]/90 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5 font-display text-xs font-semibold text-[#EAF0FF]">
                <GitBranch className="h-3.5 w-3.5 text-[#22E4FF]" />
                {activeScenario.targetNodeLabel}
              </span>
              <span className="font-mono text-[10px] text-[#C026D3]">
                {activeScenario.code}
              </span>
            </div>
            <p className="mt-1.5 text-[11px] leading-relaxed text-[#AAB6D6]">
              {activeScenario.summary}
            </p>
            <div className="mt-2 flex flex-wrap items-center justify-between gap-2 border-t border-[#1E2B52]/70 pt-2">
              <span className="font-mono text-[10px] text-[#22E4FF]">
                {activeScenario.expectedImpact}
              </span>
              <button
                type="button"
                onClick={onRunSimulation}
                disabled={simulation.isRunning}
                className="inline-flex items-center gap-1.5 rounded border border-[#22E4FF]/60 bg-[#22E4FF]/15 px-2.5 py-1 font-display text-[10px] font-semibold tracking-[0.1em] text-[#22E4FF] uppercase transition hover:bg-[#22E4FF]/25 disabled:opacity-50"
              >
                <Play className="h-3 w-3" />
                {simulation.isRunning ? `Running ${simulation.progress}%` : 'Execute WhatIf Demo'}
              </button>
            </div>
          </div>
        </div>
      </CyberPanel>
    </div>
  )
}
