import { motion } from 'framer-motion'
import type { ResilienceMetrics } from '../../types/commandCenter'
import { CyberPanel } from '../common/CyberPanel'
import { StatusPill } from '../common/StatusPill'

interface ResilienceCoreProps {
  metrics: ResilienceMetrics
  simulationRunning: boolean
}

function polarArcLength(radius: number, percent: number) {
  const circumference = 2 * Math.PI * radius
  const clamped = Math.max(0, Math.min(100, percent))
  return {
    circumference,
    offset: circumference * (1 - clamped / 100),
  }
}

export function ResilienceCore({ metrics, simulationRunning }: ResilienceCoreProps) {
  const outer = polarArcLength(88, metrics.overallScore)
  const middle = polarArcLength(72, metrics.containmentSuccess)
  const inner = polarArcLength(56, metrics.recoverySuccess)

  const postureTone =
    metrics.postureLabel === 'RESILIENT'
      ? 'cyan'
      : metrics.postureLabel === 'ELEVATED GUARD'
        ? 'violet'
        : 'critical'

  return (
    <CyberPanel
      title="Resilience Core"
      subtitle="Multi-ring predictive survivability & containment index"
      accent={simulationRunning ? 'violet' : 'cyan'}
      headerAction={<StatusPill label={metrics.postureLabel} tone={postureTone} pulse />}
    >
      <div className="flex flex-1 flex-col items-center justify-between gap-4 py-1">
        {/* Circular Multi-Ring Indicator */}
        <div className="relative my-auto flex h-[230px] w-[230px] items-center justify-center">
          <svg
            viewBox="0 0 220 220"
            className="h-full w-full -rotate-90 overflow-visible"
            role="img"
            aria-label={`Overall resilience score ${metrics.overallScore}%`}
          >
            <defs>
              <linearGradient id="nexus-ring-cyan" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#22E4FF" />
                <stop offset="100%" stopColor="#2F6BFF" />
              </linearGradient>
              <linearGradient id="nexus-ring-blue" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#2F6BFF" />
                <stop offset="100%" stopColor="#8B5CF6" />
              </linearGradient>
              <linearGradient id="nexus-ring-violet" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#8B5CF6" />
                <stop offset="100%" stopColor="#C026D3" />
              </linearGradient>
              <filter id="nexus-glow-core" x="-20%" y="-20%" width="140%" height="140%">
                <feGaussianBlur stdDeviation="3.5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Outer HUD tick track */}
            <circle
              cx="110"
              cy="110"
              r="102"
              fill="none"
              stroke="rgba(34, 228, 255, 0.22)"
              strokeWidth="1.5"
              strokeDasharray="3 7"
            />

            {/* Ring 1 Track + Progress: Overall Resilience */}
            <circle
              cx="110"
              cy="110"
              r="88"
              fill="none"
              stroke="rgba(30, 43, 82, 0.55)"
              strokeWidth="9"
            />
            <motion.circle
              cx="110"
              cy="110"
              r="88"
              fill="none"
              stroke="url(#nexus-ring-cyan)"
              strokeWidth="9"
              strokeLinecap="round"
              strokeDasharray={outer.circumference}
              initial={{ strokeDashoffset: outer.circumference }}
              animate={{ strokeDashoffset: outer.offset }}
              transition={{ duration: 0.8, ease: [0.22, 1, 0.36, 1] }}
              filter="url(#nexus-glow-core)"
            />

            {/* Ring 2 Track + Progress: Containment Success */}
            <circle
              cx="110"
              cy="110"
              r="72"
              fill="none"
              stroke="rgba(30, 43, 82, 0.5)"
              strokeWidth="7"
            />
            <motion.circle
              cx="110"
              cy="110"
              r="72"
              fill="none"
              stroke="url(#nexus-ring-blue)"
              strokeWidth="7"
              strokeLinecap="round"
              strokeDasharray={middle.circumference}
              initial={{ strokeDashoffset: middle.circumference }}
              animate={{ strokeDashoffset: middle.offset }}
              transition={{ duration: 0.9, delay: 0.08, ease: [0.22, 1, 0.36, 1] }}
            />

            {/* Ring 3 Track + Progress: Recovery Success */}
            <circle
              cx="110"
              cy="110"
              r="56"
              fill="none"
              stroke="rgba(30, 43, 82, 0.45)"
              strokeWidth="6"
            />
            <motion.circle
              cx="110"
              cy="110"
              r="56"
              fill="none"
              stroke="url(#nexus-ring-violet)"
              strokeWidth="6"
              strokeLinecap="round"
              strokeDasharray={inner.circumference}
              initial={{ strokeDashoffset: inner.circumference }}
              animate={{ strokeDashoffset: inner.offset }}
              transition={{ duration: 1.0, delay: 0.16, ease: [0.22, 1, 0.36, 1] }}
            />
          </svg>

          {/* Center Core Readout */}
          <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center text-center">
            <span className="font-mono text-[9px] tracking-[0.16em] text-[#AAB6D6] uppercase">
              RESILIENCE
            </span>
            <span className="font-display text-4xl font-bold tracking-tight text-[#EAF0FF] drop-shadow-[0_0_16px_rgba(34,228,255,0.45)]">
              {metrics.overallScore}
              <span className="text-lg text-[#22E4FF]">%</span>
            </span>
            <span className="mt-0.5 font-mono text-[9px] tracking-[0.12em] text-[#22E4FF]">
              -{metrics.blastRadiusReduction}% BLAST RADIUS
            </span>
          </div>
        </div>

        {/* Ring Breakdown Cards */}
        <div className="mt-3 grid w-full grid-cols-3 gap-2">
          <div className="rounded border border-[#22E4FF]/30 bg-[#111A36]/70 px-2.5 py-2 text-center">
            <div className="font-mono text-[9px] tracking-[0.08em] text-[#AAB6D6] uppercase">
              Overall
            </div>
            <div className="mt-0.5 font-display text-lg font-bold text-[#22E4FF]">
              {metrics.overallScore}%
            </div>
          </div>
          <div className="rounded border border-[#2F6BFF]/35 bg-[#111A36]/70 px-2.5 py-2 text-center">
            <div className="font-mono text-[9px] tracking-[0.08em] text-[#AAB6D6] uppercase">
              Containment
            </div>
            <div className="mt-0.5 font-display text-lg font-bold text-[#7BA4FF]">
              {metrics.containmentSuccess}%
            </div>
          </div>
          <div className="rounded border border-[#8B5CF6]/35 bg-[#111A36]/70 px-2.5 py-2 text-center">
            <div className="font-mono text-[9px] tracking-[0.08em] text-[#AAB6D6] uppercase">
              Recovery
            </div>
            <div className="mt-0.5 font-display text-lg font-bold text-[#C4B5FD]">
              {metrics.recoverySuccess}%
            </div>
          </div>
        </div>
      </div>
    </CyberPanel>
  )
}
