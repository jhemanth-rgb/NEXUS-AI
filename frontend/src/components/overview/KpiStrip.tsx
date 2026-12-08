import { motion } from 'framer-motion'
import {
  Activity,
  Bot,
  Cpu,
  EyeOff,
  ShieldAlert,
  ShieldCheck,
  Timer,
} from 'lucide-react'
import type { DataProvenance } from '../../types/architectureApi'
import type { KpiMetric } from '../../types/commandCenter'

interface KpiStripProps {
  metrics: KpiMetric[]
}

const KPI_ICONS: Record<string, typeof Bot> = {
  'active-agents': Bot,
  'attacks-blocked': ShieldCheck,
  'critical-risks': ShieldAlert,
  'privacy-exposure': EyeOff,
  mttc: Timer,
  'simulations-running': Cpu,
}

const ACCENT_STYLES: Record<
  KpiMetric['accent'],
  { border: string; iconBg: string; iconColor: string; valueGlow: string }
> = {
  cyan: {
    border: 'border-[#22E4FF]/35 hover:border-[#22E4FF]/70',
    iconBg: 'bg-[#22E4FF]/12 border-[#22E4FF]/35',
    iconColor: 'text-[#22E4FF]',
    valueGlow: 'drop-shadow-[0_0_10px_rgba(34,228,255,0.28)]',
  },
  blue: {
    border: 'border-[#2F6BFF]/40 hover:border-[#2F6BFF]/80',
    iconBg: 'bg-[#2F6BFF]/15 border-[#2F6BFF]/40',
    iconColor: 'text-[#7BA4FF]',
    valueGlow: 'drop-shadow-[0_0_10px_rgba(47,107,255,0.3)]',
  },
  violet: {
    border: 'border-[#8B5CF6]/40 hover:border-[#8B5CF6]/80',
    iconBg: 'bg-[#8B5CF6]/15 border-[#8B5CF6]/40',
    iconColor: 'text-[#C4B5FD]',
    valueGlow: 'drop-shadow-[0_0_10px_rgba(139,92,246,0.3)]',
  },
  purple: {
    border: 'border-[#C026D3]/40 hover:border-[#C026D3]/80',
    iconBg: 'bg-[#C026D3]/15 border-[#C026D3]/40',
    iconColor: 'text-[#F0ABFC]',
    valueGlow: 'drop-shadow-[0_0_10px_rgba(192,38,211,0.3)]',
  },
  critical: {
    border: 'border-[#FF4D6A]/45 hover:border-[#FF4D6A]/85',
    iconBg: 'bg-[#FF4D6A]/15 border-[#FF4D6A]/45',
    iconColor: 'text-[#FF6B84]',
    valueGlow: 'drop-shadow-[0_0_12px_rgba(255,77,106,0.35)]',
  },
}

const PROVENANCE_STYLES: Record<DataProvenance, string> = {
  OBSERVED: 'border-[#22E4FF]/55 bg-[#22E4FF]/14 text-[#22E4FF]',
  COMPUTED: 'border-[#10B981]/50 bg-[#10B981]/15 text-[#34D399]',
  SIMULATED: 'border-[#C026D3]/50 bg-[#C026D3]/15 text-[#F0ABFC]',
  'DEMO DATA': 'border-[#1E2B52] bg-[#111A36] text-[#AAB6D6]',
  'NOT RUN': 'border-[#F59E0B]/45 bg-[#F59E0B]/12 text-[#FBBF24]',
}

export function KpiStrip({ metrics }: KpiStripProps) {
  return (
    <section
      aria-label="Key Security & Resilience Indicators"
      className="grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6"
    >
      {metrics.map((metric, idx) => {
        const Icon = KPI_ICONS[metric.id] ?? Activity
        const style = ACCENT_STYLES[metric.accent]
        const provenance: DataProvenance = metric.provenance ?? 'DEMO DATA'
        const deltaColor =
          metric.deltaTone === 'positive'
            ? 'text-[#22E4FF]'
            : metric.deltaTone === 'negative'
              ? 'text-[#FF6B84]'
              : 'text-[#AAB6D6]'

        return (
          <motion.div
            key={metric.id}
            initial={{ opacity: 0, y: 10 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: 0.3, delay: idx * 0.04 }}
            className={`relative flex h-full flex-col justify-between overflow-hidden rounded-lg border bg-gradient-to-br from-[#111A36]/92 via-[#0A1022]/96 to-[#060A16] px-3.5 py-3 shadow-[inset_0_1px_0_rgba(34,228,255,0.08)] transition ${style.border}`}
          >
            <div className="flex items-start justify-between gap-2">
              <span className="font-mono text-[10px] font-medium leading-snug tracking-[0.09em] text-[#AAB6D6] uppercase">
                {metric.label}
              </span>
              <span
                className={`flex h-7 w-7 shrink-0 items-center justify-center rounded border ${style.iconBg}`}
              >
                <Icon className={`h-3.5 w-3.5 ${style.iconColor}`} />
              </span>
            </div>

            <div className="mt-2.5">
              <div className="flex flex-wrap items-baseline justify-between gap-x-2 gap-y-0.5">
                <span
                  className={`font-display text-2xl font-bold leading-none tracking-tight text-[#EAF0FF] ${style.valueGlow}`}
                >
                  {metric.value}
                </span>
                <span className={`font-mono text-[10px] font-medium ${deltaColor}`}>
                  {metric.delta}
                </span>
              </div>

              <div className="mt-2 flex items-center justify-between gap-1.5 border-t border-[#1E2B52]/65 pt-1.5">
                <span className="truncate font-mono text-[9px] tracking-[0.05em] text-[#AAB6D6]/75">
                  {metric.sublabel}
                </span>
                <span
                  className={`shrink-0 rounded border px-1 py-0.5 font-mono text-[8px] font-semibold tracking-[0.06em] ${PROVENANCE_STYLES[provenance]}`}
                >
                  {provenance}
                </span>
              </div>
            </div>
          </motion.div>
        )
      })}
    </section>
  )
}
