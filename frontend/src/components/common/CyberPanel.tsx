import { motion } from 'framer-motion'
import type { ReactNode } from 'react'

interface CyberPanelProps {
  title: string
  subtitle?: string
  badge?: string
  accent?: 'cyan' | 'blue' | 'violet' | 'critical'
  headerAction?: ReactNode
  children: ReactNode
  className?: string
  contentClassName?: string
  delay?: number
}

const ACCENT_LINE: Record<NonNullable<CyberPanelProps['accent']>, string> = {
  cyan: 'from-[#22E4FF]/0 via-[#22E4FF]/80 to-[#22E4FF]/0',
  blue: 'from-[#2F6BFF]/0 via-[#2F6BFF]/85 to-[#2F6BFF]/0',
  violet: 'from-[#8B5CF6]/0 via-[#8B5CF6]/85 to-[#8B5CF6]/0',
  critical: 'from-[#FF4D6A]/0 via-[#FF4D6A]/90 to-[#FF4D6A]/0',
}

const CORNER_COLOR: Record<NonNullable<CyberPanelProps['accent']>, string> = {
  cyan: 'border-[#22E4FF]/70',
  blue: 'border-[#2F6BFF]/70',
  violet: 'border-[#8B5CF6]/70',
  critical: 'border-[#FF4D6A]/80',
}

export function CyberPanel({
  title,
  subtitle,
  badge = 'DEMO DATA',
  accent = 'cyan',
  headerAction,
  children,
  className = '',
  contentClassName = '',
  delay = 0,
}: CyberPanelProps) {
  const glowClass =
    accent === 'critical' ? 'nexus-panel-glow-critical' : 'nexus-panel-glow-cyan'

  return (
    <motion.section
      initial={{ opacity: 0, y: 12 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, delay, ease: [0.22, 1, 0.36, 1] }}
      className={`nexus-panel ${glowClass} flex h-full flex-col overflow-hidden ${className}`}
    >
      {/* Left & Right vertical neon accent bars */}
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute top-6 bottom-6 left-0 w-[2px] bg-gradient-to-b ${ACCENT_LINE[accent]}`}
      />
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute top-6 bottom-6 right-0 w-[2px] bg-gradient-to-b ${ACCENT_LINE[accent]} opacity-65`}
      />

      {/* Corner targeting brackets */}
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute top-1.5 left-1.5 h-2.5 w-2.5 border-t border-l ${CORNER_COLOR[accent]}`}
      />
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute top-1.5 right-1.5 h-2.5 w-2.5 border-t border-r ${CORNER_COLOR[accent]}`}
      />
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute bottom-1.5 left-1.5 h-2.5 w-2.5 border-b border-l ${CORNER_COLOR[accent]}`}
      />
      <span
        aria-hidden="true"
        className={`pointer-events-none absolute bottom-1.5 right-1.5 h-2.5 w-2.5 border-b border-r ${CORNER_COLOR[accent]}`}
      />

      {/* Header */}
      <header className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2 border-b border-[#1E2B52]/80 px-4 pt-3.5 pb-3 sm:px-5">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="font-display text-[13px] font-semibold tracking-[0.12em] text-[#EAF0FF] uppercase leading-snug">
              {title}
            </h2>
            {badge && (
              <span className="shrink-0 rounded border border-[#1E2B52] bg-[#111A36]/95 px-1.5 py-0.5 font-mono text-[9px] tracking-[0.08em] text-[#AAB6D6]">
                {badge}
              </span>
            )}
          </div>
          {subtitle && (
            <p className="mt-0.5 text-[11px] leading-snug text-[#AAB6D6]/85">{subtitle}</p>
          )}
        </div>
        {headerAction && (
          <div className="flex max-w-full shrink-0 flex-wrap items-center gap-2">{headerAction}</div>
        )}
      </header>

      {/* Body */}
      <div className={`flex flex-1 flex-col p-4 sm:p-5 ${contentClassName}`}>{children}</div>
    </motion.section>
  )
}
