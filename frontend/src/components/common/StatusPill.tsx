import { SEVERITY_TOKEN_MAP, type SeverityLevel } from '../../styles/tokens'

interface StatusPillProps {
  label: string
  severity?: SeverityLevel
  tone?: 'cyan' | 'blue' | 'violet' | 'emerald' | 'critical' | 'neutral'
  pulse?: boolean
}

const TONE_CLASSES: Record<NonNullable<StatusPillProps['tone']>, string> = {
  cyan: 'border-[#22E4FF]/40 bg-[#22E4FF]/10 text-[#22E4FF]',
  blue: 'border-[#2F6BFF]/45 bg-[#2F6BFF]/15 text-[#7BA4FF]',
  violet: 'border-[#8B5CF6]/45 bg-[#8B5CF6]/15 text-[#C4B5FD]',
  emerald: 'border-[#10B981]/40 bg-[#10B981]/12 text-[#34D399]',
  critical: 'border-[#FF4D6A]/50 bg-[#FF4D6A]/14 text-[#FF6B84]',
  neutral: 'border-[#1E2B52] bg-[#111A36] text-[#AAB6D6]',
}

export function StatusPill({
  label,
  severity,
  tone = 'neutral',
  pulse = false,
}: StatusPillProps) {
  if (severity) {
    const token = SEVERITY_TOKEN_MAP[severity]
    return (
      <span
        style={{
          color: token.color,
          backgroundColor: token.bg,
          borderColor: token.border,
          boxShadow: pulse ? token.glow : undefined,
        }}
        className="inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-medium tracking-[0.08em] uppercase"
      >
        {pulse && (
          <span
            style={{ backgroundColor: token.color }}
            className="h-1.5 w-1.5 rounded-full animate-pulse"
          />
        )}
        {label}
      </span>
    )
  }

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[10px] font-medium tracking-[0.08em] uppercase ${TONE_CLASSES[tone]}`}
    >
      {pulse && <span className="h-1.5 w-1.5 rounded-full bg-current animate-pulse" />}
      {label}
    </span>
  )
}
