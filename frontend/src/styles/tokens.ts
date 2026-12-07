export const NEXUS_COLORS = {
  background: '#02040A',
  panel: '#0A1022',
  raisedPanel: '#111A36',
  border: '#1E2B52',
  primaryBlue: '#2F6BFF',
  cyan: '#22E4FF',
  violet: '#8B5CF6',
  purple: '#C026D3',
  critical: '#FF4D6A',
  warning: '#F59E0B',
  emerald: '#10B981',
  textPrimary: '#EAF0FF',
  textSecondary: '#AAB6D6',
  textMuted: '#6877A3',
} as const

export const NEXUS_FONTS = {
  display: "'Chakra Petch', sans-serif",
  sans: "'IBM Plex Sans', -apple-system, BlinkMacSystemFont, sans-serif",
  mono: "'IBM Plex Mono', ui-monospace, SFMono-Regular, monospace",
} as const

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'

export const SEVERITY_TOKEN_MAP: Record<
  SeverityLevel,
  {
    color: string
    bg: string
    border: string
    glow: string
  }
> = {
  CRITICAL: {
    color: '#FF4D6A',
    bg: 'rgba(255, 77, 106, 0.14)',
    border: 'rgba(255, 77, 106, 0.45)',
    glow: '0 0 14px rgba(255, 77, 106, 0.35)',
  },
  HIGH: {
    color: '#C026D3',
    bg: 'rgba(192, 38, 211, 0.14)',
    border: 'rgba(192, 38, 211, 0.42)',
    glow: '0 0 12px rgba(192, 38, 211, 0.3)',
  },
  MEDIUM: {
    color: '#8B5CF6',
    bg: 'rgba(139, 92, 246, 0.14)',
    border: 'rgba(139, 92, 246, 0.4)',
    glow: '0 0 10px rgba(139, 92, 246, 0.25)',
  },
  LOW: {
    color: '#22E4FF',
    bg: 'rgba(34, 228, 255, 0.12)',
    border: 'rgba(34, 228, 255, 0.35)',
    glow: '0 0 10px rgba(34, 228, 255, 0.22)',
  },
}
