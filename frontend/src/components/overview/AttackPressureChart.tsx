import { useState } from 'react'
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import type { AttackPressurePoint, TimeRangeOption } from '../../types/commandCenter'
import { CyberPanel } from '../common/CyberPanel'

interface AttackPressureChartProps {
  data: AttackPressurePoint[]
  timeRange: TimeRangeOption
}

type SeriesKey = 'promptInjection' | 'toolHijack' | 'shadowExfil' | 'memoryPoisoning'

const SERIES_META: Array<{
  key: SeriesKey
  label: string
  color: string
  gradientId: string
}> = [
  {
    key: 'promptInjection',
    label: 'Prompt Injection',
    color: '#22E4FF',
    gradientId: 'gradPrompt',
  },
  {
    key: 'toolHijack',
    label: 'Tool Hijack',
    color: '#2F6BFF',
    gradientId: 'gradTool',
  },
  {
    key: 'shadowExfil',
    label: 'Shadow Exfil',
    color: '#C026D3',
    gradientId: 'gradShadow',
  },
  {
    key: 'memoryPoisoning',
    label: 'Memory Poison',
    color: '#FF4D6A',
    gradientId: 'gradMemory',
  },
]

export function AttackPressureChart({ data, timeRange }: AttackPressureChartProps) {
  const [visibleSeries, setVisibleSeries] = useState<Record<SeriesKey, boolean>>({
    promptInjection: true,
    toolHijack: true,
    shadowExfil: true,
    memoryPoisoning: true,
  })

  const toggleSeries = (key: SeriesKey) => {
    setVisibleSeries((prev) => {
      const next = { ...prev, [key]: !prev[key] }
      if (Object.values(next).every((v) => !v)) {
        return prev
      }
      return next
    })
  }

  return (
    <CyberPanel
      title="Attack Pressure Analytics"
      subtitle={`Categorized adversarial attempt volume (${timeRange} demo window)`}
      accent="cyan"
      delay={0.1}
      headerAction={
        <div className="flex flex-wrap items-center gap-1.5">
          {SERIES_META.map((s) => {
            const active = visibleSeries[s.key]
            return (
              <button
                key={s.key}
                type="button"
                onClick={() => toggleSeries(s.key)}
                className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[9px] transition ${
                  active
                    ? 'border-[#1E2B52] bg-[#111A36] text-[#EAF0FF]'
                    : 'border-[#1E2B52]/50 bg-transparent text-[#AAB6D6]/45'
                }`}
              >
                <span
                  style={{ backgroundColor: active ? s.color : '#475569' }}
                  className="h-1.5 w-1.5 rounded-full"
                />
                {s.label}
              </button>
            )
          })}
        </div>
      }
    >
      <div className="min-h-[260px] flex-1 w-full">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 10, right: 12, left: -4, bottom: 4 }}>
            <defs>
              {SERIES_META.map((s) => (
                <linearGradient key={s.gradientId} id={s.gradientId} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor={s.color} stopOpacity={0.38} />
                  <stop offset="95%" stopColor={s.color} stopOpacity={0.02} />
                </linearGradient>
              ))}
            </defs>
            <CartesianGrid stroke="rgba(47, 107, 255, 0.22)" strokeDasharray="3 3" vertical={false} />
            <XAxis
              dataKey="time"
              tick={{ fill: '#C5D0EC', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
              axisLine={{ stroke: '#1E2B52' }}
              tickLine={false}
              dy={6}
            />
            <YAxis
              width={42}
              tick={{ fill: '#C5D0EC', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
              axisLine={false}
              tickLine={false}
            />
            <Tooltip
              contentStyle={{
                backgroundColor: 'rgba(10, 16, 34, 0.96)',
                border: '1px solid #22E4FF',
                borderRadius: '6px',
                fontFamily: 'IBM Plex Mono, monospace',
                fontSize: '11px',
                color: '#EAF0FF',
                boxShadow: '0 10px 30px rgba(0,0,0,0.65)',
              }}
            />
            {SERIES_META.map((s) =>
              visibleSeries[s.key] ? (
                <Area
                  key={s.key}
                  type="monotone"
                  dataKey={s.key}
                  name={s.label}
                  stroke={s.color}
                  strokeWidth={2}
                  fillOpacity={1}
                  fill={`url(#${s.gradientId})`}
                />
              ) : null,
            )}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </CyberPanel>
  )
}
